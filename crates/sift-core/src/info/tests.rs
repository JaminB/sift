use super::*;
use crate::{
    guess::Kind,
    mark::{InstallKey, Mark},
    record::{Derived, Extension, tests::passes as goes_through_the_pipe},
    text::Oddities,
};
use sift_wire::{
    encode::Out,
    peer::{Fetch, PeerId, Step},
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

const PIECE: u64 = 16_384;
const MAX: usize = 4 << 20;

pub(crate) type Dict = BTreeMap<Cow<'static, [u8]>, Out<'static>>;

pub(crate) fn text(s: impl AsRef<[u8]>) -> Out<'static> {
    Out::Bytes(Cow::Owned(s.as_ref().to_vec()))
}

pub(crate) fn list(parts: impl IntoIterator<Item = Out<'static>>) -> Out<'static> {
    Out::List(parts.into_iter().collect())
}

pub(crate) fn dict<const N: usize>(entries: [(&'static str, Out<'static>); N]) -> Dict {
    entries
        .into_iter()
        .map(|(k, v)| (Cow::Borrowed(k.as_bytes()), v))
        .collect()
}

/// The same dict with one key set to something else.
pub(crate) fn with(mut d: Dict, key: &'static str, value: Out<'static>) -> Dict {
    d.insert(Cow::Borrowed(key.as_bytes()), value);
    d
}

fn without(mut d: Dict, key: &str) -> Dict {
    d.remove(key.as_bytes());
    d
}

fn hashes(length: u64) -> Out<'static> {
    text(vec![7; length.div_ceil(PIECE) as usize * 20])
}

pub(crate) fn path(p: &str) -> Out<'static> {
    list(p.split('/').map(text))
}

fn v1_file(p: &str, length: u64) -> Dict {
    dict([("length", Out::Int(length as i64)), ("path", path(p))])
}

fn v1_of(files: Vec<Dict>) -> Dict {
    let total = files
        .iter()
        .map(|f| match f.get(&b"length"[..]) {
            Some(Out::Int(n)) => *n as u64,
            _ => 0,
        })
        .sum();
    dict([
        ("name", text("Glass Road")),
        ("piece length", Out::Int(PIECE as i64)),
        ("pieces", hashes(total)),
        ("files", list(files.into_iter().map(Out::Dict))),
    ])
}

fn v1(files: &[(&str, u64)]) -> Dict {
    v1_of(files.iter().map(|(p, n)| v1_file(p, *n)).collect())
}

fn single(name: &str, length: u64) -> Dict {
    dict([
        ("name", text(name)),
        ("piece length", Out::Int(PIECE as i64)),
        ("pieces", hashes(length)),
        ("length", Out::Int(length as i64)),
    ])
}

fn leaf(length: u64, root: u8) -> Out<'static> {
    let mut d = dict([("length", Out::Int(length as i64))]);
    if length > 0 {
        d = with(d, "pieces root", text([root; 32]));
    }
    Out::Dict(dict([("", Out::Dict(d))]))
}

/// The root of each file is its number in the list.
fn tree(files: &[(&str, u64)]) -> Out<'static> {
    fn put(dir: &mut Dict, p: &str, file: Out<'static>) {
        let (name, rest) = p.split_once('/').map_or((p, None), |(a, b)| (a, Some(b)));
        let key = Cow::Owned(name.as_bytes().to_vec());
        match rest {
            None => {
                dir.insert(key, file);
            }
            Some(rest) => match dir.entry(key).or_insert_with(|| Out::Dict(Dict::new())) {
                Out::Dict(d) => put(d, rest, file),
                _ => unreachable!(),
            },
        }
    }
    let mut root = Dict::new();
    for (n, (p, length)) in files.iter().enumerate() {
        put(&mut root, p, leaf(*length, n as u8));
    }
    Out::Dict(root)
}

fn v2(files: &[(&str, u64)]) -> Dict {
    dict([
        ("name", text("Glass Road")),
        ("piece length", Out::Int(PIECE as i64)),
        ("meta version", Out::Int(2)),
        ("file tree", tree(files)),
    ])
}

fn hybrid(list: Dict, files: &[(&str, u64)]) -> Dict {
    with(
        with(list, "meta version", Out::Int(2)),
        "file tree",
        tree(files),
    )
}

fn sha1(b: &[u8]) -> InfoHash {
    InfoHash(Sha1::digest(b).into())
}

fn sha256(b: &[u8]) -> V2Hash {
    V2Hash(Sha256::digest(b).into())
}

/// Remembers what it was shown.
struct Seen(Vec<(Place, Vec<u8>)>, bool);

impl Filter for Seen {
    fn read(&mut self, place: Place, ways: [&[u8]; 5]) {
        for (n, way) in ways.iter().enumerate() {
            if !ways[..n].contains(way) {
                self.0.push((place, way.to_vec()));
            }
        }
    }

    fn passes(&mut self) -> bool {
        self.1
    }
}

/// Puts whole paths together again, in each of the five ways, and refuses when one of its strings has the word in it. A
/// stand-in for what the real filter has to be able to do.
#[derive(Default)]
struct Joined {
    word: &'static str,
    path: [Vec<String>; 5],
    whole: Vec<[String; 5]>,
    found: bool,
}

impl Joined {
    fn of(word: &'static str) -> Joined {
        Joined {
            word,
            ..Joined::default()
        }
    }
}

impl Filter for Joined {
    fn read(&mut self, place: Place, ways: [&[u8]; 5]) {
        for (path, way) in self.path.iter_mut().zip(ways) {
            match place {
                Place::Component { depth } => {
                    assert!(depth <= path.len());
                    path.truncate(depth);
                }
                _ => path.clear(),
            }
            path.push(String::from_utf8_lossy(way).into_owned());
        }
        self.whole.push(self.path.each_ref().map(|p| p.join("/")));
        let bare = |p: &Vec<String>| p.concat().contains(self.word);
        self.found |= !self.word.is_empty() && self.path.iter().any(bare);
    }

    fn passes(&mut self) -> bool {
        !self.found
    }
}

fn parse(bytes: &[u8]) -> Result<Unfiltered<'_>, Refusal> {
    parse_within(bytes, MAX)
}

/// As if it had been found by the hash that its kind has.
pub(crate) fn parse_within(bytes: &[u8], max: usize) -> Result<Unfiltered<'_>, Refusal> {
    let found_by = match bencode::parse(bytes, &Limits::info(MAX_DICT)) {
        Ok(doc) if doc.root().get(b"pieces").is_none() => HashKind::V2,
        _ => HashKind::V1,
    };
    Unfiltered::read(bytes, found_by, max)
}

/// A dict of one piece as a peer sends it, taken in by a real [`Fetch`].
fn fetched(dict: &[u8], asked: InfoHash) -> Verified {
    let (mut fetch, _) = Fetch::new(asked, &PeerId([1; 20]), MAX as u32);
    let mut say = |bytes: &[u8]| fetch.receive(bytes).expect("a good peer");
    say(&[
        b"\x13BitTorrent protocol",
        &[0, 0, 0, 0, 0, 16, 0, 0][..],
        &asked.0,
        &[2; 20],
    ]
    .concat());
    let message = |id: u8, body: &[u8]| {
        let len = (body.len() as u32 + 2).to_be_bytes();
        [&len[..], &[20, id], body].concat()
    };
    let size = Out::Int(dict.len() as i64);
    let names = Out::Dict(self::dict([("ut_metadata", Out::Int(3))]));
    let hello = self::dict([("m", names), ("metadata_size", size)]);
    say(&message(0, &Out::Dict(hello).encode()));
    let head = self::dict([("msg_type", Out::Int(1)), ("piece", Out::Int(0))]);
    let piece = [&Out::Dict(head).encode()[..], dict].concat();
    match say(&message(1, &piece)) {
        Step::Done(dict) => dict,
        other => panic!("{other:?}"),
    }
}

fn refusal(d: Dict) -> Refusal {
    parse(&Out::Dict(d).encode()).expect_err("refused")
}

fn accepted(d: Dict) {
    record(d);
}

/// The record, and what the filter saw. Every record of these tests is checked for strings the filter did not see, and
/// has to be one the keeper takes.
pub(crate) fn both_of(bytes: &[u8]) -> (Record, HashSet<(Place, Vec<u8>)>) {
    let mut seen = Seen(Vec::new(), true);
    let info = parse(bytes).unwrap_or_else(|e| panic!("{e}"));
    let record = info.filter(&mut seen).expect("passed").record();
    let seen: HashSet<_> = seen.0.into_iter().collect();
    for (place, s) in kept(&record) {
        assert!(seen.contains(&(place, s.into_bytes())), "{place:?}");
    }
    assert!(goes_through_the_pipe(&record));
    (record, seen)
}

fn record(d: Dict) -> Record {
    both_of(&Out::Dict(d).encode()).0
}

/// Every string of a record that is not worked out from another one of it. A new field does not compile until somebody
/// decided here which it is.
fn kept(r: &Record) -> Vec<(Place, String)> {
    let Record {
        hashes: _,
        name,
        single,
        files,
        padding: _,
        piece_length: _,
        piece_count: _,
        private: _,
        source,
        publisher,
        publisher_url,
        other_keys,
        similar: _,
        collections: _,
        dict_size: _,
        oddities: _,
        derived:
            Derived {
                total: _,
                largest: _,
                depth: _,
                extensions,
                guesses,
            },
        // Hashes only
        identities: _,
        halves_differ: _,
    } = r;
    let all: String = files
        .iter()
        .map(|f| f.path.as_str())
        .chain([name.as_str()])
        .collect::<Vec<_>>()
        .join("\n");
    for Extension { name, .. } in extensions {
        assert!(all.to_lowercase().contains(name.as_str()));
    }
    // A title is a part of a name, with other spaces
    let words = |s: &str| {
        let s = s.replace(['.', '_'], " ");
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for s in [&guesses.title, &guesses.group].into_iter().flatten() {
        assert!(words(&all).contains(&words(s)));
    }
    let mut out = vec![(Place::Name, name.clone())];
    // A file alone is called what the torrent is, and that was read as its name
    for f in files.iter().filter(|f| !single || f.path != *name) {
        out.extend(parts(&f.path).map(|(place, p)| (place, p.to_owned())));
    }
    let others = [source, publisher, publisher_url].into_iter().flatten();
    out.extend(others.chain(other_keys).map(|s| (Place::Other, s.clone())));
    out
}

fn parts(path: &str) -> impl Iterator<Item = (Place, &str)> {
    let place = |depth| Place::Component { depth };
    path.split('/').enumerate().map(move |(n, p)| (place(n), p))
}

fn paths(r: &Record) -> Vec<(&str, u64)> {
    r.files
        .iter()
        .map(|f| (f.path.as_str(), f.length))
        .collect()
}

#[test]
fn a_v1_torrent_with_directories() {
    let files = [("a/one.mkv", 40_000), ("a/two.srt", 10), ("three.nfo", 0)];
    let d = with(v1(&files), "private", Out::Int(1));
    let bytes = Out::Dict(d).encode();
    let (r, _) = both_of(&bytes);
    assert_eq!(r.hashes, Hashes::V1(sha1(&bytes)));
    assert_eq!(
        (r.name.as_str(), r.single, r.private),
        ("Glass Road", false, true)
    );
    assert_eq!(paths(&r), files);
    assert_eq!((r.piece_length, r.piece_count, r.padding), (PIECE, 3, 0));
    assert_eq!(r.dict_size as usize, bytes.len());
    assert_eq!(
        (r.derived.total, r.derived.largest, r.derived.depth),
        (40_010, 0, 2)
    );
    assert_eq!(r.derived.guesses.kind, Kind::Video);
    assert_eq!(r.oddities, Oddities::default());
}

#[test]
fn a_v1_torrent_of_one_file() {
    let r = record(single("Night.Harbor.2019.mkv", 50_000));
    assert!(r.single && !r.private);
    assert_eq!(paths(&r), [("Night.Harbor.2019.mkv", 50_000)]);
    assert_eq!(r.derived.guesses.title.as_deref(), Some("Night Harbor"));
}

#[test]
fn a_v2_torrent() {
    let files = [("a/b/one.mkv", 40_000), ("a/two.srt", 10), ("c", 0)];
    let bytes = Out::Dict(v2(&files)).encode();
    let (r, _) = both_of(&bytes);
    assert_eq!(r.hashes, Hashes::V2(sha256(&bytes)));
    assert_eq!(paths(&r), files);
    // Three for the first and one of its own for the second
    assert_eq!((r.single, r.piece_count), (false, 4));

    let mut seen = Seen(Vec::new(), true);
    let info = parse(&bytes).unwrap().filter(&mut seen).unwrap();
    assert!(info.spans().is_empty() && info.piece_hashes().is_none());
    let roots: Vec<_> = info.roots().map(|r| r.map(|r| r[0])).collect();
    assert_eq!(roots, [Some(0), Some(1), None]);

    assert!(record(with(v2(&[("one", 9)]), "name", text("one"))).single);
    assert!(!record(v2(&[("one", 9)])).single);
    assert!(!record(with(v2(&[("a/one", 9)]), "name", text("one"))).single);
}

#[test]
fn a_hybrid_is_one_record_under_both_hashes() {
    let files = [("a/one", 20_000), ("b", 5)];
    let pad = 2 * PIECE - 20_000;
    let list = v1_of(vec![
        v1_file("a/one", 20_000),
        with(v1_file(".pad/12768", pad), "attr", text("p")),
        v1_file("b", 5),
    ]);
    let bytes = Out::Dict(hybrid(list, &files)).encode();
    let (one, two) = (sha1(&bytes), sha256(&bytes));
    // As the two fetches give it
    let both = [one, two.short()].map(|asked| fetched(&bytes, asked));
    let of = |n: usize| {
        let info = Unfiltered::parse(&both[n], MAX).unwrap();
        info.filter(&mut Seen(Vec::new(), true)).unwrap()
    };
    let r = of(0).record();
    assert!(r == of(1).record());
    assert_eq!(r.hashes, Hashes::Hybrid(one, two));
    assert_eq!(
        (paths(&r), r.padding, r.piece_count),
        (files.to_vec(), 1, 3)
    );
    let span = |offset, length, file| Span {
        offset,
        length,
        file,
    };
    assert_eq!(
        of(0).spans(),
        [
            span(0, 20_000, Some(0)),
            span(20_000, pad, None),
            span(2 * PIECE, 5, Some(1))
        ]
    );
    assert_eq!(of(0).piece_hashes(), Some(&[7; 60][..]));
    assert_eq!(of(0).piece_length(), PIECE);
    assert_eq!(of(0).roots().count(), 2);

    let one_file = with(v2(&[("one", 9)]), "name", text("one"));
    let one_file = with(with(one_file, "length", Out::Int(9)), "pieces", hashes(9));
    assert!(record(one_file).single);
}

#[test]
fn a_hybrid_whose_lists_differ_is_refused() {
    let files = [("a", 20_000), ("b", 5)];
    let list = |a: &'static str, n| v1(&[(a, n), ("b", 5)]);
    accepted(hybrid(list("a", 20_000), &files));
    for wrong in [list("x", 20_000), list("a", 20_001), list("d/a", 20_000)] {
        assert_eq!(refusal(hybrid(wrong, &files)), Refusal::TwoLists);
    }
    let fewer = v1(&[("a", 20_000)]);
    assert_eq!(refusal(hybrid(fewer, &files)), Refusal::TwoLists);

    // The tree has only UTF-8, so it may agree with the other spelling
    let old = with(v1_file("?", 9), "path.utf-8", path("ä"));
    accepted(hybrid(v1_of(vec![old.clone()]), &[("ä", 9)]));
    accepted(hybrid(v1_of(vec![old]), &[("?", 9)]));
}

#[test]
fn a_torrent_found_by_a_hash_of_the_other_kind_is_refused() {
    let one = Out::Dict(single("a", 1)).encode();
    let two = Out::Dict(v2(&[("a", 1)])).encode();
    let read = |b, by| Unfiltered::read(b, by, MAX).map(drop);
    assert_eq!(read(&one, HashKind::V1), Ok(()));
    assert_eq!(read(&one, HashKind::V2), Err(Refusal::WrongKind));
    assert_eq!(read(&two, HashKind::V2), Ok(()));
    assert_eq!(read(&two, HashKind::V1), Err(Refusal::WrongKind));
}

#[test]
fn the_filter_reads_every_spelling() {
    // A name in Shift-JIS beside its UTF-8 one, a path likewise
    let d = with(
        with(v1(&[]), "name", text(b"\x96\xe9")),
        "name.utf-8",
        text("夜"),
    );
    let file = dict([
        ("length", Out::Int(9)),
        ("path", list([text("d"), text(b"\x8d`")])),
        ("path.utf-8", list([text("ディ"), text("港\u{202e}\x07")])),
        ("made up", text("not kept")),
    ]);
    let pad = with(v1_file(".pad/7", PIECE - 9), "attr", text("p"));
    let d = with(d, "files", list([Out::Dict(file), Out::Dict(pad)]));
    let d = with(d, "pieces", hashes(PIECE));
    let d = with(d, "source", text("tidal\0"));
    let d = with(d, "publisher", text("mara"));
    let d = with(d, "publisher-url", text("harbor"));
    let d = with(d, "x-key", text("a value"));
    let d = with(d, "md5sum", text("a claim"));
    let (r, seen) = both_of(&Out::Dict(d).encode());

    let want = |place: fn(Place) -> bool, raw: &[&[u8]]| {
        let mut got: Vec<_> = seen
            .iter()
            .filter(|s| place(s.0))
            .map(|s| s.1.clone())
            .collect();
        got.sort();
        let mut raw: Vec<_> = raw.iter().map(|r| r.to_vec()).collect();
        raw.sort();
        assert_eq!(got, raw);
    };
    want(
        |p| p == Place::Name,
        &[b"\x96\xe9", "\u{fffd}\u{fffd}".as_bytes(), "夜".as_bytes()],
    );
    want(
        |p| matches!(p, Place::Component { .. }),
        &[
            b"d",
            b"\x8d`",
            "\u{fffd}`".as_bytes(),
            "ディ".as_bytes(),
            "港\u{202e}\x07".as_bytes(),
            "港\u{fffd}".as_bytes(),
            "港\x07".as_bytes(),
            b".pad",
            b"7",
        ],
    );
    want(
        |p| p == Place::Other,
        &[
            b"tidal\0",
            "tidal\u{fffd}".as_bytes(),
            b"mara",
            b"harbor",
            b"x-key",
        ],
    );

    assert_eq!(
        (r.name.as_str(), paths(&r)),
        ("夜", vec![("ディ/港\u{fffd}", 9)])
    );
    assert_eq!(r.source.as_deref(), Some("tidal\u{fffd}"));
    assert_eq!(r.publisher.as_deref(), Some("mara"));
    assert_eq!(r.publisher_url.as_deref(), Some("harbor"));
    assert_eq!(r.other_keys, ["x-key"]);
    // Of the file; the name of the torrent had none, and the other texts are not looked at
    assert!(r.files[0].oddities.control);
    assert_eq!(r.oddities, Oddities::default());
}

#[test]
fn one_name_for_the_file_and_the_torrent_is_read_in_both_spellings() {
    let d = with(single("plain", 9), "name.utf-8", text("schön"));
    let (r, seen) = both_of(&Out::Dict(d).encode());
    assert_eq!((r.name.as_str(), paths(&r)), ("schön", vec![("schön", 9)]));
    for place in [Place::Name, Place::Component { depth: 0 }] {
        for s in ["plain", "schön"] {
            assert!(seen.contains(&(place, s.into())));
        }
    }
}

/// A file alone lies in no directory, so its name must not be read as if it stood in itself.
#[test]
fn the_name_of_a_file_alone_is_read_once() {
    let parts = |d: Dict| {
        let (_, seen) = both_of(&Out::Dict(d).encode());
        assert!(seen.contains(&(Place::Name, b"kka vex".to_vec())));
        let part = |s: &&(Place, Vec<u8>)| matches!(s.0, Place::Component { .. });
        seen.iter().filter(part).count()
    };
    let named = |d: Dict| with(d, "name", text("kka vex"));
    let beside = |d: Dict, name: &str| with(d, "name.utf-8", text(name));
    // v1, v2 and hybrid, and with the same name again
    let one = &[("kka vex", 9)];
    assert_eq!(parts(single("kka vex", 9)), 0);
    assert_eq!(parts(beside(single("kka vex", 9), "kka vex")), 0);
    assert_eq!(parts(named(v2(one))), 0);
    assert_eq!(parts(hybrid(single("kka vex", 9), one)), 0);
    // In a directory of the same name, or with a second name that a program may take for the directory
    assert_eq!(parts(named(v1(one))), 1);
    assert_eq!(parts(named(v2(&[one[0], ("z", 9)]))), 2);
    assert_eq!(parts(beside(single("kka vex", 9), "quo")), 2);
    assert_eq!(parts(beside(named(v2(&[("quo", 9)])), "quo")), 1);
}

/// No file lies in it, so the torrent still counts as one of a single file. Its name is a string of the torrent all the same.
#[test]
fn an_empty_directory_beside_a_file_alone_is_read() {
    for empty in ["aab", "zorb"] {
        let mut tree = v2(&[("kka vex", 9)]);
        let Out::Dict(files) = tree.get_mut(&b"file tree"[..]).unwrap() else {
            panic!("no tree")
        };
        files.insert(Cow::Borrowed(empty.as_bytes()), Out::Dict(Dict::new()));
        let (r, seen) = both_of(&Out::Dict(with(tree, "name", text("kka vex"))).encode());
        assert_eq!(r.files.len(), 1);
        for part in [empty, "kka vex"] {
            assert!(seen.contains(&(Place::Component { depth: 0 }, part.into())));
        }
    }
}

/// Some programs know only the plain key. What the file is by that name must not be lost, and the filter reads it.
#[test]
fn what_the_other_spelling_says_of_a_file_is_kept() {
    use crate::code::Code;
    let kept = |d: Dict| {
        let (r, seen) = both_of(&Out::Dict(d).encode());
        assert!(goes_through_the_pipe(&r));
        for name in ["Tide.exe", "Tide.mkv"] {
            assert!(seen.iter().any(|s| s.1 == name.as_bytes()), "{name}");
        }
        r
    };
    let program = Beside::Runs(Code::Program);
    let two = |a, b| with(v1_file(a, 9), "path.utf-8", path(b));
    let named = |a, b| with(single(a, 9), "name.utf-8", text(b));
    let (exe, mkv) = ("Tide.exe", "Tide.mkv");
    let tree = |name, d: Dict| hybrid(d, &[(name, 9)]);
    let alone = with(v2(&[(mkv, 9)]), "name", text(exe));
    for (d, path, beside) in [
        (v1_of(vec![two(exe, mkv)]), mkv, program),
        (v1_of(vec![two(mkv, exe)]), exe, Beside::Nothing),
        (named(exe, mkv), mkv, program),
        (named(mkv, exe), exe, Beside::Nothing),
        // The tree has one spelling and the list another
        (tree(mkv, v1_of(vec![two(exe, mkv)])), mkv, program),
        (tree(exe, v1_of(vec![two(exe, mkv)])), exe, Beside::Nothing),
        (tree(mkv, named(exe, mkv)), mkv, program),
        (tree(exe, named(exe, mkv)), mkv, program),
        (with(alone, "name.utf-8", text(mkv)), mkv, program),
    ] {
        let r = kept(d);
        assert_eq!(
            (r.files[0].path.as_str(), r.files[0].beside),
            (path, beside)
        );
    }
    // An old encoding beside UTF-8 says the same
    let old = with(v1_file("?", 9), "path", list([text(b"\x96\xe9.exe")]));
    let r = record(v1_of(vec![with(old, "path.utf-8", path("夜.exe"))]));
    assert_eq!(r.files[0].beside, Beside::Same);
    // Marks in either count
    let turned = two("Tide \u{202e}3pm.exe", "Tide.exe");
    assert!(record(v1_of(vec![turned])).files[0].oddities.backwards);
    let r = record(named("Tide \u{202e}3pm.exe", "Tide.exe"));
    assert!(r.oddities.backwards && goes_through_the_pipe(&r));
}

/// Asked too early, this filter would say yes: the word stands in the string shown last.
#[test]
fn the_filter_is_asked_when_it_has_read_everything() {
    let d = with(single("a", 1), "x-key", Out::Int(1));
    let last = Out::Dict(with(d, "x-quokka", Out::Int(1))).encode();
    let mut filter = Joined::of("quokka");
    let answer = parse(&last).unwrap().filter(&mut filter).err();
    assert_eq!(answer, Some(Refused));
    assert_eq!(filter.whole.last().unwrap()[0], "x-quokka");
    assert!(
        parse(&last)
            .unwrap()
            .filter(&mut Joined::of("marmot"))
            .is_ok()
    );
}

#[test]
fn a_word_is_found_however_it_is_cut_up() {
    let refused = |d: Dict| {
        let bytes = Out::Dict(d).encode();
        let info = parse(&bytes).unwrap();
        info.filter(&mut Joined::of("quokka")).is_err()
    };
    for name in [
        "a quokka",
        "quo/kka",
        "quo\\kka",
        "\u{202e}akkouq",
        "\u{202e}ak/kouq\u{202c} salt",
        "\u{2067}kka\u{61c}quo\u{2069}",
        "\u{202b}kka\u{200f}quo",
        "\u{2067}kka\u{61c}\u{202e}quo\u{202c}",
    ] {
        assert!(refused(single(name, 1)), "{name}");
        assert!(refused(with(v1(&[("a", 1)]), "name", text(name))), "{name}");
        let one = with(v1_file("a", 1), "path", list([text("d"), text(name)]));
        assert!(refused(v1_of(vec![one])), "{name}");
    }
    // Over the parts of a path, and also when other files come in between
    assert!(refused(v1(&[("quo/kka", 1)])));
    assert!(refused(v2(&[("quo/aaa", 1), ("quo/kka", 1)])));
    let between = with(v1_file("x/y", 1), "path.utf-8", path("quo/kka"));
    assert!(refused(v1_of(vec![v1_file("quo/aaa", 1), between])));
    for good in ["akkouq", "quo kka"] {
        assert!(!refused(single(good, 1)), "{good}");
    }
    // Parts of two paths make no word
    assert!(!refused(v1(&[("quo/aaa", 1), ("kka", 1)])));
}

/// Every whole path of both spellings can be put together from what the filter is shown.
#[test]
fn paths_can_be_put_together_again() {
    let files = [
        ("a/b/1", "a/b/1"),
        ("a/b/2", "a/ä/2"),
        ("a/b/3", "a/ä/3"),
        ("c", "a/ä/4/5"),
        ("a/b/3", "a"),
        ("a/b/3/4", "a/ä/3"),
    ];
    let d = v1_of(
        files
            .iter()
            .map(|(a, b)| with(v1_file(a, 1), "path.utf-8", path(b)))
            .collect(),
    );
    let bytes = Out::Dict(d).encode();
    let mut filter = Joined::of("");
    drop(parse(&bytes).unwrap().filter(&mut filter).unwrap());
    let whole: HashSet<_> = filter.whole.iter().map(|w| w[0].as_str()).collect();
    for p in files.iter().flat_map(|(a, b)| [a, b]) {
        assert!(whole.contains(p), "{p}");
    }
    // Nothing is made up from parts that do not belong together
    for w in &whole {
        let real = |p: &&str| *p == *w || p.starts_with(&format!("{w}/"));
        assert!(*w == "Glass Road" || files.iter().flat_map(|(a, b)| [a, b]).any(real));
    }
}

#[test]
fn both_hashes_are_known_before_anything_is_read() {
    let bytes = Out::Dict(hybrid(v1(&[("a", 1)]), &[("a", 1)])).encode();
    let dict = fetched(&bytes, sha1(&bytes));
    let hashes = Unfiltered::parse(&dict, MAX).unwrap().hashes;
    let both = both_hashes(&dict);
    assert_eq!(both, [sha1(&bytes), sha256(&bytes).short()]);
    assert_eq!((hashes.key(), hashes.other()), (both[0], Some(both[1])));
}

/// Whichever hash it is met under later, it is known as refused.
#[test]
fn a_refused_torrent_leaves_two_marks() {
    let key = InstallKey::new([7; 32]);
    let bytes = b"not an info dict";
    let hashes = [sha1(bytes), sha256(bytes).short()];
    let want = hashes.map(|hash| Mark::of(&key, &hash));
    assert_ne!(want[0], want[1]);
    for asked in hashes {
        assert_eq!(Mark::both(&key, &fetched(bytes, asked)), want);
    }
}

#[test]
fn nothing_comes_back_from_a_filter_that_refuses() {
    let bytes = Out::Dict(with(single("a", 1), "source", text("b"))).encode();
    let mut no = Seen(Vec::new(), false);
    assert_eq!(parse(&bytes).unwrap().filter(&mut no).err(), Some(Refused));
    // It is asked once it has read all of it
    let places: Vec<_> = no.0.iter().map(|s| s.0).collect();
    assert_eq!(places, [Place::Name, Place::Other]);
}

/// `encode` cannot write a key twice, so this is done to the bytes.
#[test]
fn a_repeated_key_is_refused_wherever_sift_reads() {
    let twice = |d: Dict, once: &str| {
        let bytes = Out::Dict(d).encode();
        assert!(parse(&bytes).is_ok());
        let at = bytes
            .windows(once.len())
            .position(|w| w == once.as_bytes())
            .expect(once);
        let mut more = bytes.clone();
        more.splice(at..at, once.bytes());
        parse(&more).map(drop)
    };
    let extra = with(single("a", 1), "x-key", text("b"));
    let extra = with(extra, "name.utf-8", text("c"));
    for once in ["4:name1:a", "10:name.utf-81:c", "5:x-key1:b", "6:lengthi1e"] {
        assert_eq!(twice(extra.clone(), once), Err(Refusal::Repeated), "{once}");
    }
    for once in ["6:lengthi1e", "4:pathl1:be"] {
        assert_eq!(
            twice(v1(&[("b", 1)]), once),
            Err(Refusal::Repeated),
            "{once}"
        );
    }
    let tree = v2(&[("b", 1)]);
    assert_eq!(twice(tree.clone(), "6:lengthi1e"), Err(Refusal::Repeated));
    let whole = Out::Dict(dict([("b", leaf(1, 0))])).encode();
    let whole = String::from_utf8(whole[1..whole.len() - 1].to_vec()).unwrap();
    assert_eq!(twice(tree.clone(), &whole), Err(Refusal::Repeated));
    // A file and a directory of one name, and what keys out of order could hide
    let of = |inside: &str| {
        let bytes = Out::Dict(tree.clone()).encode();
        let new = String::from_utf8_lossy(&bytes).replace(&whole, inside);
        parse(new.as_bytes()).map(drop)
    };
    let file = "d0:d6:lengthi0eee";
    assert_eq!(of(&format!("1:a{file}1:bd1:a{file}e")), Ok(()));
    let both = format!("1:a{file}1:ad1:a{file}e");
    assert_eq!(of(&both), Err(Refusal::Repeated));
    let hidden = format!("1:a{file}1:b{file}1:ad1:a{file}e");
    assert_eq!(of(&hidden), Err(Refusal::Malformed));
}

#[test]
fn keys_out_of_order_are_tolerated() {
    let bytes = Out::Dict(single("a", 1)).encode();
    let turned = String::from_utf8(bytes).unwrap().replace("6:lengthi1e", "");
    let turned = format!("{}6:lengthi1ee", &turned[..turned.len() - 1]);
    assert!(parse(turned.as_bytes()).is_ok());
}

#[test]
fn what_is_missing_or_of_the_wrong_kind() {
    let one = || single("a", 1);
    let many = || v1(&[("a", 1)]);
    let two = || v2(&[("a", 1)]);
    let n = || Out::Int(1);
    for d in [
        without(one(), "name"),
        with(one(), "name", n()),
        with(one(), "name.utf-8", n()),
        without(one(), "piece length"),
        with(one(), "piece length", text("1")),
        with(one(), "pieces", n()),
        without(one(), "length"),
        with(one(), "length", text("1")),
        with(one(), "files", list([])),
        with(with(many(), "files", list([])), "pieces", text("")),
        with(many(), "files", n()),
        with(many(), "files", list([n()])),
        with(two(), "length", n()),
        with(two(), "file tree", n()),
        with(two(), "file tree", Out::Dict(Dict::new())),
        without(two(), "file tree"),
        with(two(), "meta version", text("2")),
        with(one(), "file tree", tree(&[("a", 1)])),
    ] {
        assert_eq!(refusal(d), Refusal::Malformed);
    }
    for f in [
        without(v1_file("a", 1), "path"),
        without(v1_file("a", 1), "length"),
        with(v1_file("a", 1), "path", list([])),
        with(v1_file("a", 1), "path", n()),
        with(v1_file("a", 1), "path", list([n()])),
        with(v1_file("a", 1), "path.utf-8", n()),
    ] {
        assert_eq!(refusal(v1_of(vec![f])), Refusal::Malformed);
    }
    let bad = |file: Out<'static>| refusal(with(two(), "file tree", file));
    let node = |inside: Dict| Out::Dict(dict([("a", Out::Dict(inside))]));
    let good = || dict([("length", n()), ("pieces root", text([1; 32]))]);
    accepted(with(
        two(),
        "file tree",
        node(dict([("", Out::Dict(good()))])),
    ));
    for file in [
        // A file at the root without a name
        Out::Dict(dict([("", Out::Dict(good()))])),
        Out::Dict(dict([("", leaf(1, 1))])),
        Out::Dict(dict([("a", n())])),
        node(dict([("", n())])),
        // A file and a directory at once
        node(dict([("", Out::Dict(good())), ("b", leaf(1, 1))])),
        node(dict([("", Out::Dict(without(good(), "length")))])),
        node(dict([("", Out::Dict(without(good(), "pieces root")))])),
        node(dict([(
            "",
            Out::Dict(with(good(), "pieces root", text([1; 31]))),
        )])),
        node(dict([("", Out::Dict(with(good(), "pieces root", n())))])),
    ] {
        assert_eq!(bad(file), Refusal::Malformed);
    }
    for bytes in [&b"le"[..], b"i1e", b"4:name"] {
        assert_eq!(parse(bytes).err(), Some(Refusal::Malformed));
    }
    assert_eq!(
        parse(b"d4:name").err(),
        Some(Refusal::Bencode(bencode::Error::Truncated))
    );
}

#[test]
fn versions() {
    accepted(with(single("a", 1), "meta version", Out::Int(1)));
    for n in [0, 3, -2] {
        let d = with(v2(&[("a", 1)]), "meta version", Out::Int(n));
        assert_eq!(refusal(d), Refusal::Version);
    }
}

#[test]
fn a_key_nobody_depends_on_may_be_of_the_wrong_kind() {
    let mut d = single("a", 1);
    for key in [
        "source",
        "publisher",
        "publisher-url",
        "similar",
        "collections",
    ] {
        d = with(d, key, Out::Int(1));
    }
    let r = record(with(d, "private", text("1")));
    assert_eq!((r.source, r.publisher, r.publisher_url), (None, None, None));
    assert_eq!((r.similar, r.collections, r.private), (0, 0, false));
    assert!(r.other_keys.is_empty());

    let d = with(
        single("a", 1),
        "similar",
        list([text([1; 20]), text([2; 20])]),
    );
    let r = record(with(d, "collections", list([text("tidal")])));
    assert_eq!((r.similar, r.collections), (2, 1));
}

#[test]
fn sizes_that_do_not_go_together() {
    let int = |n: i64| Out::Int(n);
    for d in [
        with(single("a", 1), "length", int(-1)),
        with(single("a", 1), "piece length", int(0)),
        with(single("a", 1), "piece length", int(-1)),
        with(single("a", 1), "pieces", text([0; 19])),
        with(single("a", 1), "pieces", text([0; 21])),
        with(single("a", 1), "pieces", text([0; 40])),
        with(single("a", 1), "pieces", text([])),
        with(v2(&[("a", 1)]), "piece length", int(8192)),
        with(v2(&[("a", 1)]), "piece length", int(16_385)),
    ] {
        assert_eq!(refusal(d), Refusal::Sizes);
    }
    accepted(with(v2(&[("a", 1)]), "piece length", int(1 << 62)));
    accepted(single("a", 0));

    // One piece holds as much as there can be, and one byte more overflows
    let most = i64::MAX as u64;
    let huge = |a, b| {
        let d = with(v1(&[]), "piece length", int(i64::MAX));
        let files = [v1_file("a", a), v1_file("b", b)].map(Out::Dict);
        with(with(d, "files", list(files)), "pieces", text([0; 20]))
    };
    assert_eq!(record(huge(most - 1, 1)).derived.total, most);
    assert_eq!(refusal(huge(most, 1)), Refusal::Sizes);
    assert_eq!(refusal(huge(most, most)), Refusal::Sizes);
    accepted(v2(&[("a", most - 1), ("b", 1)]));
    assert_eq!(refusal(v2(&[("a", most), ("b", 1)])), Refusal::Sizes);
}

#[test]
fn padding_fills_a_gap_or_is_an_ordinary_file() {
    let marked = |p: &str, n| with(v1_file(p, n), "attr", text("p"));
    let named = "_____padding_file_0_if you see this";
    let x = ".pad/16374";
    let of = |files: Vec<Dict>| {
        let r = record(v1_of(files));
        (r.files.len(), r.padding)
    };
    let first = || v1_file("a", 10);
    assert_eq!(of(vec![first(), marked(x, PIECE - 10)]), (1, 1));
    assert_eq!(of(vec![first(), v1_file(x, PIECE - 10)]), (1, 1));
    assert_eq!(of(vec![first(), v1_file(named, PIECE - 10)]), (1, 1));
    assert_eq!(
        of(vec![first(), v1_file(&format!("d/{named}"), PIECE - 10)]),
        (1, 1)
    );
    // Not up to the end of a piece, longer than one can be, empty: anything could be hidden this way
    assert_eq!(of(vec![first(), marked(x, 5)]), (2, 0));
    assert_eq!(of(vec![first(), marked(x, 2 * PIECE - 10)]), (2, 0));
    assert_eq!(of(vec![v1_file("a", PIECE), marked(x, PIECE)]), (2, 0));
    assert_eq!(of(vec![v1_file("a", PIECE), marked(x, 0)]), (2, 0));
    assert_eq!(
        of(vec![first(), v1_file("x_____padding_file_", PIECE - 10)]),
        (2, 0)
    );
    // Nothing but padding is no torrent
    let gap = |n| with(marked(x, n), "length", Out::Int(n as i64));
    let r = v1_of(vec![gap(PIECE - 1)]);
    assert_eq!(record(r).files.len(), 1);
    let half = with(v1_of(vec![gap(1)]), "piece length", Out::Int(2));
    assert_eq!(record(half).files.len(), 1);
}

/// The mark and the name of padding keep nothing out of the record that a system could run or that a program shows.
#[test]
fn what_only_claims_to_be_padding_is_kept_and_says_so() {
    let kept = |file: Dict| {
        let r = record(v1_of(vec![v1_file("glass.mkv", 10), file]));
        assert_eq!((r.files.len() as u32) + r.padding, 2);
        r.files.get(1).map(|f| f.attributes.padding)
    };
    let fill = |p: &str| v1_file(p, PIECE - 10);
    let marked = |p: &str| with(fill(p), "attr", text("p"));
    assert_eq!(kept(marked("setup.exe")), Some(true));
    assert_eq!(kept(marked("setup")), Some(true));
    assert_eq!(kept(fill("setup")), Some(false));
    // Named so and too short to fill anything
    assert_eq!(kept(v1_file(".pad/7", 5)), Some(true));
    for (name, left_out) in [
        (".pad/0", true),
        (".pad/12345678901234567890", true),
        (".pad/123456789012345678901", false),
        (".pad/1_16374", true),
        (".____padding_file/0", true),
        ("_____padding_file_7_see 0.85 or later____", true),
        ("_____padding_file_7_见到0.85或以上版本____", true),
        ("d/_____padding_file_7_", true),
        ("_____padding_file_7", true),
        ("_____padding_file_7_a.exe", false),
        ("_____padding_file_7_a.exe ", false),
        ("_____padding_file_7_a.exe.", false),
        ("_____padding_file_7_a.e\\xe \\", false),
        ("_____padding_file_7_a.exe\u{202e}", false),
        ("_____padding_file_x_a", false),
        ("_____padding_file__a", false),
    ] {
        assert_eq!(kept(marked(name)), (!left_out).then_some(true), "{name}");
    }
    for name in [
        ".pad/setup",
        ".pad/7.exe",
        ".pad/",
        "pad/7",
        "d/.pad/7",
        ".pad/7/8",
        ".pad/1_2_3",
        ".pad/1_",
        ".pad/_1",
        ".pad/1_a",
        ".pad/1_2.exe",
        ".pad/1/_2",
        ".____padding_file/setup",
        ".____padding_file/1_2",
        ".____padding_file/7.exe",
        "d/.____padding_file/7",
        "____padding_file/7",
        "7",
    ] {
        assert_eq!(kept(fill(name)), Some(false), "{name}");
    }
    // One that is said to be a program, and one with a second name that is no padding's
    assert_eq!(kept(with(fill(".pad/7"), "attr", text("px"))), Some(true));
    let two = with(marked(".pad/7"), "path.utf-8", path("setup.exe"));
    assert_eq!(kept(two), Some(true));
    let two = with(marked("setup.exe"), "path.utf-8", path(".pad/7"));
    assert_eq!(kept(two), Some(true));
    let two = with(marked(".pad/7"), "path.utf-8", path(".pad/8"));
    assert_eq!(kept(two), None);

    // Its place in the torrent is known
    let d = v1_of(vec![v1_file("a", 10), marked("setup.exe")]);
    let bytes = Out::Dict(d).encode();
    let info = parse(&bytes).unwrap().filter(&mut Joined::of("")).unwrap();
    assert_eq!(info.spans()[1].file, Some(1));
}

/// BEP 47 lets a symlink go without a length and padding without a path.
#[test]
fn symlinks_and_padding_may_say_less() {
    let link = with(without(v1_file("b", 0), "length"), "attr", text("l"));
    let r = record(v1_of(vec![v1_file("a", 9), link]));
    assert_eq!(paths(&r), [("a", 9), ("b", 0)]);
    let link = dict([("", Out::Dict(dict([("attr", text("l"))])))]);
    let d = with(
        v2(&[]),
        "file tree",
        Out::Dict(dict([("b", Out::Dict(link))])),
    );
    assert_eq!(paths(&record(d)), [("b", 0)]);

    let nameless = |n| without(v1_file("", n), "path");
    let marked = |n| with(nameless(n), "attr", text("p"));
    let of = |f| v1_of(vec![v1_file("a", 9), f]);
    let r = record(of(marked(PIECE - 9)));
    assert_eq!((r.files.len(), r.padding), (1, 1));
    // Nobody could say what this is
    assert_eq!(refusal(of(marked(5))), Refusal::Malformed);
    assert_eq!(refusal(of(nameless(PIECE - 9))), Refusal::Malformed);
}

#[test]
fn private_is_any_number_but_zero() {
    for (n, want) in [(0, false), (1, true), (2, true), (-1, true)] {
        let r = record(with(single("a", 1), "private", Out::Int(n)));
        assert_eq!(r.private, want, "{n}");
    }
}

/// For a hybrid the v1 half says it, whatever the tree looks like.
#[test]
fn a_hybrid_with_a_list_of_one_file_is_not_a_single_one() {
    let d = with(v1(&[("one", 9)]), "name", text("one"));
    assert!(!record(hybrid(d, &[("one", 9)])).single);
}

#[test]
fn attributes_are_kept() {
    let r = record(v1_of(vec![
        with(v1_file("a", 1), "attr", text("xh")),
        with(v1_file("b", 0), "attr", text("l")),
        with(v1_file("c", 0), "attr", Out::Int(1)),
    ]));
    let a: Vec<_> = r
        .files
        .iter()
        .map(|f| {
            (
                f.attributes.executable,
                f.attributes.hidden,
                f.attributes.symlink,
            )
        })
        .collect();
    assert_eq!(
        a,
        [
            (true, true, false),
            (false, false, true),
            (false, false, false)
        ]
    );
    let r = record(with(single("a", 1), "attr", text("x")));
    assert!(r.files[0].attributes.executable);
}

#[test]
fn a_hostile_path_stays_a_piece_of_text() {
    let parts = ["..", "..", "C:\\harbor", "a/b\0", "<i>", "\x1b[2J", ""];
    let file = with(v1_file("", 1), "path", list(parts.map(text)));
    let r = record(v1_of(vec![file]));
    assert_eq!(
        r.files[0].path,
        "../../C:\\harbor/a\u{fffd}b\u{fffd}/<i>/\u{fffd}[2J/"
    );
    assert!(r.files[0].oddities.control && !r.oddities.control);
    // An empty first part leaves its separator
    let file = with(v1_file("", 1), "path", list(["", "a"].map(text)));
    assert_eq!(record(v1_of(vec![file])).files[0].path, "/a");
}

#[test]
fn files_share_directories_only_where_they_are_the_same() {
    let files = [
        ("a/b/1", 1),
        ("a/b/2", 1),
        ("a/c/b/1", 1),
        ("b/b/1", 1),
        ("b", 1),
        ("b/b/1", 1),
        ("b/b", 1),
        ("b/b/1/2", 1),
    ];
    let bytes = Out::Dict(v1(&files)).encode();
    let mut seen = Seen(Vec::new(), true);
    let info = parse(&bytes).unwrap().filter(&mut seen).unwrap();
    assert_eq!(paths(&info.record()), files);
    // a b 1, 2, c b 1, b b 1, (b), b 1, -, 1 2: a directory still open is not shown again
    let shown = seen.0.iter().filter(|s| s.0 != Place::Name).count();
    assert_eq!(shown, 14);
}

// Every limit of SPEC 13 that applies here: what just fits, and one more

#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!((MAX_DICT, MAX_VALUES), (16_777_216, 2_097_152));
    assert_eq!((MAX_NAME, MAX_COMPONENT, MAX_DEPTH), (1024, 1024, 32));
    assert_eq!((MAX_FILES, MAX_PARTS), (100_000, 524_288));
    assert_eq!((MAX_EXTRA, MAX_OTHER_KEYS), (512, 16));
}

#[test]
fn limit_on_parts_of_paths() {
    // 32 parts each, none shared
    let of = |parts: usize| {
        let file = |n: usize, deep: usize| {
            let first = if n.is_multiple_of(2) { "a" } else { "b" };
            let all = std::iter::once(first).chain(vec!["c"; deep - 1]);
            let p = list(all.map(text));
            Out::Dict(dict([("length", Out::Int(0)), ("path", p)]))
        };
        let mut files: Vec<_> = (0..parts / 32).map(|n| file(n, 32)).collect();
        if !parts.is_multiple_of(32) {
            files.push(file(parts / 32, parts % 32));
        }
        Out::Dict(with(v1(&[]), "files", list(files))).encode()
    };
    let read = |parts| parse_within(&of(parts), MAX_DICT).map(drop);
    assert_eq!(read(MAX_PARTS), Ok(()));
    assert_eq!(read(MAX_PARTS + 1), Err(Refusal::TooManyParts));
}

#[test]
fn limit_on_values() {
    let read = |n| {
        let d = with(single("a", 1), "x", list((0..n).map(|_| Out::Int(1))));
        parse_within(&Out::Dict(d).encode(), MAX_DICT).map(drop)
    };
    // The dict itself, and five keys with their values
    let most = MAX_VALUES - 11;
    assert_eq!(read(most), Ok(()));
    let too_many = Refusal::Bencode(bencode::Error::TooManyItems);
    assert_eq!(read(most + 1), Err(too_many));
}

#[test]
fn limit_on_the_dict() {
    let bytes = Out::Dict(single("a", 1)).encode();
    let parse = |max| parse_within(&bytes, max).map(drop);
    assert_eq!(parse(bytes.len()), Ok(()));
    let too_large = Err(Refusal::Bencode(bencode::Error::TooLarge));
    assert_eq!(parse(bytes.len() - 1), too_large);
    // Whatever the settings say
    let huge = Out::Dict(with(single("a", 1), "x", text(vec![0; MAX_DICT]))).encode();
    let parse = parse_within(&huge, usize::MAX).map(drop);
    assert_eq!(parse, too_large);
}

#[test]
fn limits_on_names_and_paths() {
    let long = |n| "a".repeat(n);
    accepted(single(&long(MAX_NAME), 1));
    assert_eq!(refusal(single(&long(MAX_NAME + 1), 1)), Refusal::LongName);
    for key in ["name", "name.utf-8"] {
        // Whichever of the two is kept
        let d = with(single("a", 1), "name.utf-8", text("a"));
        let d = with(d, key, text(long(MAX_NAME + 1)));
        assert_eq!(refusal(d), Refusal::LongName);
    }
    let deep = |n| vec!["a"; n].join("/");
    for make in [v1, v2] {
        accepted(make(&[(&long(MAX_COMPONENT), 1)]));
        let one_more = long(MAX_COMPONENT + 1);
        assert_eq!(refusal(make(&[(&one_more, 1)])), Refusal::LongComponent);
        let dir = one_more + "/b";
        assert_eq!(refusal(make(&[(&dir, 1)])), Refusal::LongComponent);
        accepted(make(&[(&deep(MAX_DEPTH), 1)]));
        assert_eq!(
            refusal(make(&[(&deep(MAX_DEPTH + 1), 1)])),
            Refusal::TooDeep
        );
    }
    let beside = with(v1_file(&deep(MAX_DEPTH + 1), 1), "path.utf-8", path("a"));
    assert_eq!(refusal(v1_of(vec![beside])), Refusal::TooDeep);
    // Far deeper than the reader of bencode allows
    let mut nested = b"d4:name1:a9:file tree".to_vec();
    nested.extend(b"d1:a".repeat(200_000));
    let parsed = parse_within(&nested, MAX).err();
    assert_eq!(parsed, Some(Refusal::Bencode(bencode::Error::TooDeep)));
}

#[test]
fn limits_on_the_other_strings() {
    let long = |n| text(vec![b'a'; n]);
    for key in ["source", "publisher", "publisher-url"] {
        accepted(with(single("a", 1), key, long(MAX_EXTRA)));
        let d = with(single("a", 1), key, long(MAX_EXTRA + 1));
        assert_eq!(refusal(d), Refusal::LongExtra);
    }
    let keys = |n: usize, long: usize| {
        let mut d = single("a", 1);
        d.extend((0..n).map(|k| (Cow::Owned(format!("{k:0long$}").into()), Out::Int(1))));
        d
    };
    assert_eq!(
        record(keys(MAX_OTHER_KEYS, 9)).other_keys.len(),
        MAX_OTHER_KEYS
    );
    assert_eq!(refusal(keys(MAX_OTHER_KEYS + 1, 9)), Refusal::TooManyKeys);
    accepted(keys(1, MAX_EXTRA));
    assert_eq!(refusal(keys(1, MAX_EXTRA + 1)), Refusal::LongExtra);
}

#[test]
fn limit_on_files() {
    let names: Vec<_> = (0..=MAX_FILES).map(|n| format!("{n:06}")).collect();
    let files: Vec<_> = names.iter().map(|n| (n.as_str(), 0)).collect();
    for make in [v1, v2] {
        assert_eq!(record(make(&files[1..])).files.len(), MAX_FILES);
        assert_eq!(refusal(make(&files)), Refusal::TooManyFiles);
    }
    // Padding does not count
    let mut padded = Vec::new();
    for n in &names[1..] {
        padded.push(v1_file(n, 1));
        padded.push(with(v1_file(".pad/1", 1), "attr", text("p")));
    }
    let d = with(v1(&[]), "piece length", Out::Int(2));
    let d = with(d, "pieces", text(vec![0; MAX_FILES * 20]));
    let d = with(d, "files", list(padded.into_iter().map(Out::Dict)));
    let bytes = Out::Dict(d).encode();
    let info = parse_within(&bytes, MAX_DICT).unwrap();
    let r = info.filter(&mut Seen(Vec::new(), true)).unwrap().record();
    assert_eq!((r.files.len(), r.padding as usize), (MAX_FILES, MAX_FILES));
    assert!(goes_through_the_pipe(&r));
}

/// A tree names a directory once and a list names it for each file, so only a tree can say much with little.
#[test]
fn limit_on_all_paths_written_out() {
    let long = "a".repeat(MAX_COMPONENT);
    let dir = vec![long.as_str(); MAX_DEPTH - 1].join("/");
    let each = dir.len() + 5;
    let files = |n: usize| {
        let names: Vec<_> = (0..n).map(|n| format!("{dir}/{n:04}")).collect();
        v2(&names.iter().map(|n| (n.as_str(), 0)).collect::<Vec<_>>())
    };
    let fit = MAX / (each + 1);
    let bytes = Out::Dict(files(fit)).encode();
    assert!(bytes.len() < 40_000, "{}", bytes.len());
    assert!(parse(&bytes).is_ok());
    assert_eq!(refusal(files(MAX / each + 1)), Refusal::LongPaths);
}

#[test]
fn nothing_of_a_torrent_shows_in_debug_or_errors() {
    let secret = "Tessaly";
    let d = with(single(&format!("{secret}.mkv"), 1), "source", text(secret));
    let bytes = Out::Dict(with(d, secret, Out::Int(1))).encode();
    let info = parse(&bytes).unwrap();
    let mut shown = format!("{info:?}");
    let info = info.filter(&mut Seen(Vec::new(), true)).unwrap();
    let r = info.record();
    shown += &format!("{info:?} {r:?} {r:#?} {:?} {:?}", r.files, r.derived);
    shown += &format!(
        "{:?} {:?} {:?}",
        r.hashes, r.derived.extensions, r.derived.guesses
    );
    shown += &format!("{:?}", V2Hash(*b"TessalyTessalyTessalyTessaly1234"));
    // In hex too
    let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    assert!(!shown.to_lowercase().contains(&hex), "{shown}");
    assert!(
        !shown.contains(secret) && !shown.contains("84") && !shown.contains("mkv"),
        "{shown}"
    );
}

#[test]
fn every_refusal_says_something_of_its_own() {
    use Refusal::*;
    let all = [
        WrongKind,
        Bencode(bencode::Error::Truncated),
        Malformed,
        Repeated,
        Version,
        Sizes,
        TwoLists,
        LongName,
        LongComponent,
        TooDeep,
        TooManyFiles,
        LongPaths,
        TooManyParts,
        LongExtra,
        TooManyKeys,
    ];
    let words: HashSet<_> = all.iter().map(|r| r.to_string()).collect();
    assert_eq!(words.len(), all.len());
}

/// Good torrents with bytes changed, cut and doubled at random: no panic, and never a string the filter did not see.
#[test]
fn damaged_dicts_do_no_harm() {
    let files = [("a/one.mkv", 20_000), ("a/two", 5), ("b", 1)];
    let list = v1_of(vec![
        v1_file("a/one.mkv", 20_000),
        with(v1_file(".pad/12768", 2 * PIECE - 20_000), "attr", text("p")),
        with(v1_file("a/two", 5), "path.utf-8", path("a/two")),
        v1_file("b", 1),
    ]);
    // Aligned only at the first file: a hybrid that agrees, whatever its pieces are
    let seeds = [
        Out::Dict(hybrid(list, &files)).encode(),
        Out::Dict(with(v2(&files), "source", text("tidal"))).encode(),
        Out::Dict(with(single("Night.2019", 9), "name.utf-8", text("Ä"))).encode(),
    ];
    seeds.iter().for_each(|s| drop(both_of(s)));
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let mut good = 0;
    for turn in 0..60_000 {
        let mut b = seeds[turn % 3].clone();
        for _ in 0..=random(3) {
            let at = random(b.len());
            let end = at + random(b.len() - at).min(40);
            match random(4) {
                0 => b[at] = random(256) as u8,
                1 => b[at] = b"0123456789deil:/"[random(16)],
                2 => drop(b.drain(at..end)),
                _ => {
                    let copy = b[at..end].to_vec();
                    b.splice(at..at, copy);
                }
            }
            if b.is_empty() {
                b.push(b'd');
            }
        }
        if parse(&b).is_ok() {
            both_of(&b);
            good += 1;
        }
    }
    assert!(good > 1000, "{good}");
}

/// How long each step takes for the largest torrents there can be. By hand, for the numbers in the issue:
/// `cargo test --release -p sift-core -- --ignored --nocapture measure`
#[test]
#[ignore = "prints times, checks nothing"]
fn measure() {
    let name = |n: usize| {
        format!(
            "part {:02}/disc {:03}/Night Harbor {n:06}.mkv",
            n / 10_000,
            n / 100
        )
    };
    let names: Vec<_> = (0..MAX_FILES).map(name).collect();
    let files: Vec<_> = names.iter().map(|n| (n.as_str(), 1 << 20)).collect();
    // Pieces as large as that many bytes need, or the hashes alone would fill the dict
    let large = |d| with(d, "piece length", Out::Int(16 << 20));
    let list = large(with(v1(&files), "pieces", text(vec![7; 6250 * 20])));
    // One path of nearly 32 KB with as many small files as the limit on paths lets through
    let deep = vec!["a".repeat(MAX_COMPONENT); MAX_DEPTH - 1].join("/");
    let deep: Vec<_> = (0..500).map(|n| format!("{deep}/{n}")).collect();
    let deep = v2(&deep.iter().map(|n| (n.as_str(), 0)).collect::<Vec<_>>());
    // Nothing but the smallest values
    let small = with(single("a", 1), "x", list_of_empty(1_300_000));
    for (what, d) in [
        ("v1 list", list),
        ("v2 tree", large(v2(&files))),
        ("deep tree", deep),
        ("small values", small),
    ] {
        let bytes = Out::Dict(d).encode();
        let mut best = [std::time::Duration::MAX; 3];
        for _ in 0..10 {
            let start = std::time::Instant::now();
            let info = parse_within(&bytes, MAX_DICT).unwrap();
            let parsed = start.elapsed();
            let info = info.filter(&mut Pass(0)).unwrap();
            let shown = start.elapsed();
            let record = info.record();
            let all = start.elapsed();
            drop(record);
            for (b, t) in best.iter_mut().zip([parsed, shown - parsed, all - shown]) {
                *b = t.min(*b);
            }
        }
        println!(
            "{what}: {} bytes; parse, show, record: {best:?}",
            bytes.len()
        );
    }
}

/// Reads and keeps nothing.
pub(crate) struct Pass(pub(crate) usize);

impl Filter for Pass {
    fn read(&mut self, _: Place, ways: [&[u8]; 5]) {
        self.0 += ways.iter().map(|w| w.len()).sum::<usize>();
    }

    fn passes(&mut self) -> bool {
        self.0 > 0
    }
}

fn list_of_empty(n: usize) -> Out<'static> {
    list((0..n).map(|_| Out::Dict(Dict::new())))
}

/// By hand: `cargo test --release -p sift-core -- --ignored --nocapture time_of_marks`
#[test]
#[ignore = "prints times, checks nothing"]
fn time_of_marks_for_direction() {
    let deep = "\u{202b}\u{202a}".repeat(60) + &"a1 ".repeat(200);
    let wide = "\u{2067}a.\u{2069}1".repeat(100);
    for (what, part) in [("deep", deep), ("wide", wide)] {
        let bytes = Out::Dict(v1_of(
            (0..4_000)
                .map(|n| v1_file(&format!("{part}/{n}.exe"), 1))
                .collect(),
        ))
        .encode();
        let start = std::time::Instant::now();
        let info = parse(&bytes).unwrap().filter(&mut Joined::of("")).unwrap();
        let read = start.elapsed();
        let start = std::time::Instant::now();
        std::hint::black_box(info.record());
        let all = bytes.len();
        println!(
            "{what}: {:?} for the record of {all} bytes, {read:?} for reading",
            start.elapsed()
        );
    }
}
