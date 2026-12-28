use super::*;
use crate::{code::Code, identity::Print};

fn file(path: &str, length: u64) -> File {
    File {
        path: path.into(),
        length,
        attributes: Attributes::default(),
        oddities: Oddities::default(),
        beside: crate::code::Beside::Same,
    }
}

#[test]
fn endings() {
    for (path, want) in [
        ("a/Night.Harbor.MKV", Some("mkv")),
        ("a.tar.gz", Some("gz")),
        ("a.b/readme", None),
        (".hidden", None),
        ("a.", None),
        ("a.r00", Some("r00")),
        ("Vol. 2 of it", None),
        ("a.abcdefgh", Some("abcdefgh")),
        ("a.abcdefghi", None),
        ("a.кит", None),
        ("", None),
    ] {
        assert_eq!(extension(path).as_deref(), want, "{path}");
    }
}

#[test]
fn sums_and_the_largest() {
    let d = describe(
        "x",
        &[
            file("a/b/c.mkv", 5),
            file("d.MKV", 9),
            file("e.mkv", 9),
            file("f.txt", 90 - 23 - 60),
            file("g", 1),
        ],
    );
    assert_eq!((d.total, d.largest, d.depth), (31, 1, 3));
    let endings: Vec<_> = d
        .extensions
        .iter()
        .map(|e| (e.name.as_str(), e.files, e.bytes))
        .collect();
    assert_eq!(endings, [("mkv", 3, 23), ("txt", 1, 7)]);
}

#[test]
fn only_so_many_endings_are_kept_and_the_frequent_first() {
    let mut files: Vec<_> = (0..100).map(|n| file(&format!("f.e{n:02}"), 1)).collect();
    files.push(file("f.e99", 1));
    let e = describe("x", &files).extensions;
    assert_eq!(e.len(), MAX_EXTENSIONS);
    assert_eq!((e[0].name.as_str(), e[1].name.as_str()), ("e99", "e00"));
}

#[test]
fn hashes_a_torrent_is_known_by() {
    let (v1, v2) = (InfoHash([1; 20]), V2Hash([2; 32]));
    let short = InfoHash([2; 20]);
    assert_eq!((Hashes::V1(v1).key(), Hashes::V1(v1).other()), (v1, None));
    assert_eq!(
        (Hashes::V2(v2).key(), Hashes::V2(v2).other()),
        (short, None)
    );
    let both = Hashes::Hybrid(v1, v2);
    assert_eq!((both.key(), both.other()), (v1, Some(short)));
}

/// Every field set to something of its own.
pub(super) fn full() -> Record {
    let mut odd = file("a \u{fffd}/Glass.Harbour.2019.1080p-Quill.mkv", 40_000);
    odd.attributes.symlink = true;
    let mut all = file("read me.bat", 3);
    all.attributes = Attributes {
        executable: true,
        hidden: true,
        symlink: false,
        padding: true,
    };
    let files = vec![odd, all, file("", 0)];
    let name = "Glass Harbour 2019 1080p x264-Quill".to_owned();
    Record {
        hashes: Hashes::Hybrid(InfoHash([1; 20]), V2Hash([2; 32])),
        single: false,
        padding: 1,
        piece_length: 16_384,
        piece_count: 4,
        private: true,
        source: Some("ü".to_owned()),
        publisher: Some(String::new()),
        publisher_url: Some("example.org".to_owned()),
        other_keys: vec!["x-one".to_owned(), "x-two".to_owned()],
        similar: 5,
        collections: 6,
        dict_size: 700,
        oddities: Oddities {
            direction: true,
            backwards: false,
            control: false,
        },
        derived: describe(&name, &files),
        identities: [
            Print::V1([5; 16]),
            Print::V2([6; 16]),
            Print::Sha256([7; 32]),
        ]
        .map(|id| Identity { file: 1, id })
        .to_vec(),
        halves_differ: true,
        name,
        files,
    }
}

fn bytes_of(r: &Record) -> Vec<u8> {
    let mut w = Writer::default();
    r.write(&mut w, usize::MAX).unwrap();
    w.0.to_vec()
}

/// As the pipe reads it: nothing may be left over.
fn read(bytes: &[u8]) -> Option<Record> {
    let mut r = Reader::new(bytes);
    Record::read(&mut r).filter(|_| r.left() == 0)
}

/// Whether the keeper gets it.
pub(crate) fn passes(r: &Record) -> bool {
    let back = read(&bytes_of(r));
    // Whatever comes back is what was sent, with what follows from it worked out again
    if let Some(back) = &back {
        let derived = describe(&r.name, &r.files);
        assert!(
            *back
                == Record {
                    derived,
                    ..r.clone()
                }
        );
    }
    // The store holds a record to the same as the pipe, whichever way it came
    let stored = r.to_store().and_then(|s| {
        let again = Record::from_store(&s.head, &s.list)?;
        assert!(again.to_store() == Some(s));
        Some(again)
    });
    assert!(stored == back);
    back.is_some()
}

/// What the rest relies on, asked in another way than `read` does.
pub(super) fn assert_sound(r: &Record) {
    let clean = |text: &str, max: usize| {
        let mut again = String::new();
        crate::text::clean(text.as_bytes(), |c| again.push(c));
        assert_eq!(again, text);
        assert!(text.len() <= 3 * max);
    };
    clean(&r.name, MAX_NAME);
    let others = [&r.source, &r.publisher, &r.publisher_url];
    let others = others.into_iter().flatten().chain(&r.other_keys);
    others.for_each(|s| clean(s, MAX_EXTRA));
    assert!(r.other_keys.len() <= MAX_OTHER_KEYS);
    assert!((1..=MAX_FILES).contains(&r.files.len()));
    for f in &r.files {
        assert!(f.path.split('/').count() <= MAX_DEPTH);
        f.path
            .split('/')
            .for_each(|part| clean(part, MAX_COMPONENT));
    }
    let total: u128 = r.files.iter().map(|f| u128::from(f.length)).sum();
    assert!(total <= i64::MAX as u128);
    assert_eq!(u128::from(r.derived.total), total);
    assert!(
        r.files
            .iter()
            .all(|f| f.length <= r.files[r.derived.largest as usize].length)
    );
    assert!(r.piece_length > 0 && r.dict_size as usize <= MAX_DICT);
    assert!(r.derived == describe(&r.name, &r.files));
}

#[test]
fn a_record_comes_back_as_it_was() {
    assert!(passes(&full()));
    let v1 = Hashes::V1(InfoHash([3; 20]));
    for (hashes, padding, piece_count) in
        [(v1, 0, 3), (v1, 3, 4), (Hashes::V2(V2Hash([4; 32])), 0, 4)]
    {
        let r = Record {
            hashes,
            padding,
            piece_count,
            private: false,
            source: None,
            other_keys: Vec::new(),
            identities: Vec::new(),
            halves_differ: false,
            ..full()
        };
        assert!(passes(&r));
    }
    assert!(passes(&crate::testkit::record("Glass Harbour", 0)));
}

/// So that no two bits or numbers are mixed up in the same way by both sides.
#[test]
fn the_bytes_of_a_record_are_these() {
    let mut r = crate::testkit::record("ab", 7);
    r.single = false;
    r.private = true;
    r.publisher = Some("p".to_owned());
    r.other_keys = vec!["k".to_owned()];
    (r.similar, r.collections) = (8, 9);
    r.files[0].attributes.hidden = true;
    r.oddities.direction = true;
    r.oddities.backwards = true;
    r.files[0].oddities.direction = true;
    r.files[0].beside = Beside::Runs(Code::Installer);
    let want = [
        &[1][..],
        &[1; 20],
        &[0b1010],
        &[0b011],
        &[0; 4],
        &[0, 0, 0, 0, 1, 0, 0, 0],
        &[1, 0, 0, 0, 0, 0, 0, 0],
        &[8, 0, 0, 0, 9, 0, 0, 0, 100, 0, 0, 0],
        &[2, 0, 0, 0, b'a', b'b'],
        &[1, 0, 0, 0, b'p'],
        &[1, 1, 0, 0, 0, b'k'],
        &[1, 0, 0, 0],
        &[7, 0, 0, 0, 0, 0, 0, 0, 0b1_0010, 3, 2, 0, 0, 0, b'a', b'b'],
        &[0],
    ];
    assert_eq!(bytes_of(&r), want.concat());
}

/// A crawler that lies about what follows from the names and lengths is not heard: it cannot even say it.
#[test]
fn what_is_derived_is_worked_out_again() {
    let mut lie = full();
    lie.derived = describe("Other", &[file("b.exe", 1)]);
    lie.derived.largest = 99;
    assert!(bytes_of(&lie) == bytes_of(&full()));
    assert!(read(&bytes_of(&lie)) == Some(full()));
}

#[test]
fn a_record_cut_short_or_with_more_behind_it_is_refused() {
    let mut bytes = bytes_of(&full());
    for n in 0..bytes.len() {
        assert!(read(&bytes[..n]).is_none(), "{n}");
    }
    bytes.push(0);
    assert!(read(&bytes).is_none());
}

/// Each byte set to each value, and noise.
#[test]
fn no_change_gives_a_record_that_breaks_a_rule() {
    let bytes = bytes_of(&full());
    let mut read_all_the_same = 0;
    let mut look = |bytes: &[u8]| {
        if let Some(r) = read(bytes) {
            assert_sound(&r);
            // One way only to write each record
            assert!(bytes_of(&r) == bytes);
            read_all_the_same += 1;
        }
    };
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        for with in 1..=255 {
            changed[at] = bytes[at] ^ with;
            look(&changed);
        }
    }
    let mut n = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..50_000 {
        let mut changed = bytes.clone();
        for _ in 0..3 {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            changed[(n >> 32) as usize % bytes.len()] = n as u8;
        }
        look(&changed);
    }
    // Another letter in a name is another torrent
    assert!(read_all_the_same > 10_000, "{read_all_the_same}");
}

#[test]
fn a_record_that_no_info_dict_gives_is_refused() {
    let big = i64::MAX as u64;
    let v1 = |f: fn(&mut Record)| {
        let mut r = full();
        r.hashes = Hashes::V1(InfoHash([1; 20]));
        r.identities.clear();
        r.halves_differ = false;
        r.piece_length = 10_000;
        r.piece_count = 5;
        f(&mut r);
        r
    };
    let v2 = |f: fn(&mut Record)| {
        let mut r = full();
        r.hashes = Hashes::V2(V2Hash([1; 32]));
        r.identities.remove(0);
        r.halves_differ = false;
        r.padding = 0;
        f(&mut r);
        r
    };
    let long = |n| "x".repeat(n);
    let lengths = |a, b| {
        let mut r = v1(|r| r.piece_length = i64::MAX as u64);
        (r.padding, r.piece_count) = (0, 1);
        (r.files[0].length, r.files[1].length) = (a, b);
        r
    };
    let path = |p: String| {
        let mut r = full();
        r.files[2].path = p;
        r
    };
    let with = |f: &dyn Fn(&mut Record)| {
        let mut r = full();
        f(&mut r);
        r
    };
    let one = |f: fn(&mut Record)| {
        let mut r = crate::testkit::record("Glass", 7);
        f(&mut r);
        r
    };
    for (n, (r, good)) in [
        // Text
        (with(&|r| r.name = long(MAX_NAME)), true),
        (with(&|r| r.name = long(MAX_NAME + 1)), false),
        (with(&|r| r.name = "\u{fffd}".repeat(MAX_NAME)), true),
        (with(&|r| r.name = "a/b".to_owned()), false),
        (with(&|r| r.name = "a\u{202e}b".to_owned()), false),
        (with(&|r| r.source = Some(long(MAX_EXTRA))), true),
        (with(&|r| r.source = Some(long(MAX_EXTRA + 1))), false),
        (with(&|r| r.publisher = Some("\0".to_owned())), false),
        (with(&|r| r.publisher_url = Some("\n".to_owned())), false),
        (
            with(&|r| r.other_keys = vec![long(MAX_EXTRA); MAX_OTHER_KEYS]),
            true,
        ),
        (with(&|r| r.other_keys[1] = long(MAX_EXTRA + 1)), false),
        (with(&|r| r.other_keys[1] = "\u{feff}".to_owned()), false),
        // What was taken out of them. A control character leaves a mark, and what writes backwards turns the direction
        (with(&|r| r.oddities.backwards = true), true),
        (with(&|r| r.files[0].oddities.control = true), true),
        (with(&|r| r.files[1].oddities.control = true), false),
        (with(&|r| r.files[1].oddities.backwards = true), false),
        (with(&|r| r.oddities.control = true), false),
        (one(|r| r.oddities.direction = true), false),
        (
            one(|r| {
                r.oddities.direction = true;
                r.files[0].oddities.direction = true;
            }),
            true,
        ),
        // What the other name says must be something else
        (with(&|r| r.files[0].beside = Beside::Nothing), false),
        (
            with(&|r| r.files[0].beside = Beside::Runs(Code::Link)),
            true,
        ),
        (
            with(&|r| {
                r.files[0].path = "a.exe".to_owned();
                r.files[0].beside = Beside::Nothing;
            }),
            true,
        ),
        (
            with(&|r| {
                r.files[0].path = "a.exe".to_owned();
                r.files[0].beside = Beside::Runs(Code::Program);
            }),
            false,
        ),
        // Paths
        (path(long(MAX_COMPONENT)), true),
        (path(long(MAX_COMPONENT + 1)), false),
        (
            path([long(MAX_COMPONENT), "a\tb".to_owned()].join("/")),
            false,
        ),
        (
            path(["\u{fffd}".repeat(MAX_COMPONENT).as_str(); MAX_DEPTH].join("/")),
            true,
        ),
        (path(["x"; MAX_DEPTH].join("/")), true),
        (path(["x"; MAX_DEPTH + 1].join("/")), false),
        (with(&|r| r.files.clear()), false),
        // Sums
        (lengths(big, 0), true),
        (lengths(big - 1, 1), true),
        (lengths(big, 1), false),
        (lengths(big + 1, 0), false),
        (lengths(u64::MAX, 1), false),
        // Comes round to nothing in 64 bits
        (
            with(&|r| {
                *r = lengths(i64::MAX as u64, i64::MAX as u64);
                (r.files[2].length, r.piece_count) = (2, 0);
            }),
            false,
        ),
        // Pieces of a v1 torrent: 40,003 bytes, and one padding file of 1 to 9,999
        (v1(|_| {}), true),
        (v1(|r| r.piece_count = 6), true),
        (v1(|r| r.piece_count = 7), false),
        (v1(|r| r.piece_count = 4), false),
        (v1(|r| r.piece_length = 40_004), false),
        (v1(|r| (r.piece_length, r.piece_count) = (40_004, 1)), true),
        (v1(|r| (r.piece_length, r.piece_count) = (40_003, 2)), true),
        (
            v1(|r| (r.padding, r.piece_length, r.piece_count) = (0, 40_003, 2)),
            false,
        ),
        // The one padding file has at least a byte, and at most one less than a piece
        (v1(|r| (r.piece_length, r.piece_count) = (40_003, 1)), false),
        (v1(|r| (r.piece_length, r.piece_count) = (40_002, 2)), true),
        (v1(|r| (r.piece_length, r.piece_count) = (40_002, 3)), false),
        (v1(|r| r.padding = 3), true),
        (v1(|r| r.padding = 4), false),
        (v1(|r| r.piece_length = 0), false),
        (
            v1(|r| (r.piece_length, r.piece_count) = (i64::MAX as u64 + 1, 1)),
            false,
        ),
        (v1(|r| r.dict_size = 100), true),
        (v1(|r| r.dict_size = 99), false),
        // Of the others
        (v2(|_| {}), true),
        (v2(|r| r.piece_count = 3), false),
        (v2(|r| r.padding = 1), false),
        (v2(|r| r.dict_size = 6), true),
        (v2(|r| (r.piece_length, r.piece_count) = (8192, 6)), false),
        (v2(|r| (r.piece_length, r.piece_count) = (16_385, 4)), false),
        (
            with(&|r| (r.piece_length, r.piece_count) = (16_385, 4)),
            false,
        ),
        (with(&|r| r.piece_count = 5), false),
        (with(&|r| r.dict_size = MAX_DICT as u32), true),
        (with(&|r| r.dict_size = MAX_DICT as u32 + 1), false),
        (with(&|r| r.similar = 700), true),
        (with(&|r| r.similar = 701), false),
        (with(&|r| r.collections = 701), false),
        // Its identities, which are looked at in `identity/tests.rs`
        (with(&|r| r.identities.clear()), true),
        (with(&|r| r.identities[0].file = 0), false),
        // Only the halves of a hybrid can differ, and only between two files
        (v1(|r| r.halves_differ = true), false),
        (v2(|r| r.halves_differ = true), false),
        (
            one(|r| {
                r.hashes = Hashes::Hybrid(InfoHash([1; 20]), V2Hash([1; 32]));
                r.piece_length = 16_384;
            }),
            true,
        ),
        (
            one(|r| {
                r.hashes = Hashes::Hybrid(InfoHash([1; 20]), V2Hash([1; 32]));
                r.piece_length = 16_384;
                r.halves_differ = true;
            }),
            false,
        ),
        // One file that is the torrent
        (one(|_| {}), true),
        (one(|r| r.files[0].path = "Road".to_owned()), false),
        (one(|r| r.name = "Road".to_owned()), false),
        (one(|r| r.files.push(file("Glass", 0))), false),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(passes(&r), good, "line {n}");
    }
}

/// The count comes before what it counts. Believed, it would take memory for up to 4 billion files.
#[test]
fn a_count_is_held_to_what_is_there() {
    let count = |n: u32, behind: usize| {
        let bytes = [&n.to_le_bytes()[..], &vec![0; behind]].concat();
        how_many_files(&mut Reader::new(&bytes))
    };
    assert_eq!(count(2, 2 * FILE_BYTES), Some(2));
    assert_eq!(count(2, 2 * FILE_BYTES - 1), None);
    assert_eq!(count(0, FILE_BYTES), None);
    assert_eq!(count(u32::MAX, 1 << 20), None);
    let most = MAX_FILES as u32;
    assert_eq!(count(most, MAX_FILES * FILE_BYTES), Some(MAX_FILES));
    assert_eq!(count(most + 1, (MAX_FILES + 1) * FILE_BYTES), None);
}

#[test]
fn as_many_files_as_there_may_be_and_no_more() {
    let mut r = crate::testkit::record("Glass Harbour", 0);
    r.single = false;
    r.files = vec![file("a", 0); MAX_FILES];
    assert!(passes(&r));
    r.files.push(file("a", 0));
    assert_eq!(r.write(&mut Writer::default(), usize::MAX), Err(TooLong));

    let mut r = full();
    r.other_keys = vec![String::new(); MAX_OTHER_KEYS + 1];
    assert_eq!(r.write(&mut Writer::default(), usize::MAX), Err(TooLong));
    // Written by a crawler that does not keep to it
    r.other_keys.pop();
    let mut bytes = bytes_of(&r);
    let at = bytes
        .windows(5)
        .position(|w| w == [16, 0, 0, 0, 0])
        .unwrap();
    bytes[at] = 17;
    bytes.splice(at + 1..at + 1, [0; 4]);
    assert!(read(&bytes).is_none());
}

/// Refused before it takes the memory, and whole.
#[test]
fn a_record_that_is_too_long_is_not_written() {
    let r = full();
    let paths: usize = r.files.iter().map(|f| FILE_BYTES + f.path.len()).sum();
    let mut w = Writer::default();
    assert_eq!(r.write(&mut w, paths - 1), Err(TooLong));
    assert_eq!(w.0.capacity(), 0);
    assert_eq!(r.write(&mut w, paths), Ok(()));
}

/// The longest one of each part, so that what `longest` promises the pipe is true.
#[test]
fn the_longest_record_is_as_long_as_reckoned() {
    let grown = |n| "\u{fffd}".repeat(n);
    let mut r = full();
    r.name = grown(MAX_NAME);
    for s in [&mut r.source, &mut r.publisher, &mut r.publisher_url] {
        *s = Some(grown(MAX_EXTRA));
    }
    r.other_keys = vec![grown(MAX_EXTRA); MAX_OTHER_KEYS];
    let prints = [
        Print::V1([0; 16]),
        Print::V2([0; 16]),
        Print::Sha256([0; 32]),
    ];
    r.identities = (0..identity::MAX_FILES_KNOWN as u32)
        .flat_map(|file| prints.map(|id| Identity { file, id }))
        .collect();
    r.identities.push(Identity {
        file: 0,
        id: Print::Sha1([0; 20]),
    });
    let paths: usize = r.files.iter().map(|f| FILE_BYTES + f.path.len()).sum();
    let head = bytes_of(&r).len() - paths;
    assert!((HEAD_BYTES - 256..=HEAD_BYTES).contains(&head), "{head}");
    assert_eq!(longest(10), HEAD_BYTES + MAX_FILES * FILE_BYTES + 30);
}

#[test]
fn every_text_of_a_record_is_wiped() {
    let r = full();
    let mut want = vec![
        "Glass Harbour 2019 1080p x264-Quill",
        "ü",
        "",
        "example.org",
        "Glass Harbour",
        "Quill",
        "x-one",
        "x-two",
        "a \u{fffd}/Glass.Harbour.2019.1080p-Quill.mkv",
        "read me.bat",
        "",
        "mkv",
        "bat",
    ];
    want.sort_unstable();
    let mut texts: Vec<_> = r.texts().collect();
    texts.sort_unstable();
    assert_eq!(texts, want);
}

/// How long the largest records take each way. By hand, for the numbers in the issue:
/// `cargo test --release -p sift-core -- --ignored --nocapture time_of`
#[test]
#[ignore = "prints times, checks nothing"]
fn time_of_the_largest() {
    let long = "Glass Harbour ".repeat(10);
    let grown = "\u{fffd}".repeat(45);
    for (what, stem, end) in [
        (
            "paths of 47 bytes",
            "part 01/disc 001/Night Harbor Road ",
            ".flac",
        ),
        ("paths of 150 bytes", &*long, ".flac"),
        ("paths that are no text", &*grown, ""),
        ("each a kind of its own", "", ".x"),
    ] {
        let mut r = crate::testkit::record("Glass Harbour", 0);
        r.single = false;
        r.files = (0..MAX_FILES)
            .map(|n| match stem {
                "" => file(&format!("a{end}{n:06}"), 1 << 20),
                _ => file(&format!("{stem}{n:06}{end}"), 1 << 20),
            })
            .collect();
        (r.piece_length, r.piece_count, r.dict_size) = (16 << 20, 6250, 4 << 20);
        r.derived = describe(&r.name, &r.files);
        let mut best = [std::time::Duration::MAX; 2];
        let mut size = 0;
        for _ in 0..10 {
            let start = std::time::Instant::now();
            let mut w = Writer::default();
            r.write(&mut w, crate::pipe::MAX_RECORD).unwrap();
            best[0] = best[0].min(start.elapsed());
            size = w.0.len();
            let start = std::time::Instant::now();
            assert!(read(&w.0).is_some());
            best[1] = best[1].min(start.elapsed());
        }
        println!("{what}: {size} bytes; write, read: {best:?}");
    }
}
