use super::*;
use crate::{
    info::tests::{Dict, Pass, both_of, dict, list, parse_within, path, text, with},
    record::{Attributes, Record, V2Hash, describe},
};
use sha1::Sha1;
use sift_wire::{encode::Out, id::InfoHash};
use std::{borrow::Cow, cell::RefCell, collections::HashSet};

const PIECE: usize = 1 << 15;
const V1: u8 = 1;
const V2: u8 = 2;
const HYBRID: u8 = 3;

thread_local! {
    /// How many identities this thread wiped.
    static WIPED: RefCell<usize> = const { RefCell::new(0) };
}

/// Called by `wipe`, since nobody may look at memory once it was given back.
pub(crate) fn wiped(identities: &[Identity]) {
    let zero = Print::Sha256([0; 32]);
    assert!(identities.iter().all(|i| i.file == 0 && i.id == zero));
    WIPED.with_borrow_mut(|n| *n += identities.len());
}

/// Bytes that stand for a file, others for each seed.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut n = seed.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..len)
        .map(|_| {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            (n >> 32) as u8
        })
        .collect()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as usize % n
    }
}

#[derive(Clone)]
struct Source {
    path: String,
    bytes: Vec<u8>,
    attr: &'static str,
}

fn file(path: &str, bytes: Vec<u8>) -> Source {
    Source {
        path: path.to_owned(),
        bytes,
        attr: "",
    }
}

/// What fills the rest of a piece, zeros as BEP 47 has it, under a name that programs give to it or another.
fn fill(name: &str, len: usize) -> Source {
    Source {
        attr: "p",
        ..file(name, vec![0; len])
    }
}

/// With padding behind each file, the last one included or not.
fn padded(files: &[Source], piece: usize, last: bool) -> Vec<Source> {
    let mut out = Vec::new();
    for (n, f) in files.iter().enumerate() {
        out.push(f.clone());
        let gap = f.bytes.len().next_multiple_of(piece) - f.bytes.len();
        if gap > 0 && (last || n + 1 < files.len()) {
            out.push(fill(&format!(".pad/{gap}"), gap));
        }
    }
    out
}

/// The root of BEP 52, from its text: blocks of 16 KiB, and zeros in the place of the blocks that are missing up to the
/// next power of two.
fn root(bytes: &[u8]) -> [u8; 32] {
    let blocks = bytes.len().div_ceil(16_384).next_power_of_two();
    let mut row = vec![[0; 32]; blocks];
    for (leaf, block) in row.iter_mut().zip(bytes.chunks(16_384)) {
        *leaf = Sha256::digest(block).into();
    }
    while row.len() > 1 {
        row = row
            .chunks(2)
            .map(|two| Sha256::digest(two.concat()).into())
            .collect();
    }
    row[0]
}

fn pieces(bytes: &[u8], piece: usize) -> Vec<u8> {
    bytes.chunks(piece).flat_map(Sha1::digest).collect()
}

fn info(files: &[Source], piece: usize, kind: u8) -> Dict {
    let mut d = dict([
        ("name", text("Glass Road")),
        ("piece length", Out::Int(piece as i64)),
    ]);
    if kind & V1 != 0 {
        let all: Vec<_> = files.iter().flat_map(|f| f.bytes.clone()).collect();
        d = with(d, "pieces", text(pieces(&all, piece)));
        let one = |f: &Source| {
            Out::Dict(dict([
                ("length", Out::Int(f.bytes.len() as i64)),
                ("path", path(&f.path)),
                ("attr", text(f.attr)),
            ]))
        };
        d = with(d, "files", list(files.iter().map(one)));
    }
    if kind & V2 != 0 {
        let mut tree = Dict::new();
        for f in files.iter().filter(|f| !f.path.starts_with(".pad/")) {
            let mut one = dict([
                ("length", Out::Int(f.bytes.len() as i64)),
                ("attr", text(f.attr)),
            ]);
            if !f.bytes.is_empty() {
                one = with(one, "pieces root", text(root(&f.bytes)));
            }
            let leaf = Out::Dict(dict([("", Out::Dict(one))]));
            let key = Cow::Owned(f.path.clone().into_bytes());
            assert!(tree.insert(key, leaf).is_none());
        }
        d = with(
            with(d, "meta version", Out::Int(2)),
            "file tree",
            Out::Dict(tree),
        );
    }
    d
}

/// Goes through the filter, and through the pipe.
fn made(d: Dict) -> Record {
    both_of(&Out::Dict(d).encode()).0
}

fn record(files: &[Source], piece: usize, kind: u8) -> Record {
    made(info(files, piece, kind))
}

fn single(f: &Source, piece: usize) -> Record {
    made(dict([
        ("name", text(&f.path)),
        ("piece length", Out::Int(piece as i64)),
        ("length", Out::Int(f.bytes.len() as i64)),
        ("pieces", text(pieces(&f.bytes, piece))),
    ]))
}

/// What the file of this name is known by.
fn prints(r: &Record, path: &str) -> Vec<Print> {
    let at = r.files.iter().position(|f| f.path == path).expect("there");
    r.identities
        .iter()
        .filter(|i| i.file as usize == at)
        .map(|i| i.id)
        .collect()
}

fn all_prints(r: &Record) -> HashSet<Print> {
    r.identities.iter().map(|i| i.id).collect()
}

fn hash16(parts: &[&[u8]]) -> [u8; 16] {
    Sha256::digest(parts.concat())[..16].try_into().unwrap()
}

#[test]
fn the_same_bytes_under_another_name() {
    let tool = bytes(1, 3 * PIECE + 5);
    let a = [
        file("Quill.exe", tool.clone()),
        file("read me", bytes(2, 9)),
    ];
    let b = [
        file("Amber.txt", bytes(3, 77)),
        file("Night Harbor.scr", tool.clone()),
        file("Orbit.txt", bytes(4, PIECE)),
    ];
    for kind in [V1, V2, HYBRID] {
        let one = record(&padded(&a, PIECE, true), PIECE, kind);
        let two = record(&padded(&b, PIECE, true), PIECE, kind);
        let same = prints(&one, "Quill.exe");
        assert_eq!(same, prints(&two, "Night Harbor.scr"));
        assert_eq!(same.len(), if kind == HYBRID { 2 } else { 1 });
        // Neither the files beside it, nor its place, nor what the torrent is called
        assert!(one.name == two.name && one.hashes != two.hashes);
    }
    // Every torrent of one file has one, whatever its length
    let renamed = single(&file("Night Harbor.scr", tool.clone()), PIECE);
    let alone = single(&file("Quill.exe", tool), PIECE);
    assert_eq!(all_prints(&alone), all_prints(&renamed));
    assert_eq!(alone.identities.len(), 1);
}

/// A changed byte anywhere, one byte more, one less.
#[test]
fn other_bytes() {
    let tool = bytes(1, 2 * PIECE + 100);
    let mut others: Vec<_> = [0, PIECE, tool.len() - 1]
        .map(|at| {
            let mut b = tool.clone();
            b[at] ^= 1;
            b
        })
        .into();
    others.push([&tool[..], &[0]].concat());
    others.push(tool[..tool.len() - 1].to_vec());
    for kind in [V1, V2] {
        for last in [false, true] {
            let of = |b: &Vec<u8>| {
                let files = padded(&[file("Quill.exe", b.clone())], PIECE, last);
                prints(&record(&files, PIECE, kind), "Quill.exe")
            };
            let mut seen = HashSet::from([of(&tool)]);
            for b in &others {
                assert_eq!(of(b).len(), 1);
                assert!(seen.insert(of(b)));
            }
        }
    }
}

/// With one zero more in the file and one less in the padding, the pieces are the same. Only the length tells.
#[test]
fn a_file_that_goes_on_with_zeros() {
    let tool = bytes(1, PIECE + 100);
    let longer = [&tool[..], &[0]].concat();
    let [a, b] = [tool, longer].map(|b| {
        let r = padded(&[file("Quill.exe", b)], PIECE, true);
        let d = info(&r, PIECE, V1);
        (
            d[&b"pieces"[..]].clone().encode(),
            prints(&made(d), "Quill.exe"),
        )
    });
    assert_eq!(a.0, b.0);
    assert_ne!(a.1, b.1);
}

#[test]
fn another_piece_length_is_missed_in_v1_only() {
    let files = [file("Quill.exe", bytes(1, 5 * PIECE))];
    let of = |piece, kind| prints(&record(&files, piece, kind), "Quill.exe");
    assert_ne!(of(PIECE, V1), of(2 * PIECE, V1));
    assert_eq!(of(PIECE, V2), of(2 * PIECE, V2));
    let (a, b) = (of(PIECE, HYBRID), of(2 * PIECE, HYBRID));
    assert!(a[0] != b[0] && a[1] == b[1]);
    // A file of zeros gives the same hash for every piece, and still
    let zeros = [file("Quill.exe", vec![0; 4 * PIECE])];
    let of = |piece| prints(&record(&zeros, piece, V1), "Quill.exe");
    assert_ne!(of(PIECE), of(2 * PIECE));
}

/// Padding is zeros, and they are in the hash of the last piece. So the same file at the end of a torrent, with nothing
/// behind it, has another print: the hash of a piece with zeros in it cannot be worked out from the one without. Missed,
/// as with another piece length. In a hybrid the root still tells.
#[test]
fn the_last_piece_with_padding_and_without() {
    let tool = file("Quill.exe", bytes(1, PIECE + 100));
    let of = |last, kind| {
        let files = padded(&[file("A.txt", bytes(2, 9)), tool.clone()], PIECE, last);
        prints(&record(&files, PIECE, kind), "Quill.exe")
    };
    let first = padded(&[tool.clone(), file("z.txt", bytes(3, 9))], PIECE, false);
    let first = prints(&record(&first, PIECE, V1), "Quill.exe");
    assert_ne!(of(false, V1), of(true, V1));
    assert_eq!(first, of(true, V1));
    assert_eq!(of(false, V1), prints(&single(&tool, PIECE), "Quill.exe"));
    let (without, padded) = (of(false, HYBRID), of(true, HYBRID));
    assert!(without[0] != padded[0] && without[1] == padded[1]);
    // One that ends with a piece has no such difference
    let whole = file("Quill.exe", bytes(1, 2 * PIECE));
    let last = [fill("a", PIECE), whole.clone()];
    let first = [whole.clone(), file("z.txt", bytes(3, 9))];
    assert_eq!(
        prints(&record(&last, PIECE, V1), "Quill.exe"),
        prints(&record(&first, PIECE, V1), "Quill.exe")
    );
}

#[test]
fn a_file_that_shares_a_piece_has_none_in_v1() {
    let tool = |len| file("Quill.exe", bytes(1, len));
    let other = |len| file("z", bytes(2, len));
    let empty = file("y", Vec::new());
    let mut unmarked = fill("filler", PIECE - 9);
    unmarked.attr = "";
    for (n, (files, want)) in [
        (vec![tool(9)], true),
        (vec![other(1), tool(9)], false),
        (vec![other(PIECE), tool(9)], true),
        (vec![other(PIECE - 1), tool(PIECE + 1)], false),
        (vec![tool(9), other(1)], false),
        (vec![tool(PIECE), other(1)], true),
        (vec![tool(2 * PIECE), other(1)], true),
        // Padding that was left out of the record
        (vec![tool(9), fill(".pad/1", PIECE - 9), other(1)], true),
        // Padding that was kept, since nobody calls it so
        (vec![tool(9), fill("filler", PIECE - 9), other(1)], true),
        (vec![tool(9), fill("filler", 2 * PIECE - 9), other(1)], true),
        (vec![tool(9), fill("filler", 2 * PIECE), other(1)], true),
        (
            vec![tool(9), fill("a", 1), fill("b", PIECE - 10), other(1)],
            true,
        ),
        // Too short, unless nothing comes behind it
        (vec![tool(9), fill("filler", PIECE - 10), other(1)], false),
        (vec![tool(9), fill("filler", PIECE - 10)], true),
        // Not said to be padding
        (vec![tool(9), unmarked, other(1)], false),
        // A file without bytes is in nobody's way
        (vec![tool(9), empty.clone()], true),
        (vec![empty.clone(), tool(9), empty.clone(), other(1)], false),
        (
            vec![tool(9), empty, fill(".pad/1", PIECE - 9), other(1)],
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let has = !prints(&record(&files, PIECE, V1), "Quill.exe").is_empty();
        assert_eq!(has, want, "line {n}");
        // Each file of a v2 torrent begins a piece
        let mut names = HashSet::new();
        let v2: Vec<_> = files
            .into_iter()
            .filter(|f| !f.path.starts_with(".pad") && names.insert(f.path.clone()))
            .collect();
        assert_ne!(prints(&record(&v2, PIECE, V2), "Quill.exe"), []);
    }
}

/// The four ways in which the largest file can lie, and what a weaker kind would do for it (issue #42).
#[test]
fn how_the_largest_file_lies() {
    let of = |files: &[Source], kind| {
        let bytes = Out::Dict(info(files, PIECE, kind)).encode();
        let read = parse_within(&bytes, 64 << 20).unwrap();
        let cleared = read.filter(&mut Pass(0)).unwrap();
        lies(&cleared, &cleared.record())
    };
    let large = |over| {
        file(
            "a large.mkv",
            bytes(1, (LARGE as usize).next_multiple_of(PIECE) + over),
        )
    };
    let small = |len| file("b small.txt", bytes(2, len));
    // It ends with a piece, or the torrent ends with it
    assert_eq!(of(&[large(0), small(9)], V1), Some(Lies::Own));
    assert_eq!(of(&[small(PIECE), large(5)], V1), Some(Lies::Own));
    assert_eq!(
        of(&[large(5), fill(".pad/1", PIECE - 5), small(9)], V1),
        Some(Lies::Own)
    );
    // The next one begins in its last piece
    assert_eq!(of(&[large(5), small(9)], V1), Some(Lies::ButTheEnd));
    assert_eq!(of(&[small(9), large(0)], V1), Some(Lies::Inside));
    // Without a last piece nothing would be left of a file this short, and small ones have none anyway
    assert_eq!(
        of(&[file("x.exe", bytes(3, 100)), small(9)], V1),
        Some(Lies::Other)
    );
    assert_eq!(
        of(&[small(PIECE + 5), file("c.txt", bytes(4, 7))], V1),
        Some(Lies::Other)
    );
    // A hybrid by its v1 half
    let padded = [large(5), fill(".pad/1", PIECE - 5), small(9)];
    assert_eq!(of(&padded, HYBRID), Some(Lies::Own));
    assert_eq!(of(&[large(5), small(9)], V2), None);
}

/// What claims to be padding and may be something else is a file like any other.
#[test]
fn a_program_that_is_called_padding_has_one() {
    let mut tool = file("Quill.exe", bytes(1, 9));
    tool.attr = "p";
    let kept = record(&[file("a", bytes(2, PIECE)), tool], PIECE, V1);
    assert!(kept.files[1].attributes.padding);
    assert_eq!(prints(&kept, "Quill.exe").len(), 1);
}

/// The attack that the v2 print of a hybrid is open to: the root of a genuine installer, and the pieces of something else
/// of the same length. A client that knows only v1 downloads the something else.
#[test]
fn a_hybrid_can_claim_the_root_of_another_file() {
    let genuine = file("setup.exe", bytes(1, 2 * PIECE + 100));
    let other = file("setup.exe", bytes(2, 2 * PIECE + 100));
    let torrent = |f: &Source| padded(&[f.clone(), file("z.txt", bytes(3, 9))], PIECE, true);
    let honest = record(&torrent(&genuine), PIECE, HYBRID);
    let mixed = made(halves(&torrent(&other), &torrent(&genuine)));

    let (a, b) = (prints(&honest, "setup.exe"), prints(&mixed, "setup.exe"));
    assert_eq!(a[1], b[1]);
    // What gives it away beside an honest one, and what a client of v1 gets
    assert_ne!(a[0], b[0]);
    let v1 = prints(&record(&torrent(&other), PIECE, V1), "setup.exe");
    assert_eq!(b[..1], v1);
    // Alone it cannot be told
    assert!(!mixed.halves_differ);
}

/// The same attack seen from outside, with every case of SPEC 5.1 in which nothing shows.
#[test]
fn two_hybrids_that_contradict_each_other() {
    let (long, even) = (2 * PIECE + 100, 2 * PIECE);
    let build = |seed, len, piece, behind: bool, last| {
        let mut files = vec![file("setup.exe", bytes(seed, len))];
        files.extend(behind.then(|| file("z.txt", bytes(3, 9))));
        padded(&files, piece, last)
    };
    let honest =
        |len, piece, behind, last| record(&build(1, len, piece, behind, last), piece, HYBRID);
    let mixed = |len, behind, last| {
        let [v1, v2] = [2, 1].map(|seed| build(seed, len, PIECE, behind, last));
        made(halves(&v1, &v2))
    };
    let shared = |a: &Record, b: &Record| {
        let [a, b] = [a, b].map(|r| {
            *prints(r, "setup.exe")
                .iter()
                .find(|p| p.kind() == 2)
                .unwrap()
        });
        assert!(a == b);
        a
    };
    let says = |a: &Record, b: &Record| {
        let id = shared(a, b);
        assert_eq!(contradict(a, b, &id), contradict(b, a, &id));
        // One of the other kind never says so
        let v1 = prints(a, "setup.exe")[0];
        assert!(v1.kind() != 1 || !contradict(a, b, &v1));
        contradict(a, b, &id)
    };
    // Something behind it in both, or an end on a boundary
    assert!(says(
        &honest(long, PIECE, true, true),
        &mixed(long, true, true)
    ));
    assert!(says(
        &honest(long, PIECE, true, false),
        &mixed(long, true, true)
    ));
    assert!(says(
        &honest(even, PIECE, false, false),
        &mixed(even, false, false)
    ));
    assert!(says(
        &honest(even, PIECE, true, true),
        &mixed(even, false, false)
    ));
    // The last of a torrent: with padding or without, honest ones differ too
    let (with, without) = (
        honest(long, PIECE, false, true),
        honest(long, PIECE, false, false),
    );
    assert!(prints(&with, "setup.exe")[0] != prints(&without, "setup.exe")[0]);
    assert!(!says(&with, &without));
    assert!(!says(&with, &honest(long, PIECE, true, true)));
    assert!(!says(&with, &mixed(long, false, true)));
    // The same torrent twice, and another piece length
    assert!(!says(
        &honest(long, PIECE, true, true),
        &honest(long, PIECE, true, true)
    ));
    assert!(!says(
        &honest(long, 2 * PIECE, true, true),
        &mixed(long, true, true)
    ));
    // A torrent of one kind has nothing to compare
    let v2 = record(&build(1, long, PIECE, true, false), PIECE, V2);
    assert!(!says(&v2, &mixed(long, true, true)));
    // Another file
    let other = Print::V2([9; 16]);
    assert!(!contradict(
        &honest(long, PIECE, true, true),
        &mixed(long, true, true),
        &other
    ));
}

/// A hybrid with the piece hashes of the first files and the tree of the second.
fn halves(v1: &[Source], v2: &[Source]) -> Dict {
    let pieces = info(v1, PIECE, V1)[&b"pieces"[..]].clone();
    with(info(v2, PIECE, HYBRID), "pieces", pieces)
}

/// Two files of one torrent that agree in one half and not in the other.
#[test]
fn halves_that_contradict_each_other_within_a_torrent() {
    let len = PIECE + 100;
    let [a, b, c, d] = [("a", 1), ("b", 1), ("c", 2), ("d", 3)]
        .map(|(name, seed)| file(&format!("{name}.exe"), bytes(seed, len)));
    let files = [a.clone(), b.clone(), c.clone(), d.clone()];
    let named = |f: &Source, path: &str| file(path, f.bytes.clone());
    let differ = |v1: &[Source], v2: &[Source], last| {
        let [v1, v2] = [v1, v2].map(|f| padded(f, PIECE, last));
        made(halves(&v1, &v2)).halves_differ
    };
    // Honest, with two files that are the same, also where the last one ends without padding
    assert!(!differ(&files, &files, true));
    let twice = [d.clone(), named(&d, "e.exe")];
    assert!(!differ(&twice, &twice, false));
    // The same root for a and b, and other pieces
    let v1 = [a.clone(), named(&c, "b.exe"), named(&a, "c.exe"), d.clone()];
    assert!(differ(&v1[..2], &files[..2], true));
    assert!(differ(&v1, &files, true));
    // Also when they do not stand side by side
    let v1 = [a.clone(), named(&d, "b.exe"), c.clone()];
    let v2 = [a.clone(), named(&d, "b.exe"), named(&a, "c.exe")];
    assert!(differ(&v1, &v2, true));
    // The same pieces for c and d, and other roots
    let v1 = [a, b, c.clone(), named(&c, "d.exe")];
    assert!(differ(&v1, &files, true));
    // Two lengths can have the same pieces: one goes on with a zero
    let tool = bytes(1, len);
    let longer = [&tool[..], &[0]].concat();
    let honest = [file("a.exe", tool), file("b.exe", longer)];
    assert!(!differ(&honest, &honest, true));
}

#[test]
fn a_symlink_has_none() {
    let mut link = file("Quill.exe", bytes(1, PIECE));
    link.attr = "l";
    let files = [link, file("z.exe", bytes(2, 9))];
    for kind in [V1, V2, HYBRID] {
        let r = record(&files, PIECE, kind);
        assert!(r.files[0].attributes.symlink);
        assert_eq!(prints(&r, "Quill.exe"), []);
        assert_ne!(prints(&r, "z.exe"), []);
    }
}

#[test]
fn the_hash_of_a_whole_small_file() {
    let known = |r: &Record| -> Vec<Print> {
        let whole = |p: &Print| matches!(p, Print::Sha1(_) | Print::Sha256(_));
        all_prints(r).into_iter().filter(whole).collect()
    };
    for len in [1, 9, 16_383, 16_384, PIECE] {
        let tool = file("Quill.exe", bytes(1, len));
        let sha1 = Print::Sha1(Sha1::digest(&tool.bytes).into());
        let sha256 = Print::Sha256(Sha256::digest(&tool.bytes).into());
        assert_eq!(known(&single(&tool, PIECE)), [sha1], "{len}");
        let files = [tool.clone(), file("z", bytes(2, 9))];
        let small = if len <= 16_384 { vec![sha256] } else { vec![] };
        assert_eq!(known(&record(&files, PIECE, V2)), small, "{len}");
        // Behind the first piece it could be part of a longer one, so only a torrent of one file counts
        let files = padded(&files, PIECE, true);
        assert_eq!(known(&record(&files, PIECE, V1)), []);
        // Padding is in the piece
        let files = padded(&[tool], PIECE, true);
        let want = if len == PIECE { vec![sha1] } else { vec![] };
        assert_eq!(known(&record(&files, PIECE, V1)), want, "{len}");
    }
    let longer = file("Quill.exe", bytes(1, PIECE + 1));
    assert_eq!(known(&single(&longer, PIECE)), []);
    // Both, and four in all
    let r = record(&[file("Quill.exe", bytes(1, 9))], PIECE, HYBRID);
    assert_eq!((known(&r).len(), r.identities.len()), (2, 4));
}

/// The bytes of a print, worked out from the text in the spec. They are in stores: another form is another print.
#[test]
fn a_print_is_made_like_this() {
    let len = 2 * PIECE + 1;
    let b = bytes(1, len);
    let r = record(&[file("Quill.exe", b.clone())], PIECE, HYBRID);
    let number = |n: usize| (n as u64).to_le_bytes();
    let v1 = [
        &b"sift file id v1\n"[..],
        &number(PIECE),
        &number(len),
        &pieces(&b, PIECE),
    ];
    let v2 = [&b"sift file id v2\n"[..], &number(len), &root(&b)];
    let want = [Print::V1(hash16(&v1)), Print::V2(hash16(&v2))];
    assert_eq!(prints(&r, "Quill.exe"), want);
}

/// The same 32 bytes as piece hashes, root and hash of a file, and the same bytes in a print of each kind.
#[test]
fn kinds_never_meet() {
    let bytes = [7; 32];
    let (Print::V1(a), Print::V2(b)) = (Print::v1(9, 9, &bytes), Print::v2(9, &bytes)) else {
        panic!()
    };
    assert_ne!(a, b);
    // Nor when the numbers in front are moved about
    let short = |p| match p {
        Print::V1(b) | Print::V2(b) => b,
        _ => panic!(),
    };
    let mut seen = HashSet::new();
    for (m, n) in [(1, 2), (2, 1), (0, 0x0100), (0x0100, 0), (1 << 32, 1)] {
        assert!(seen.insert(short(Print::v1(m, n, &bytes))));
        let behind = [&n.to_le_bytes()[..], &bytes].concat();
        assert!(seen.insert(short(Print::v1(n, m, &behind))));
        let root = behind.first_chunk().unwrap();
        assert!(seen.insert(short(Print::v2(m + 7, root))));
    }
    assert_ne!(Print::V1([1; 16]), Print::V2([1; 16]));
    assert_ne!(Print::Sha1([1; 20]), Print::V1([1; 16]));
}

/// Files in every order and under every name, at three piece lengths.
#[test]
fn neither_order_nor_names_change_what_is_kept() {
    let mut rng = Rng(77);
    let (mut met, mut missed) = (0, 0);
    for round in 0..150 {
        let piece = [16_384, PIECE, 2 * PIECE][rng.below(3)];
        let mut files: Vec<_> = (0..1 + rng.below(6))
            .map(|n| {
                let len = [1, piece - 1, piece, piece + 1, rng.below(3 * piece)][rng.below(5)];
                let end = ["exe", "txt", "sh"][rng.below(3)];
                file(&format!("{n}.{end}"), bytes(round * 10 + n as u64, len))
            })
            .collect();
        for kind in [V1, V2, HYBRID] {
            // The tree of a hybrid is in the order of the names
            files.sort_by(|a, b| a.path.cmp(&b.path));
            let one = record(&padded(&files, piece, true), piece, kind);
            for n in (1..files.len()).rev() {
                files.swap(n, rng.below(n + 1));
            }
            let mut other = files.clone();
            for (n, f) in other.iter_mut().enumerate() {
                let end = f.path.rsplit('.').next().unwrap().to_uppercase();
                f.path = format!("Amber {n:03}.{end}");
            }
            let two = record(&padded(&other, piece, true), piece, kind);
            assert!(all_prints(&one) == all_prints(&two), "{round}");
            met += all_prints(&one).len();
            // Without padding only what happens to begin and end a piece
            if kind == V1 {
                let bare = record(&other, piece, kind);
                missed += usize::from(bare.identities.len() < two.identities.len());
            }
        }
    }
    assert!(met > 300 && missed > 50, "{met} {missed}");
}

fn plain(path: &str, length: u64) -> File {
    File {
        path: path.to_owned(),
        length,
        attributes: Attributes::default(),
        oddities: crate::text::Oddities::default(),
        beside: crate::code::Beside::Same,
    }
}

/// The places chosen, where each file has a root made of `seed`.
fn chosen(files: &[(File, u8)]) -> Vec<usize> {
    let roots: Vec<_> = files.iter().map(|(_, seed)| [*seed; 32]).collect();
    let known: Vec<_> = roots
        .iter()
        .map(|r| Known {
            root: Some(r),
            ..Known::default()
        })
        .collect();
    let files: Vec<_> = files.iter().map(|(f, _)| f.clone()).collect();
    let largest = describe("", &files).largest;
    choose(&files, &known, largest)
        .iter()
        .map(|n| *n as usize)
        .collect()
}

#[test]
fn large_files_and_those_that_can_run_code() {
    let files = [
        (plain("a.mkv", LARGE - 1), 0),
        (plain("b.mkv", LARGE), 0),
        (plain("c.exe", 1), 0),
        (plain("d.txt", 1), 0),
        (plain("e.docm", 1), 0),
    ];
    assert_eq!(chosen(&files), [1, 2, 4]);
    assert_eq!(chosen(&files[..1]), []);
    // One without any hash of its own does not take a place
    let none = choose(&[plain("c.exe", 1)], &[Known::default()], 0);
    assert_eq!(none, []);
}

/// Some programs write it under the name that is not kept.
#[test]
fn a_program_by_its_other_name_keeps_one_too() {
    let mut other = plain("a.txt", 9);
    other.beside = crate::code::Beside::Runs(crate::code::Code::Program);
    let mut files = vec![(plain("data.bin", 9 << 30), 0), (other, 99)];
    assert_eq!(chosen(&files), [0, 1]);
    files.extend((1..90).map(|n| (plain("b.py", 9 << 20), n)));
    assert!(chosen(&files).contains(&1));
}

#[test]
fn no_more_than_64_files_and_which() {
    // 70 parts of one size, a small installer behind them, and the film
    let mut files: Vec<_> = (0..70).map(|n| (plain("part.r00", 50 << 20), n)).collect();
    files.push((plain("setup.exe", 9), 99));
    files.push((plain("Glass Road.mkv", 60 << 20), 98));
    let got = chosen(&files);
    assert_eq!(got.len(), MAX_FILES_KNOWN);
    assert_eq!(got, (0..62).chain([70, 71]).collect::<Vec<_>>());

    // Programs that somebody added to crowd out the film, or the one program that matters
    let mut files: Vec<_> = (0..200)
        .map(|n| (plain(&format!("{n}.com"), 100), n))
        .collect();
    files.push((plain("Glass Road.mkv", 4 << 30), 98));
    files.push((plain("Quill.exe", 101), 97));
    let got = chosen(&files);
    assert_eq!(got.len(), MAX_FILES_KNOWN);
    assert!(got.contains(&200) && got.contains(&201));
    // What the rule cannot help: enough of them that are larger
    files[201].0.length = 99;
    assert!(!chosen(&files).contains(&201));

    // The film stays, however many programs claim to be as large and have lower hashes
    let mut files = vec![(plain("Glass Road.mkv", 2 * LARGE), 255)];
    files.extend((0..99).map(|n| (plain("a.exe", 2 * LARGE), n)));
    assert_eq!(chosen(&files), (0..64).collect::<Vec<_>>());

    // An honest folder: the installer stays beside larger libraries and scripts
    let mut files = vec![(plain("data.bin", 9 << 30), 0)];
    files.extend((0..40).map(|n| (plain("a.dll", 9 << 20), n)));
    files.extend((40..80).map(|n| (plain("b.py", 9 << 20), n)));
    files.push((plain("setup.exe", 9), 99));
    files.push((plain("setup.msi", 9), 98));
    assert_eq!(chosen(&files), (0..62).chain([81, 82]).collect::<Vec<_>>());

    // A small script stays beside large parts
    let mut files: Vec<_> = (0..70).map(|n| (plain("part.r00", 9 << 20), n)).collect();
    files.push((plain("run.sh", 9), 99));
    assert!(chosen(&files).contains(&70));

    // Files of one length by their hashes, the lower first
    let files: Vec<_> = (0..100).map(|n| (plain("a.exe", 9), 100 - n)).collect();
    let want: Vec<_> = [0].into_iter().chain(37..100).collect();
    assert_eq!(chosen(&files), want);

    // The same ones, whatever the order, if one of them is the largest
    let mut rng = Rng(5);
    let mut files: Vec<_> = (0..150)
        .map(|n| {
            let name = ["a.exe", "b.mkv"][rng.below(2)];
            (plain(name, LARGE + rng.below(5) as u64), n)
        })
        .collect();
    files[0].0.length = 2 * LARGE;
    let seeds = |files: &[(File, u8)]| -> HashSet<u8> {
        chosen(files).iter().map(|n| files[*n].1).collect()
    };
    let first = seeds(&files);
    for _ in 0..50 {
        for n in (1..files.len()).rev() {
            files.swap(n, rng.below(n + 1));
        }
        assert_eq!(seeds(&files), first);
    }
}

#[test]
fn a_torrent_with_more_goes_through_the_pipe() {
    let files: Vec<_> = (0..80_u8)
        .map(|n| file(&format!("{n:02}.exe"), vec![n; 100]))
        .collect();
    let r = record(&padded(&files, PIECE, true), PIECE, HYBRID);
    // V1, V2 and SHA-256 of each
    assert_eq!(r.identities.len(), 3 * MAX_FILES_KNOWN);
}

/// Every layout of up to four files in pieces of 4 bytes. The keeper, which does not see the padding that was left out,
/// accepts what the crawler finds, and without such padding nothing else.
#[test]
fn both_sides_find_the_same_layouts() {
    const LENGTHS: [u64; 6] = [0, 1, 3, 4, 5, 8];
    let kinds = LENGTHS.len() * 3;
    let mut with_gaps = 0;
    for n in 1..=4_u32 {
        for mut code in 0..kinds.pow(n) {
            let (mut files, mut spans, mut offset, mut left_out) = (Vec::new(), Vec::new(), 0, 0);
            for _ in 0..n {
                let (length, what) = (LENGTHS[code % 6], code / 6 % 3);
                code /= kinds;
                let mut f = plain("", length);
                f.attributes.padding = what == 1;
                spans.push(Span {
                    offset,
                    length,
                    file: Some(files.len() as u32),
                });
                files.push(f);
                offset += length;
                // Followed by padding that the parser leaves out
                if what == 2 && offset % 4 != 0 {
                    let length = 4 - offset % 4;
                    spans.push(Span {
                        offset,
                        length,
                        file: None,
                    });
                    offset += length;
                    left_out += 1;
                }
            }
            let mut own: Vec<_> = own_pieces(&spans, &files, 4)
                .filter_map(|s| s.file)
                .collect();
            own.reverse();
            assert!(gaps(&files, &own, 4) <= left_out, "{files:?} {own:?}");
            with_gaps += u32::from(gaps(&files, &own, 4) > 0);
            if left_out == 0 {
                for file in 0..n {
                    let ok = gaps(&files, &[file], 4) == 0;
                    let has_bytes = files[file as usize].length > 0;
                    assert_eq!(ok && has_bytes, own.contains(&file), "{files:?} {file}");
                }
            }
        }
    }
    assert!(with_gaps > 1000);
}

/// What the keeper makes of these identities for files of these lengths.
fn heard(hashes: Hashes, files: &[File], padding: u32, said: &[(u32, Print)]) -> bool {
    let identities: Vec<_> = said
        .iter()
        .map(|(file, id)| Identity {
            file: *file,
            id: *id,
        })
        .collect();
    let mut w = Writer::default();
    write(&identities, &mut w).unwrap();
    let mut r = Reader::new(&w.0);
    let back = read(&mut r).expect("written so");
    assert!(back == identities && r.left() == 0);
    fit(&back, hashes, files, padding, PIECE as u64)
}

#[test]
fn the_keeper_refuses_what_these_files_cannot_have() {
    let v1 = Hashes::V1(InfoHash([1; 20]));
    let v2 = Hashes::V2(V2Hash([1; 32]));
    let both = Hashes::Hybrid(InfoHash([1; 20]), V2Hash([1; 32]));
    let (one, two) = (Print::V1([1; 16]), Print::V2([1; 16]));
    let (sha1, sha256) = (Print::Sha1([1; 20]), Print::Sha256([1; 32]));
    let long = 3 * PIECE as u64;
    let tool = |length| plain("Quill.exe", length);
    let alone = [tool(9)];
    let pair = [tool(long), tool(9)];
    let odd = [tool(long + 1), tool(9)];
    let film = |length| [plain("a.mkv", length)];
    // Two gaps are needed: behind the first and before the third
    let quarter = PIECE as u64 / 4;
    let tight = [1, 3, 1].map(|n| tool(n * quarter));
    let mut link = [tool(long), tool(9)];
    link[0].attributes.symlink = true;
    for (n, (hashes, files, padding, said, good)) in [
        (v1, &pair[..], 0, vec![], true),
        (v1, &pair, 0, vec![(0, one), (1, one)], true),
        // Place and order
        (v1, &pair, 0, vec![(1, one)], true),
        (v1, &pair, 0, vec![(2, one)], false),
        (v1, &pair, 0, vec![(u32::MAX, one)], false),
        (v1, &pair, 0, vec![(1, one), (0, one)], false),
        (v1, &pair, 0, vec![(0, one), (0, one)], false),
        (v1, &pair, 0, vec![(0, one), (0, Print::V1([2; 16]))], false),
        // Lengths that do not allow it
        (v1, &tight, 1, vec![(0, one), (2, one)], false),
        (v1, &tight, 2, vec![(0, one), (2, one)], true),
        (v1, &odd, 0, vec![(0, one)], false),
        (v1, &odd, 0, vec![(1, one)], false),
        (v1, &odd, 1, vec![(0, one), (1, one)], true),
        (v1, &[tool(0)], 0, vec![(0, one)], false),
        (v1, &[tool(long), tool(0)], 0, vec![(1, one)], false),
        (v1, &link, 0, vec![(0, one)], false),
        (v2, &link, 0, vec![(0, two)], false),
        (v1, &film(LARGE), 0, vec![(0, one)], true),
        (v1, &film(LARGE - 1), 0, vec![(0, one)], false),
        // Kinds that the torrent does not have
        (v1, &pair, 0, vec![(0, two)], false),
        (v1, &pair, 0, vec![(0, one), (0, two)], false),
        (v2, &pair, 0, vec![(0, two)], true),
        (v2, &pair, 0, vec![(0, one)], false),
        (v2, &pair, 0, vec![(0, one), (0, two)], false),
        (both, &pair, 0, vec![(0, one), (0, two)], true),
        (both, &pair, 0, vec![(0, two)], true),
        (both, &pair, 0, vec![(0, one)], false),
        (both, &pair, 0, vec![(0, two), (0, one)], false),
        // The hash of a whole file
        (v1, &alone, 0, vec![(0, one), (0, sha1)], true),
        (v1, &alone, 0, vec![(0, one)], false),
        (v1, &alone, 0, vec![(0, sha1)], false),
        (v1, &alone, 1, vec![(0, one)], true),
        (v1, &alone, 1, vec![(0, one), (0, sha1)], false),
        (v1, &pair, 0, vec![(1, one), (1, sha1)], false),
        (v1, &pair[..1], 0, vec![(0, one)], true),
        (v1, &pair[..1], 0, vec![(0, one), (0, sha1)], false),
        (v2, &pair, 0, vec![(1, two), (1, sha256)], true),
        (v2, &pair, 0, vec![(1, two)], false),
        (v2, &pair, 0, vec![(1, sha256)], false),
        (v2, &pair, 0, vec![(0, two), (0, sha256)], false),
        (v1, &alone, 0, vec![(0, one), (0, sha1), (0, sha256)], false),
        (
            both,
            &alone,
            0,
            vec![(0, one), (0, two), (0, sha1), (0, sha256)],
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(heard(hashes, files, padding, &said), good, "line {n}");
    }
    // As many as there may be, and one more
    let files = vec![tool(PIECE as u64); MAX_FILES_KNOWN + 1];
    let said: Vec<_> = (0..65).map(|n| (n, one)).collect();
    assert!(heard(v1, &files, 0, &said[..64]));
    assert!(!heard(v1, &files, 0, &said));
    let many = vec![Identity { file: 0, id: one }; MAX_IDENTITIES + 1];
    assert_eq!(write(&many, &mut Writer::default()), Err(TooLong));
    let unknown = [
        1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut r = Reader::new(&unknown);
    assert!(read(&mut r).is_none());
    let mut r = Reader::new(&[MAX_IDENTITIES as u8 + 1]);
    assert!(read(&mut r).is_none());
}

#[test]
fn no_hash_in_debug_and_none_left_when_wiped() {
    let all = [
        Print::V1([0xab; 16]),
        Print::V2([0xab; 16]),
        Print::Sha1([0xab; 20]),
        Print::Sha256([0xab; 32]),
    ]
    .map(|id| Identity { file: 3, id });
    for i in &all {
        let shown = format!("{i:?} {:?}", i.id);
        assert!(!shown.contains("171") && !shown.contains("ab"), "{shown}");
    }
    wipe(all.to_vec());
    assert_eq!(WIPED.take(), 4);
    // And with the record it stands in
    let r = record(&[file("Quill.exe", bytes(1, 9))], PIECE, HYBRID);
    assert_eq!(WIPED.take(), 0);
    r.wipe();
    assert_eq!(WIPED.take(), 4);
}

/// By hand, for the numbers in the issue:
/// `cargo test --release -p sift-core -- --ignored --nocapture time_of_identities`
#[test]
#[ignore = "prints times, checks nothing"]
fn time_of_identities() {
    let many = crate::info::MAX_FILES;
    let v1 = |files: usize, length: u64, end: &str| {
        let pieces = (files as u64 * length).div_ceil(PIECE as u64) as usize;
        let one = |n| {
            Out::Dict(dict([
                ("length", Out::Int(length as i64)),
                ("path", path(&format!("{n:06}{end}"))),
            ]))
        };
        dict([
            ("name", text("Glass Road")),
            ("piece length", Out::Int(PIECE as i64)),
            ("pieces", text(vec![7; pieces * 20])),
            ("files", list((0..files).map(one))),
        ])
    };
    let v2 = |end: &str| {
        let leaf = |n: usize| {
            let mut root = [7; 32];
            root[..8].copy_from_slice(&n.to_le_bytes());
            let one = dict([("length", Out::Int(9)), ("pieces root", text(root))]);
            let key = Cow::Owned(format!("{n:06}{end}").into_bytes());
            (key, Out::Dict(dict([("", Out::Dict(one))])))
        };
        dict([
            ("name", text("Glass Road")),
            ("piece length", Out::Int(PIECE as i64)),
            ("meta version", Out::Int(2)),
            ("file tree", Out::Dict((0..many).map(leaf).collect())),
        ])
    };
    for (what, d) in [
        (
            "one file, 4 MiB of pieces",
            v1(1, PIECE as u64 * 209_000, ""),
        ),
        (
            "v1, 100,000 programs, no two alike in place",
            v1(many, PIECE as u64, ".exe"),
        ),
        ("v1, 100,000 films in shared pieces", v1(many, 9, ".mkv")),
        ("v2, 100,000 programs", v2(".exe")),
        ("v2, 100,000 texts", v2(".txt")),
    ] {
        let bytes = Out::Dict(d).encode();
        let info = parse_within(&bytes, 16 << 20).unwrap();
        let info = info.filter(&mut Pass(0)).unwrap();
        let record = info.record();
        let mut best = [std::time::Duration::MAX; 2];
        for _ in 0..20 {
            let start = std::time::Instant::now();
            let (again, _) = of(&info, &record.files, record.derived.largest);
            assert!(again == record.identities);
            best[0] = best[0].min(start.elapsed());
            let start = std::time::Instant::now();
            let again = info.record();
            best[1] = best[1].min(start.elapsed());
            drop(again);
        }
        let kept = record.identities.len();
        println!(
            "{what}: {} bytes, {kept} kept; alone, whole record: {best:?}",
            bytes.len()
        );
    }
}
