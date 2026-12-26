//! Info dicts for torrents that do not exist. Every name in them is put together from invented syllables.

use crate::sim::Rng;
use sift_wire::encode::Out;
use std::{borrow::Cow, collections::BTreeMap};

const SYLLABLES: [&str; 16] = [
    "quok", "mirr", "velt", "zond", "fripp", "glim", "narv", "tosk", "plov", "drin", "yub", "wex",
    "obel", "ishk", "urm", "eft",
];
const KINDS: [&str; 6] = ["mkv", "flac", "txt", "zip", "pdf", "exe"];

/// Which hashes a torrent has: SHA-1 of the dict, its SHA-256 cut to 20 bytes, or both (BEP 52).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    V1,
    V2,
    Hybrid,
}

/// How long the dict becomes: a v1 dict holds 20 bytes for every piece of the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Size {
    /// A few hundred bytes, one request.
    Small,
    /// 8 to 80 KiB as v1, less as v2.
    Medium,
    /// 73 to 244 requests, more than Transmission holds, and under 4 MiB. For v1 only.
    Huge,
}

fn word(rng: &mut Rng) -> String {
    let mut part = || SYLLABLES[rng.below(16) as usize];
    [part(), part()].concat()
}

fn bytes(b: impl Into<Vec<u8>>) -> Out<'static> {
    Out::Bytes(Cow::Owned(b.into()))
}

fn noise(rng: &mut Rng, n: usize) -> Vec<u8> {
    let mut out: Vec<u8> = (0..n.div_ceil(8))
        .flat_map(|_| rng.number().to_le_bytes())
        .collect();
    out.truncate(n);
    out
}

struct File {
    name: String,
    length: u64,
    /// Pad bytes after it, so that the next file starts with a piece (BEP 47).
    pad: u64,
}

/// The info dict, as its peers have it. The same numbers give the same bytes.
pub(super) fn info(rng: &mut Rng, format: Format, size: Size) -> Vec<u8> {
    let piece = 16_384u64 << rng.below(8);
    let pieces = match size {
        Size::Small => 1 + rng.below(40),
        Size::Medium => 400 + rng.below(3600),
        Size::Huge => 60_000 + rng.below(140_000),
    };
    let many = match (format, size) {
        // Without the hashes of the pieces it takes files to make a dict long
        (Format::V2, Size::Medium) => 20 + pieces / 16,
        _ if rng.below(2) == 0 => 1,
        _ => 2 + rng.below(7),
    };
    let padded = format == Format::Hybrid || rng.below(3) == 0;
    let files: Vec<File> = (0..many)
        .map(|n| {
            let length = (pieces / many).max(1) * piece - rng.below(piece);
            let kind = KINDS[rng.below(6) as usize];
            let pad = match padded && n + 1 < many {
                true => length.next_multiple_of(piece) - length,
                false => 0,
            };
            File {
                name: format!("{n:03} {}.{kind}", word(rng)),
                length,
                pad,
            }
        })
        .collect();
    let single = files.len() == 1;
    let name = match single {
        true => files[0].name.clone(),
        false => format!("{} {}", word(rng), word(rng)),
    };

    let mut dict = BTreeMap::new();
    let mut put = |key: &'static str, value| dict.insert(Cow::Borrowed(key.as_bytes()), value);
    put("name", bytes(name));
    put("piece length", Out::Int(piece as i64));
    if format != Format::V1 {
        put("meta version", Out::Int(2));
        let leaf = |f: &File, rng: &mut Rng| {
            let content = [
                (&b"length"[..], Out::Int(f.length as i64)),
                (b"pieces root", bytes(noise(rng, 32))),
            ];
            Out::dict([(b"", Out::dict(content))])
        };
        let tree = files
            .iter()
            .map(|f| (Cow::Owned(f.name.clone().into_bytes()), leaf(f, rng)));
        put("file tree", Out::Dict(tree.collect()));
    }
    if format != Format::V2 {
        let total: u64 = files.iter().map(|f| f.length + f.pad).sum();
        put(
            "pieces",
            bytes(noise(rng, 20 * total.div_ceil(piece) as usize)),
        );
        match single {
            true => put("length", Out::Int(total as i64)),
            false => put(
                "files",
                Out::List(files.iter().flat_map(v1_files).collect()),
            ),
        };
    }
    Out::Dict(dict).encode()
}

fn v1_files(f: &File) -> impl Iterator<Item = Out<'static>> {
    let own = Out::dict([
        (b"length", Out::Int(f.length as i64)),
        (b"path", Out::List(vec![bytes(f.name.clone())])),
    ]);
    let pad = (f.pad > 0).then(|| {
        Out::dict([
            (&b"attr"[..], bytes("p")),
            (b"length", Out::Int(f.pad as i64)),
            (
                b"path",
                Out::List(vec![bytes(".pad"), bytes(f.pad.to_string())]),
            ),
        ])
    });
    [Some(own), pad].into_iter().flatten()
}
