use super::*;
use crate::encode::Out;
use std::borrow::Cow;

const L: Limits = Limits {
    bytes: 1 << 20,
    depth: 64,
    items: 1 << 16,
};

fn err(data: &[u8]) -> Option<Error> {
    parse(data, &L).err()
}

fn one_int(data: &[u8]) -> Option<i64> {
    parse(data, &L).unwrap().root().int()
}

#[test]
fn integers() {
    assert_eq!(one_int(b"i0e"), Some(0));
    assert_eq!(one_int(b"i-1e"), Some(-1));
    assert_eq!(one_int(b"i9223372036854775807e"), Some(i64::MAX));
    assert_eq!(one_int(b"i-9223372036854775808e"), Some(i64::MIN));
    for bad in [
        &b"ie"[..],
        b"i-e",
        b"i-0e",
        b"i00e",
        b"i01e",
        b"i-01e",
        b"i+1e",
        b"i 1e",
        b"i1 e",
        b"i1.5e",
        b"i0x1e",
        b"i1-1e",
        b"i--1e",
        b"i9223372036854775808e",
        b"i-9223372036854775809e",
        b"i99999999999999999999999999999999e",
        b"ixxx",
        b"i999999999999999999999",
    ] {
        assert_eq!(err(bad), Some(Error::BadInteger), "{bad:?}");
    }
    for cut in [&b"i"[..], b"i-", b"i12", b"i9223372036854775807"] {
        assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
    }
}

#[test]
fn strings() {
    let read = |d| parse(d, &L).unwrap().root().bytes().unwrap().to_vec();
    assert_eq!(read(&b"0:"[..]), b"");
    assert_eq!(read(b"4:sift"), b"sift");
    assert_eq!(read(b"10:0123456789"), b"0123456789");
    assert_eq!(read(b"3:\xff\x00:"), b"\xff\x00:");
    for bad in [
        &b"00:"[..],
        b"04:sift",
        b"4 :sift",
        b"4sift",
        b"99999999999:x",
    ] {
        assert_eq!(err(bad), Some(Error::BadLength), "{bad:?}");
    }
    for cut in [&b"4"[..], b"4:", b"4:sif", b"4294967295:x", b"9999999999:x"] {
        assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
    }
}

#[test]
fn what_is_no_value() {
    assert_eq!(err(b""), Some(Error::Truncated));
    for bad in [&b"e"[..], b"x", b"-1:", b":", b"lxe", b"I1e", b"\0"] {
        assert_eq!(err(bad), Some(Error::BadByte), "{bad:?}");
    }
    for cut in [&b"l"[..], b"d", b"li1e", b"d1:ai1e", b"lle", b"d1:a"] {
        assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
    }
    for key in [
        &b"di1ei2ee"[..],
        b"dlei1ee",
        b"dlee",
        b"ddee",
        b"d1:ae",
        b"d1:a1:b1:ce",
    ] {
        assert_eq!(err(key), Some(Error::BadKey), "{key:?}");
    }
    for more in [&b"i1ei2e"[..], b"lee", b"0:x", b"de\n"] {
        assert_eq!(err(more), Some(Error::Trailing), "{more:?}");
    }
}

#[test]
fn walks_nested_values_and_gives_their_raw_bytes() {
    let data = b"d4:infod6:lengthi7e4:name4:sifte4:listli1el1:xe1:ye1:zi-3ee";
    let doc = parse(data, &L).unwrap();
    let root = doc.root();
    assert_eq!(root.raw(), data);
    let info = root.get(b"info").unwrap();
    assert_eq!(info.raw(), b"d6:lengthi7e4:name4:sifte");
    assert_eq!(info.get(b"name").unwrap().bytes(), Some(&b"sift"[..]));
    assert_eq!(info.get(b"length").unwrap().int(), Some(7));
    let raws: Vec<_> = root.get(b"list").unwrap().list().unwrap().collect();
    assert_eq!(raws.len(), 3);
    assert_eq!(raws[1].raw(), b"l1:xe");
    // What follows a nested value is found again
    assert_eq!(root.get(b"z").unwrap().int(), Some(-3));
    assert!(root.get(b"nope").is_none());
    let keys: Vec<_> = root.dict().unwrap().map(|(k, _)| k).collect();
    assert_eq!(keys, [&b"info"[..], b"list", b"z"]);
}

#[test]
fn a_value_is_only_what_it_is() {
    let doc = parse(b"li1e1:xlede1:3e", &L).unwrap();
    let v: Vec<_> = doc.root().list().unwrap().collect();
    let kinds: Vec<_> = v
        .iter()
        .map(|v| {
            (
                v.int().is_some(),
                v.bytes().is_some(),
                v.list().is_some(),
                v.dict().is_some(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (false, true, false, false),
        ]
    );
    assert!(v[0].get(b"x").is_none());
    assert_eq!(v[2].list().unwrap().count(), 0);
    assert_eq!(v[3].dict().unwrap().count(), 0);
}

#[test]
fn odd_key_order_is_read_and_reported() {
    let strict = |d| parse(d, &L).unwrap().strict_keys();
    assert!(strict(&b"d1:ai1e1:bi2ee"[..]));
    assert!(strict(b"d1:a0:2:aa0:e"));
    // The same key in two dictionaries is no repeat
    assert!(strict(b"ld1:bi1eed1:ai1eee"));
    assert!(strict(b"d1:bd1:ai1eee"));
    assert!(!strict(b"d1:bi1e1:ai2ee"));
    assert!(!strict(b"d1:ai1e1:ai2ee"));
    assert!(!strict(b"d1:ad1:zi1e1:yi1eee"));
    assert!(!strict(b"d1:ad1:zi1ee1:ai1ee"));
    // One wrong pair is not forgotten, and each key is held against the one before it
    assert!(!strict(b"d1:b0:1:a0:1:c0:e"));
    assert!(!strict(b"d1:a0:1:c0:1:b0:e"));
    let doc = parse(b"d1:ai1e1:ai2ee", &L).unwrap();
    assert_eq!(doc.root().get(b"a").unwrap().int(), Some(1));
    assert_eq!(doc.root().dict().unwrap().count(), 2);
}

#[test]
fn every_limit_has_an_edge() {
    let with = |bytes, depth, items| Limits {
        bytes,
        depth,
        items,
    };
    let e = |d: &[u8], l| parse(d, &l).err();
    assert_eq!(e(b"4:sift", with(6, 1, 1)), None);
    assert_eq!(e(b"4:sift", with(5, 1, 1)), Some(Error::TooLarge));
    assert_eq!(e(b"lllleeee", with(99, 4, 99)), None);
    assert_eq!(e(b"lllleeee", with(99, 3, 99)), Some(Error::TooDeep));
    assert_eq!(e(b"d1:ade1:bdee", with(99, 2, 99)), None);
    assert_eq!(e(b"d1:ade1:bdee", with(99, 1, 99)), Some(Error::TooDeep));
    assert_eq!(e(b"i1e", with(99, 0, 1)), None);
    assert_eq!(e(b"le", with(99, 0, 1)), Some(Error::TooDeep));
    // The list, and a key counts too
    assert_eq!(e(b"li1ei2ee", with(99, 9, 3)), None);
    assert_eq!(e(b"li1ei2ee", with(99, 9, 2)), Some(Error::TooManyItems));
    assert_eq!(e(b"d1:ai1ee", with(99, 9, 3)), None);
    assert_eq!(e(b"d1:ai1ee", with(99, 9, 2)), Some(Error::TooManyItems));
}

#[test]
fn deep_nesting_ends_at_the_limit_and_not_in_the_stack() {
    assert_eq!(err(&vec![b'l'; 1 << 20]), Some(Error::TooDeep));
    let loose = Limits {
        depth: usize::MAX,
        items: usize::MAX,
        ..L
    };
    let deep = [vec![b'l'; 200_000], vec![b'e'; 200_000]].concat();
    let doc = parse(&deep, &loose).unwrap();
    assert_eq!(doc.root().raw().len(), deep.len());
}

#[test]
fn a_length_in_the_input_never_sizes_memory() {
    let doc = parse(b"l2:abe", &L).unwrap();
    assert!(doc.nodes.capacity() < 16);
    assert_eq!(size_of::<Node>(), 16);
    assert_eq!(err(b"l4000000000:ab"), Some(Error::Truncated));
}

#[test]
fn a_prefix_leaves_the_rest_alone() {
    let data = b"d8:msg_typei1e5:piecei0eeRAWDATA";
    let (doc, used) = parse_prefix(data, &L).unwrap();
    assert_eq!(doc.root().get(b"msg_type").unwrap().int(), Some(1));
    assert_eq!(&data[used..], b"RAWDATA");
    let tight = |bytes| Limits { bytes, ..L };
    assert_eq!(parse_prefix(data, &tight(used)).unwrap().1, used);
    assert_eq!(
        parse_prefix(data, &tight(used - 1)).err(),
        Some(Error::TooLarge)
    );
    assert_eq!(
        parse_prefix(&data[..used - 1], &L).err(),
        Some(Error::Truncated)
    );
}

#[test]
fn a_wrong_value_is_named_even_when_the_rest_is_cut() {
    let four = Limits { bytes: 4, ..L };
    assert_eq!(
        parse_prefix(b"i01eXXXX", &four).err(),
        Some(Error::BadInteger)
    );
    assert_eq!(parse(b"i1eXXXX", &four).err(), Some(Error::TooLarge));
}

/// `depth` lists in each other.
fn nested(depth: usize) -> Vec<u8> {
    [vec![b'l'; depth], vec![b'e'; depth]].concat()
}

#[test]
fn a_packet_fits_and_no_more() {
    let string = |len: usize| Out::bytes(&vec![b'x'; len]).encode();
    let e = |d: &[u8]| parse(d, &Limits::PACKET).err();
    assert_eq!((string(2043).len(), e(&string(2043))), (2048, None));
    assert_eq!(e(&string(2044)), Some(Error::TooLarge));
    assert_eq!(e(&nested(8)), None);
    assert_eq!(e(&nested(9)), Some(Error::TooDeep));
    // As many values as 2,048 bytes can hold
    assert_eq!(e(&[&b"l"[..], &b"0:".repeat(1023), b"e"].concat()), None);
}

#[test]
fn an_info_dict_fits_and_no_more() {
    let e = |d: &[u8], bytes| parse(d, &Limits::info(bytes)).err();
    let long = Out::bytes(&[b'x'; 5000]).encode();
    assert_eq!(e(&long, long.len()), None);
    assert_eq!(e(&long, long.len() - 1), Some(Error::TooLarge));
    assert_eq!(e(&nested(64), 4096), None);
    assert_eq!(e(&nested(65), 4096), Some(Error::TooDeep));
    // 600 bytes allow 264 values
    assert_eq!(
        e(&[&b"l"[..], &b"0:".repeat(263), b"e"].concat(), 600),
        None
    );
    assert_eq!(
        e(&[&b"l"[..], &b"0:".repeat(264), b"e"].concat(), 600),
        Some(Error::TooManyItems)
    );
}

/// The densest torrent the other limits of SPEC 13 allow: many files, long paths, one-byte names, both spellings.
#[test]
fn a_dense_torrent_is_not_refused() {
    let path = || Out::List((0..7).map(|_| Out::bytes(b"a")).collect());
    let files = (0..20_000)
        .map(|_| {
            Out::dict([
                (b"length", Out::Int(1)),
                (b"path", path()),
                (b"path.utf-8", path()),
            ])
        })
        .collect();
    let data = Out::dict([(b"files", Out::List(files))]).encode();
    assert_eq!(parse(&data, &Limits::info(data.len())).err(), None);
}

#[test]
fn debug_never_shows_the_content() {
    let doc = parse(b"5:quokk", &L).unwrap();
    assert_eq!(format!("{:?}", doc.root()), "Bytes of 7 bytes");
    assert_eq!(format!("{doc:?}"), "Bytes of 7 bytes");
    assert_eq!(format!("{:?}", Out::bytes(b"quokk")), "7 bytes to write");
}

#[test]
fn errors_say_what_is_wrong() {
    let all = [
        Error::Truncated,
        Error::TooLarge,
        Error::TooDeep,
        Error::TooManyItems,
        Error::BadInteger,
        Error::BadLength,
        Error::BadKey,
        Error::BadByte,
        Error::Trailing,
    ];
    let texts: std::collections::BTreeSet<_> = all.iter().map(Error::to_string).collect();
    assert_eq!(texts.len(), all.len());
}

#[test]
fn writes_sorted_keys() {
    let out = Out::dict([
        (b"z", Out::Int(-1)),
        (b"a", Out::bytes(b"xy")),
        (b"m", Out::List(vec![Out::Int(0), Out::bytes(b"")])),
    ]);
    assert_eq!(out.encode(), b"d1:a2:xy1:mli0e0:e1:zi-1ee");
}

/// A small generator (SplitMix64), so the tests need no crate and a failure can be repeated from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn string(&mut self) -> Cow<'static, [u8]> {
        let len = self.below(12);
        Cow::Owned((0..len).map(|_| self.next() as u8).collect())
    }

    fn value(&mut self, depth: u32) -> Out<'static> {
        match self.below(if depth == 0 { 2 } else { 4 }) {
            0 => Out::Int(self.next() as i64 >> self.below(64)),
            1 => Out::Bytes(self.string()),
            2 => Out::List((0..self.below(5)).map(|_| self.value(depth - 1)).collect()),
            _ => Out::Dict(
                (0..self.below(5))
                    .map(|_| (self.string(), self.value(depth - 1)))
                    .collect(),
            ),
        }
    }
}

fn read_back(v: Value<'_, '_>) -> Out<'static> {
    if let Some(n) = v.int() {
        Out::Int(n)
    } else if let Some(b) = v.bytes() {
        Out::Bytes(Cow::Owned(b.to_vec()))
    } else if let Some(l) = v.list() {
        Out::List(l.map(read_back).collect())
    } else {
        let entries = v.dict().unwrap();
        Out::Dict(
            entries
                .map(|(k, v)| (Cow::Owned(k.to_vec()), read_back(v)))
                .collect(),
        )
    }
}

#[test]
fn what_is_written_reads_back_the_same() {
    for seed in 0..3000 {
        let out = Rng(seed).value(5);
        let data = out.encode();
        let doc = parse(&data, &L).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert!(doc.strict_keys(), "seed {seed}");
        assert_eq!(read_back(doc.root()), out, "seed {seed}");
    }
}

#[test]
fn damaged_input_is_refused_or_read_but_never_panics() {
    for seed in 0..20_000 {
        let mut rng = Rng(seed);
        let mut data = rng.value(4).encode();
        for _ in 0..=rng.below(3) {
            let at = rng.below(data.len() as u64) as usize;
            match rng.below(3) {
                0 => data[at] = b"0123456789ilde:-"[rng.below(16) as usize],
                1 => data.truncate(at.max(1)),
                _ => data.insert(at, rng.next() as u8),
            }
        }
        if let Ok((doc, used)) = parse_prefix(&data, &L) {
            assert_eq!(doc.root().raw(), &data[..used], "seed {seed}");
            // Every value inside lies in its parent and can be read
            read_back(doc.root());
        }
    }
}
