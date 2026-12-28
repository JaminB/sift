use super::*;
use crate::{
    record::tests::{assert_sound, full},
    testkit,
};

fn back(s: &Stored) -> Option<Record> {
    Record::from_store(&s.head, &s.list)
}

/// So that nobody changes the form without a new schema.
#[test]
fn the_bytes_of_a_stored_record_are_these() {
    let s = full().to_store().unwrap();
    let head = [
        &[0b1011_1110][..],
        &[0b001],
        &[1; 20],
        &[2; 32],
        &[1, 5, 6, 0xbc, 5],
        &[0x80, 0x80, 1, 4],
        &[35],
        b"Glass Harbour 2019 1080p x264-Quill",
        &[2, 0xc3, 0xbc, 0, 11],
        b"example.org",
        &[2, 5],
        b"x-one",
        &[5],
        b"x-two",
        &[3, 1, 1],
        &[5; 16],
        &[2, 1],
        &[6; 16],
        &[4, 1],
        &[7; 32],
    ];
    assert_eq!(s.head, head.concat());
    let list = [
        &[3, 0xc0, 0xb8, 2, 3, 0][..],
        &[0b100, 0b1011, 0, 0, 0, 0],
        "a \u{fffd}/Glass.Harbour.2019.1080p-Quill.mkv\nread me.bat\n\n".as_bytes(),
    ];
    assert_eq!(s.list, list.concat());
    // One file that is the torrent: its name stands there once
    let one = testkit::record("ab", 7).to_store().unwrap();
    assert_eq!(one.list, [1, 7, 0, 0]);
    assert!(back(&one).unwrap() == testkit::record("ab", 7));
}

#[test]
fn cut_short_or_with_more_behind_it() {
    for r in [full(), testkit::record("ab", 7)] {
        let s = r.to_store().unwrap();
        assert!(back(&s) == Some(r));
        for part in [0, 1] {
            let of = |s: &mut Stored| match part {
                0 => std::mem::take(&mut s.head),
                _ => std::mem::take(&mut s.list),
            };
            let bytes = of(&mut s.clone());
            let put = |bytes: &[u8]| {
                let mut s = s.clone();
                match part {
                    0 => s.head = bytes.to_vec(),
                    _ => s.list = bytes.to_vec(),
                }
                back(&s)
            };
            for n in 0..bytes.len() {
                assert!(put(&bytes[..n]).is_none(), "{part} {n}");
            }
            for more in [0, 1, b'\n'] {
                // An empty path more is another list, but the count then does not fit
                assert!(put(&[&bytes[..], &[more]].concat()).is_none());
            }
        }
    }
}

/// Each byte set to each value. What is read all the same is sound and is written the same again.
#[test]
fn no_change_gives_a_record_that_breaks_a_rule() {
    let mut good = 0;
    for r in [full(), testkit::record("ab", 7)] {
        let s = r.to_store().unwrap();
        for at in 0..s.head.len() + s.list.len() {
            for with in 1..=255 {
                let mut s = s.clone();
                match at.checked_sub(s.head.len()) {
                    None => s.head[at] ^= with,
                    Some(at) => s.list[at] ^= with,
                }
                if let Some(r) = back(&s) {
                    assert_sound(&r);
                    assert!(r.to_store() == Some(s));
                    good += 1;
                }
            }
        }
    }
    assert!(good > 10_000, "{good}");
}

#[test]
fn numbers_have_one_form() {
    for n in [
        0,
        1,
        127,
        128,
        16_383,
        16_384,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        let mut w = Writer::default();
        number(&mut w, n);
        assert_eq!(
            w.0.len(),
            (64 - n.leading_zeros()).max(1).div_ceil(7) as usize
        );
        let mut r = Reader::new(&w.0);
        assert_eq!((take(&mut r), r.left()), (Some(n), 0));
        let mut r = Reader::new(&w.0);
        assert_eq!(small(&mut r), u32::try_from(n).ok());
        let mut r = Reader::new(&w.0[..w.0.len() - 1]);
        assert_eq!(take(&mut r), None);
    }
    let most = [&[0xff; 9][..], &[1]].concat();
    assert_eq!(take(&mut Reader::new(&most)), Some(u64::MAX));
    for bad in [
        // A zero that says nothing, more than 64 bits, and no end
        &[0x80, 0][..],
        &[0xff, 0xff, 0],
        &[&[0xff; 9][..], &[2]].concat(),
        &[0xff; 11],
    ] {
        assert_eq!(take(&mut Reader::new(bad)), None, "{bad:?}");
    }
}

/// A list says how many files it has before they are there.
#[test]
fn no_memory_for_files_that_are_not_there() {
    let list = |count: u64, more: &[u8]| {
        let mut w = Writer::default();
        number(&mut w, count);
        w.raw(more);
        w.0.to_vec()
    };
    assert!(read_list(&list(0, b"\n"), None).is_none());
    assert!(read_list(&list(u64::MAX, &[0; 50]), None).is_none());
    let empty = |count: usize| {
        let ends = vec![b'\n'; count];
        list(count as u64, &[&vec![0; 3 * count][..], &ends].concat())
    };
    assert_eq!(read_list(&empty(MAX_FILES), None).unwrap().len(), MAX_FILES);
    assert!(read_list(&empty(MAX_FILES + 1), None).is_none());
    // Of a torrent that is one file
    let name = "ab".to_owned();
    assert_eq!(
        read_list(&list(1, &[7, 0, 0]), Some(&name)).unwrap().len(),
        1
    );
    assert!(read_list(&list(2, &[7, 7, 0, 0, 0, 0]), Some(&name)).is_none());
    assert!(read_list(&list(1, &[7, 0, 0, b'x']), Some(&name)).is_none());
}

#[test]
fn both_parts_have_an_end() {
    let at_most = [&[1, 7, 0, 0][..], &vec![b'x'; MAX_LIST - 5], b"\n"].concat();
    // Too long a path, but not too long a list
    assert!(read_list(&at_most, None).is_none());
    // The most text there can be fits. Longer ones the pipe does not let through
    let path = |n: usize| format!("{n:0>900}");
    let files = |n: usize| {
        let files: Vec<_> = (0..n)
            .map(|n| File::checked(&path(n), 1, 0, 0).unwrap())
            .collect();
        list(&files, None)
    };
    let most = MAX_LIST / 904;
    assert!(files(most).unwrap().len() <= MAX_LIST);
    assert_eq!(read_list(&files(most).unwrap(), None).unwrap().len(), most);
    let over = files(most + 20).unwrap();
    assert!(over.len() > MAX_LIST && read_list(&over, None).is_none());
    let mut r = testkit::torrent("a", vec![File::checked("b", 1, 0, 0).unwrap()]);
    assert!(r.to_store().is_some());
    r.files = read_list(&files(most).unwrap(), None).unwrap();
    r.files.extend_from_within(..20);
    assert!(r.to_store().is_none());
    let mut r = full();
    r.other_keys = vec!["k".repeat(HEAD_BYTES)];
    assert!(r.to_store().is_none());
    let mut s = full().to_store().unwrap();
    s.head.resize(HEAD_BYTES + 1, 0);
    assert!(back(&s).is_none());
}

/// The count of identities stands in front of them, and memory is taken by it.
#[test]
fn no_memory_for_identities_that_are_not_there() {
    let r = testkit::record("ab", 7);
    assert!(r.identities.is_empty());
    let s = r.to_store().unwrap();
    assert_eq!(s.head.last(), Some(&0));
    for count in [identity::MAX_IDENTITIES as u64 + 1, 1 << 40, u64::MAX] {
        let mut w = Writer::default();
        w.raw(&s.head[..s.head.len() - 1]);
        number(&mut w, count);
        let bad = Stored {
            head: w.0.to_vec(),
            list: s.list.clone(),
        };
        assert!(back(&bad).is_none());
    }
}

/// Paths of 900 bytes take 904 here and 914 on the pipe. What comes back from the store has to fit there too.
#[test]
fn what_is_read_back_fits_the_pipe() {
    let most = (MAX_RECORD - HEAD_BYTES) / (FILE_BYTES + 900);
    for (count, fits) in [(most, true), (most + 1, false)] {
        let files = (0..count).map(|n| File::checked(&format!("{n:0>900}"), 1, 0, 0).unwrap());
        let mut r = testkit::torrent("a", files.collect());
        r.piece_count = (count as u64).div_ceil(r.piece_length);
        let s = r.to_store().unwrap();
        assert!(s.list.len() <= MAX_LIST);
        assert_eq!(back(&s).is_some_and(|b| b == r), fits, "{count}");
        if fits {
            assert!(
                crate::pipe::ToKeeper::Record(r, crate::pipe::Met { nodes: 0, peers: 0 })
                    .frame()
                    .is_ok()
            );
        }
    }
}

#[test]
fn debug_shows_nothing_of_it() {
    assert_eq!(format!("{:?}", full().to_store().unwrap()), "Stored");
}
