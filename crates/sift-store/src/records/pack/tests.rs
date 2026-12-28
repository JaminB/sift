use super::*;

#[test]
fn a_seal_is_of_one_table_one_id_and_these_bytes() {
    let row = record(7, Some([3; 16]), b"head");
    assert_eq!(open_record(7, &row), Some((Some([3; 16]), &b"head"[..])));
    assert_eq!(
        open_record(7, &record(7, None, b"h")),
        Some((None, &b"h"[..]))
    );
    assert_eq!(open_record(8, &row), None);
    assert_eq!(open_list(7, &row), None);
    for at in 0..row.len() {
        for bit in 0..8 {
            let mut bad = row.clone();
            bad[at] ^= 1 << bit;
            assert_eq!(open_record(7, &bad), None);
        }
        assert_eq!(open_record(7, &row[..at]), None);
    }
    // Sealed well, and still nothing Sift writes
    for body in [&[][..], &[2, 0], &[1; 16]] {
        assert_eq!(open_record(1, &sealed(Row::Record, 1, body.to_vec())), None);
    }
}

#[test]
fn sightings_come_back() {
    let one = Seen {
        first: 1_800_000_000,
        last: LAST_TIME,
        times: u32::MAX,
        nodes: 0,
        peers: Some(Peers { count: 9, at: 5 }),
    };
    for s in [one, Seen { peers: None, ..one }] {
        let row = seen(3, &s);
        assert_eq!(open_seen(3, &row), Some(s));
        assert_eq!(open_seen(4, &row), None);
    }
    // A clock of the far future is cut off, not wrapped round
    let far = Seen {
        last: u64::MAX,
        ..one
    };
    assert_eq!(open_seen(0, &seen(0, &far)).unwrap().last, LAST_TIME);
    for len in [0, 17, 19, 20, 24, 26] {
        assert_eq!(
            open_seen(1, &sealed(Row::Seen, 1, vec![0; len])),
            None,
            "{len}"
        );
    }
}

#[test]
fn lists_come_back_and_get_smaller() {
    let path = |n: usize| format!("Night Harbor S01E{n:02} 1080p WEB-DL x264.mkv\n");
    let long: String = (0..50).map(path).collect();
    for (bytes, kind) in [
        (vec![1, 7, 0, 0], PLAIN),
        (long.into_bytes(), DEFLATE),
        (vec![], PLAIN),
    ] {
        let packed = pack(&bytes);
        assert_eq!(packed[0], kind);
        assert!(packed.len() <= bytes.len() + 1);
        let row = list(9, &packed);
        assert_eq!(open_list(9, &row), Some(bytes));
        assert_eq!(open_list(8, &row), None);
    }
}

/// The limit holds before anything is unpacked, since zeros take next to nothing.
#[test]
fn a_list_that_would_be_too_long_is_refused_unread() {
    let read = |body: Vec<u8>| open_list(1, &sealed(Row::List, 1, body)).map(|l| l.len());
    for len in [MAX_LIST - 1, MAX_LIST] {
        let packed = pack(&vec![0; len]);
        assert!(packed[0] == DEFLATE && packed.len() < 20_000);
        assert_eq!(read(packed), Some(len));
    }
    // One more cannot be said, so it is not packed, and refused as it is
    let over = pack(&vec![0; MAX_LIST + 1]);
    assert_eq!((over[0], read(over)), (PLAIN, None));
    let plain = |n: usize| [&[PLAIN][..], &vec![0; n]].concat();
    assert_eq!(read(plain(MAX_LIST)), Some(MAX_LIST));
    // 16 KB that hold 16 MiB and say that it is 100 bytes, or one less or more than it is
    let bomb = compress_to_vec(&vec![0; MAX_LIST], LEVEL);
    let says =
        |len: usize, body: &[u8]| [&[DEFLATE], &(len - 1).to_le_bytes()[..LEN], body].concat();
    assert_eq!(read(says(MAX_LIST, &bomb)), Some(MAX_LIST));
    assert_eq!(read(says(100, &bomb)), None);
    assert_eq!(read(says(MAX_LIST - 1, &bomb)), None);
    let small = compress_to_vec(&[b'x'; 200], LEVEL);
    for (len, there) in [(199, None), (200, Some(200)), (201, None)] {
        assert_eq!(read(says(len, &small)), there, "{len}");
    }
    for bad in [
        vec![],
        vec![2],
        vec![DEFLATE],
        says(5, &[]),
        says(5, &[0xff; 9]),
    ] {
        assert_eq!(read(bad), None);
    }
}
