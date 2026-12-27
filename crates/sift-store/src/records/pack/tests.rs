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
    assert!(!list_is_whole(7, &row));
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
    let (mut zip, mut unzip) = (Packer::new().unwrap(), Unpacker::new().unwrap());
    let path = |n: usize| format!("Night Harbor S01E{n:02} 1080p WEB-DL x264.mkv\n");
    let long: String = (0..50).map(path).collect();
    for (bytes, kind) in [
        (vec![1, 7, 0, 0], PLAIN),
        (long.into_bytes(), ZSTD),
        (vec![], PLAIN),
    ] {
        let packed = zip.pack(bytes.clone());
        assert_eq!(packed[0], kind);
        assert!(packed.len() <= bytes.len() + 1);
        let row = list(9, &packed);
        assert!(list_is_whole(9, &row));
        assert_eq!(unzip.list(9, &row), Some(bytes));
        assert_eq!(unzip.list(8, &row), None);
    }
}

/// The limit holds before anything is unpacked: zeros take next to nothing, and a frame can say any length.
#[test]
fn a_list_that_would_be_too_long_is_refused_unread() {
    let mut unzip = Unpacker::new().unwrap();
    let mut zip = Packer::new().unwrap();
    let mut read = |body: Vec<u8>| unzip.list(1, &sealed(Row::List, 1, body));
    assert_eq!(
        read(zip.pack(vec![0; MAX_LIST])).map(|l| l.len()),
        Some(MAX_LIST)
    );
    assert_eq!(read(zip.pack(vec![0; MAX_LIST + 1])), None);
    let plain = |n: usize| [&[PLAIN][..], &vec![0; n]].concat();
    assert!(read(plain(MAX_LIST)).is_some());
    assert_eq!(read(plain(MAX_LIST + 1)), None);
    // A frame that says 2^62 bytes, one that does not say how long it is, and one that says less than it holds
    let magic = [ZSTD, 0x28, 0xb5, 0x2f, 0xfd];
    let huge = [&magic[..], &[0xe0], &(1u64 << 62).to_le_bytes(), &[1, 0, 0]].concat();
    assert_eq!(read(huge), None);
    assert_eq!(read([&magic[..], &[0, 0x58, 1, 0, 0]].concat()), None);
    let mut short = zip.pack(vec![b'x'; 200]);
    assert_eq!((short[5], short[6]), (0x20, 200));
    assert_eq!(read(short.clone()).map(|l| l.len()), Some(200));
    short[6] = 199;
    assert_eq!(read(short), None);
    for bad in [vec![], vec![2], vec![ZSTD], magic.to_vec()] {
        assert_eq!(read(bad), None);
    }
}

/// Another dictionary makes every list in every store unreadable. Its bytes belong to the schema.
#[test]
fn the_dictionary_is_the_one_of_this_schema() {
    let digest: String = Sha256::digest(DICTIONARY)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        (super::super::SCHEMA, digest.as_str()),
        (
            1,
            "cc0dee9dc3c7805628094526a8be0bd34c4b65418d99f8f41738ef34cd331ae6"
        )
    );
}
