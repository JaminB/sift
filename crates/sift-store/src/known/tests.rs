use super::*;

const SALT: [u64; 2] = [0x1234_5678_9abc_def0, 7];

/// Hashes that nothing links, another for each number.
fn hash(n: u64) -> InfoHash {
    let mut out = [0; 20];
    let mut n = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for part in out.chunks_mut(8) {
        n = (n ^ n >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        n = (n ^ n >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        n ^= n >> 31;
        part.copy_from_slice(&n.to_le_bytes()[..part.len()]);
    }
    InfoHash(out)
}

fn bytes(k: &Known) -> Vec<u8> {
    let (head, parts) = k.pieces();
    [head, parts.collect::<Vec<_>>().concat()].concat()
}

/// How many of a million others it takes for one it has.
fn wrong(k: &Known) -> f64 {
    let of = 1_000_000;
    let found = (0..of).filter(|n| k.holds(&hash(1 << 40 | n))).count();
    found as f64 / of as f64
}

#[test]
fn it_has_all_that_was_put_in_and_little_else() {
    let mut k = Known::new(SALT, 0);
    let full = SPARE;
    assert_eq!(wrong(&k), 0.0);
    assert!((0..full).all(|n| k.insert(&hash(n))));
    assert_eq!(k.parts.len(), 1);
    assert!((0..full).all(|n| k.holds(&hash(n))));
    let share = wrong(&k);
    println!("{:.3}% with a part that is full", share * 100.0);
    assert!((0.007..0.0095).contains(&share), "{share}");
    // Then another part, which is wrong for some more
    assert!((full..2 * full).all(|n| k.insert(&hash(n))));
    assert_eq!(k.parts.len(), 2);
    assert!((0..2 * full).all(|n| k.holds(&hash(n))));
    let share = wrong(&k);
    println!("{:.3}% with two", share * 100.0);
    assert!((0.014..0.019).contains(&share), "{share}");
}

#[test]
#[ignore = "prints a share, checks nothing"]
fn share_of_wrong_answers_with_10_million() {
    let mut k = Known::new(SALT, 10_000_000);
    (0..10_000_000).for_each(|n| assert!(k.insert(&hash(n))));
    println!("{} bytes, {:.3}%", bytes(&k).len(), wrong(&k) * 100.0);
}

/// Hashes that differ in one bit, or only in the bytes at one end.
#[test]
fn hashes_that_look_alike_are_told_apart() {
    let mut k = Known::new(SALT, 0);
    k.insert(&InfoHash([0; 20]));
    for bit in 0..160 {
        let mut h = [0; 20];
        h[bit / 8] |= 1 << (bit % 8);
        assert!(!k.holds(&InfoHash(h)), "{bit}");
    }
}

#[test]
fn another_salt_is_wrong_for_others() {
    let filled = |salt| {
        let mut k = Known::new(salt, 0);
        (0..SPARE).for_each(|n| assert!(k.insert(&hash(n))));
        (0..100_000)
            .map(|n| 1 << 40 | n)
            .filter(|n| k.holds(&hash(*n)))
            .collect::<Vec<u64>>()
    };
    let (a, b) = (filled(SALT), filled([1, 2]));
    let both = a.iter().filter(|n| b.contains(n)).count();
    assert!(a.len() > 500 && both < 50, "{} {both}", a.len());
}

#[test]
fn it_goes_through_the_pipe() {
    let mut k = Known::new(SALT, 5);
    (0..1_200_000).for_each(|n| assert!(k.insert(&hash(n))));
    let sent = bytes(&k);
    let there = Known::read(&sent).unwrap();
    assert!((0..1_200_000).all(|n| there.holds(&hash(n))));
    assert!(bytes(&there) == sent);
    assert_eq!(format!("{there:?}"), "Known");
    for len in [0, 15, 16, 40, 60, sent.len() / 2, sent.len() - 1] {
        assert!(Known::read(&sent[..len]).is_none(), "{len}");
    }
    assert!(Known::read(&[&sent[..], &[0]].concat()).is_none());
    for at in 0..16 {
        let mut bad = sent.clone();
        bad[at] ^= 1;
        assert!(Known::read(&bad).is_none());
    }
}

#[test]
fn it_ends_at_its_limit() {
    // Without filling it: what counts is what it says it has
    let mut k = Known::new(SALT, MAX_ENTRIES - 1_000_000);
    assert_eq!(k.parts[0].room, MAX_ENTRIES);
    k.parts[0].entries = MAX_ENTRIES - 1;
    assert!(k.insert(&hash(1)));
    assert!(!k.insert(&hash(2)));
    assert!(k.holds(&hash(1)) && !k.holds(&hash(2)));
    assert!(bytes(&k).len() <= MAX_BYTES);
    assert_eq!(
        Known::new(SALT, u64::from(u32::MAX)).parts[0].room,
        MAX_ENTRIES
    );
    // Parts that double get there too, and no further
    let mut k = Known::new(SALT, 0);
    let mut parts = 1;
    loop {
        let last = k.parts.last_mut().unwrap();
        last.entries = last.room;
        last.bits = Vec::new();
        if !k.insert(&hash(0)) {
            break;
        }
        parts += 1;
    }
    assert_eq!(
        (parts, k.parts.iter().map(|p| p.room).sum()),
        (MAX_PARTS, MAX_ENTRIES)
    );

    let said = |parts: &[(u64, u64)]| {
        let mut out = [&MAGIC[..], &[0; 16], &[parts.len() as u8]].concat();
        parts.iter().for_each(|(entries, room)| {
            out.extend(entries.to_le_bytes());
            out.extend(room.to_le_bytes());
        });
        parts.iter().for_each(|(_, room)| {
            out.resize(
                out.len() + room.saturating_mul(10).div_ceil(8).min(1_000) as usize,
                0,
            );
        });
        Known::read(&out).is_some()
    };
    assert!(said(&[(3, 8)]) && said(&[(1, 8); MAX_PARTS]));
    assert!(!said(&[]) && !said(&[(1, 8); MAX_PARTS + 1]));
    assert!(!said(&[(9, 8)]) && !said(&[(0, 0)]));
    // Lengths that nothing here has, and that must cost no memory
    assert!(!said(&[(0, u64::MAX)]) && !said(&[(0, MAX_ENTRIES + 1)]) && !said(&[(0, 1 << 26)]));
}
