use super::*;
use sift_core::mark::InstallKey;
use sift_wire::id::InfoHash;

fn mark(n: u32) -> Mark {
    let mut hash = [0; 20];
    hash[..4].copy_from_slice(&n.to_be_bytes());
    Mark::of(&InstallKey::new([7; 32]), &InfoHash(hash))
}

fn at(hours: u64, minutes: u64) -> Duration {
    Duration::from_secs(hours * 3600 + minutes * 60)
}

#[test]
fn two_rounds_then_a_day_then_a_week() {
    let (mut r, m) = (Retry::default(), mark(1));
    assert!(r.may_try(&m, at(0, 0)));
    r.failed(&m, at(0, 0));
    assert!(r.may_try(&m, at(0, 0)));
    r.failed(&m, at(0, 59));
    // Never less than a day, and at most an hour more
    assert!(!r.may_try(&m, at(0, 59)) && !r.may_try(&m, at(24, 59)));
    assert!(r.may_try(&m, at(25, 0)));
    for start in [25, 25 + 169, 25 + 2 * 169] {
        assert!(r.may_try(&m, at(start, 0)));
        r.failed(&m, at(start, 59));
        assert!(!r.may_try(&m, at(start + 168, 59)));
        assert!(r.may_try(&m, at(start + 169, 0)));
    }
    assert!(r.may_try(&mark(2), at(1, 0)));
}

#[test]
fn it_forgets_after_two_weeks() {
    let (mut r, m) = (Retry::default(), mark(1));
    (0..3).for_each(|_| r.failed(&m, at(5, 0)));
    // Remembered: one more failure and it waits
    let mut late = Retry::default();
    (0..3).for_each(|_| late.failed(&m, at(5, 0)));
    late.failed(&m, at(5 + 335, 59));
    assert!(!late.may_try(&m, at(5 + 336, 0)));
    // Forgotten: two rounds again
    r.failed(&m, at(5 + 336, 0));
    assert!(r.may_try(&m, at(5 + 336, 0)));
    r.failed(&m, at(5 + 336, 0));
    assert!(!r.may_try(&m, at(5 + 336, 0)));
}

#[test]
fn a_full_row_lets_go_of_the_wait_that_ends_first() {
    let mut r = Retry::default();
    let now = at(10, 0);
    // Seven that wait, and one that does not
    for print in 0..7 {
        (0..2).for_each(|_| r.count(([3, 3], print), now));
    }
    r.count(([3, 3], 7), now);
    r.count(([3, 3], 8), now);
    assert!((0..7).all(|p| !r.may(([3, 3], p), now)));
    // The newcomer took the place of the one that did not wait
    r.count(([3, 3], 8), now);
    assert!(!r.may(([3, 3], 8), now));
    r.count(([3, 3], 7), now);
    assert!(r.may(([3, 3], 7), now));
    assert_eq!((0..9).filter(|p| !r.may(([3, 3], *p), now)).count(), 7);
    // Another row is another matter
    assert!(r.may(([4, 4], 0), now));
}

#[test]
fn a_torrent_goes_to_the_emptier_of_its_two_rows() {
    let mut r = Retry::default();
    let now = at(10, 0);
    let used = |r: &Retry, row: usize| r.rows[row].iter().filter(|f| f.rounds() > 0).count();
    (0..8).for_each(|p| r.count(([1, 2], p), now));
    assert_eq!((used(&r, 1), used(&r, 2)), (4, 4));
    // Counted again where it is, though the other row has more room
    r.count(([2, 5], 1), now);
    assert_eq!((used(&r, 2), used(&r, 5)), (4, 0));
    assert!(!r.may(([2, 5], 1), now) && !r.may(([5, 2], 1), now));
    // Both full: the wait that ends first goes, from whichever row
    let mut r = Retry::default();
    (0..8).for_each(|p| (0..3).for_each(|_| r.count(([1, 1], p), now)));
    (0..8).for_each(|p| (0..2).for_each(|_| r.count(([2, 2], p), now)));
    r.count(([1, 2], 100), now);
    assert!((0..8).all(|p| !r.may(([1, 1], p), now)));
    assert_eq!((0..8).filter(|p| r.may(([2, 2], *p), now)).count(), 1);
}

/// The limit in SPEC 4.4: with 3.7 million that wait, one in 50 is forgotten. With one row each it is one in ten.
#[test]
fn most_places_can_be_used() {
    let mut r = Retry::default();
    let n = |i: u64| i.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    let place = |i: u64| {
        let n = n(i).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let n = n ^ n >> 31;
        let row = |shift: u32| (n >> shift) as usize % ROWS;
        ([row(16), row(40)], n as u32 & 0xffff)
    };
    let many = 3_700_000;
    for i in 0..many {
        (0..2).for_each(|_| r.count(place(i), at(1, 0)));
    }
    let gone = (0..many).filter(|i| r.may(place(*i), at(1, 0))).count();
    assert!(gone < 90_000, "{gone}");
}

/// For a do-not-fetch set that is full.
#[test]
fn a_refused_torrent_waits_a_week() {
    let (mut r, m) = (Retry::default(), mark(1));
    r.refused(&m, at(0, 0));
    assert!(!r.may_try(&m, at(168, 0)) && r.may_try(&m, at(169, 0)));
    r.refused(&m, at(169, 0));
    assert!(!r.may_try(&m, at(337, 0)));
}

/// The do-not-fetch set uses the first 16 bytes. A torrent it wrongly bars must not be one that is wrongly delayed here.
#[test]
fn the_place_comes_from_the_end_of_the_mark() {
    let m = mark(1);
    let b = &m.bytes()[24..];
    let ([one, two], print) = place(&m);
    assert_eq!(print, u32::from(b[0]) | u32::from(b[1]) << 8);
    let row = |at: usize| {
        (usize::from(b[at]) | usize::from(b[at + 1]) << 8 | usize::from(b[at + 2]) << 16) % ROWS
    };
    assert_eq!((one, two), (row(2), row(5)));
}

#[test]
fn it_never_grows() {
    let mut r = Retry::default();
    assert_eq!(size_of_val(&r.rows[..]), 16 << 20);
    for n in 0..20_000 {
        r.failed(&mark(n), at(1, 0));
    }
    assert_eq!((r.rows.len(), r.rows.capacity()), (ROWS, ROWS));
}

/// Every place taken by something that waits: the most often it can be wrong.
#[test]
fn another_torrent_waits_once_in_four_thousand() {
    let mut r = Retry::default();
    let mut x = 1u64;
    let mut next = || {
        // splitmix64
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for row in &mut r.rows {
        for f in row {
            *f = Failed::new(next() as u32 & 0xffff, 0, 3);
        }
    }
    let tries = 2_000_000;
    let place = |n: u64| {
        let row = |shift: u32| (n >> shift) as usize % ROWS;
        ([row(16), row(40)], n as u32 & 0xffff)
    };
    let wrong = (0..tries)
        .filter(|_| !r.may(place(next()), at(1, 0)))
        .count();
    let one_in = tries as usize / wrong;
    assert!((3_300..5_100).contains(&one_in), "{one_in}");
}

/// The hours run out after 22 months. Then it starts empty and works on.
#[test]
fn the_end_of_the_hours_only_empties_it() {
    let (mut r, m) = (Retry::default(), mark(1));
    let last = u64::from(LAST_HOUR);
    (0..2).for_each(|_| r.failed(&m, at(last, 0)));
    assert!(!r.may_try(&m, at(last, 0)));
    assert!(r.may_try(&m, at(last + 1, 0)));
    let other = mark(2);
    (0..2).for_each(|_| r.failed(&other, at(last + 1, 0)));
    assert!(r.may_try(&m, at(last + 1, 0)));
    assert!(!r.may_try(&other, at(last + 25, 0)));
    assert!(r.may_try(&other, at(last + 26, 0)));
}

#[test]
fn nothing_is_shown() {
    assert_eq!(format!("{:?}", Retry::default()), "Retry");
}
