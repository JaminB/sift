use super::*;

fn hash(n: u8) -> InfoHash {
    InfoHash([n; 20])
}

fn rank(second: u8, count: u64) -> Rank {
    Rank::new(false, second, count)
}

/// Whom it chooses, when each is taken in turn.
fn all(l: &mut Line) -> Vec<u8> {
    let mut all = vec![];
    while let Some((rank, net, hash)) = l.first() {
        l.take(rank, net);
        l.count(net);
        all.push(hash.0[0]);
    }
    all
}

#[test]
fn the_early_go_first_then_the_second_number_then_the_newest() {
    let mut ranks = [
        Rank::new(true, 0, 9),
        rank(3, 8),
        rank(0, 1),
        rank(0, 7),
        rank(255, 5),
    ];
    ranks.sort();
    let expected = [
        rank(0, 7),
        rank(0, 1),
        rank(3, 8),
        rank(127, 5),
        Rank::new(true, 0, 9),
    ];
    assert_eq!(ranks, expected);
    assert!(ranks[4].is_late() && !ranks[3].is_late());
}

#[test]
fn networks_take_turns_and_late_ones_come_after_all() {
    let mut l = Line::default();
    for n in 0..4 {
        l.put(rank(n, n.into()), 1, hash(n));
    }
    l.put(rank(100, 10), 2, hash(10));
    l.put(rank(101, 11), 2, hash(11));
    l.put(Rank::new(true, 0, 20), 3, hash(20));
    assert_eq!((l.len(), l.nets()), (7, 3));
    assert_eq!(all(&mut l), [0, 10, 1, 11, 2, 3, 20]);
    assert_eq!((l.len(), l.nets(), l.last()), (0, 0, None));
    // What each had is remembered
    l.put(rank(0, 30), 1, hash(30));
    l.put(rank(9, 31), 2, hash(31));
    l.put(rank(9, 32), 4, hash(32));
    assert_eq!((l.load(1), l.load(2), l.load(4)), (5, 3, 1));
    assert_eq!(all(&mut l), [32, 31, 30]);
}

#[test]
fn what_a_network_had_counts_half_after_ten_minutes() {
    let mut l = Line::default();
    for _ in 0..5 {
        l.count(1);
    }
    l.count(2);
    l.put(rank(0, 1), 1, hash(1));
    l.put(rank(1, 2), 2, hash(2));
    l.wake(HALF - TENTH);
    assert_eq!((l.load(1), l.load(2)), (6, 2));
    l.wake(HALF);
    assert_eq!((l.load(1), l.load(2)), (3, 1));
    assert_eq!(l.first().unwrap().2, hash(2));
    l.wake(HALF + TENTH);
    assert_eq!(l.load(1), 3);
    l.wake(HALF * 2);
    l.wake(HALF * 3);
    // The same, so the better hash goes first
    assert_eq!((l.load(1), l.load(2)), (1, 1));
    assert_eq!(all(&mut l), [1, 2]);
}

#[test]
fn who_rests_comes_back_when_its_time_is_over_and_not_before() {
    let mut l = Line::default();
    let [a, b] = [1, 2].map(|n| rank(0, n));
    l.put(a, 1, hash(1));
    l.put(b, 1, hash(2));
    // Rounded up, also the part of a millisecond
    l.rest(a, 1, Duration::from_nanos(1_200_000_001));
    assert_eq!((l.len(), l.first()), (2, Some((b, 1, hash(2)))));
    let until = Duration::from_millis(1300);
    assert_eq!(l.next(), Some(until));
    l.take(b, 1);
    l.wake(until - Duration::from_nanos(1));
    assert_eq!(l.first(), None);
    l.wake(until);
    assert_eq!((l.first(), l.next()), (Some((a, 1, hash(1))), None));
    // One that is taken while it rests is gone
    l.rest(a, 1, until * 2);
    l.take(a, 1);
    assert_eq!((l.len(), l.next(), l.last()), (0, None, None));
}

#[test]
fn a_network_rests_as_one() {
    let mut l = Line::default();
    for n in 0..200 {
        l.put(rank(0, n), 1, hash(n as u8));
    }
    l.put(rank(1, 300), 2, hash(250));
    let until = Duration::from_secs(60);
    l.rest_net(1, until);
    assert_eq!(l.first().unwrap().2, hash(250));
    l.take(rank(1, 300), 2);
    assert_eq!((l.first(), l.next(), l.len()), (None, Some(until), 200));
    l.wake(until);
    assert_eq!(l.first().unwrap().2, hash(199));
    // When all it has is gone, nothing is left that rests
    l.rest_net(1, until * 2);
    for n in 0..200 {
        l.take(rank(0, n), 1);
    }
    assert_eq!((l.next(), l.len(), l.nets()), (None, 0, 0));
    l.rest_net(1, until);
    assert_eq!(l.next(), None);
}

#[test]
fn one_call_wakes_64_at_most() {
    let mut l = Line::default();
    for n in 0..100 {
        l.put(rank(0, n), 1, hash(n as u8));
        l.rest(rank(0, n), 1, TENTH);
    }
    l.wake(TENTH);
    let ready = |l: &Line| l.nets[&1].ready.len();
    assert_eq!((ready(&l), l.next()), (MOVES, Some(TENTH)));
    l.wake(TENTH);
    assert_eq!((ready(&l), l.next()), (100, None));
}

/// Whether they rest or not: else a gang that rests keeps its places, and those of others go.
#[test]
fn the_last_is_the_worst_of_the_network_that_has_the_most() {
    let mut l = Line::default();
    for n in 0..5 {
        l.put(rank(n, 1), 1, hash(n));
        l.rest(rank(n, 1), 1, TENTH);
    }
    for n in 10..13 {
        l.put(rank(n, 1), 2, hash(n));
    }
    assert_eq!(l.last(), Some(hash(4)));
    l.take(rank(4, 1), 1);
    l.take(rank(3, 1), 1);
    // As many as the other, and that one has a worse one
    assert_eq!(l.last(), Some(hash(12)));
    l.take(rank(12, 1), 2);
    assert_eq!(l.last(), Some(hash(2)));
}
