use super::*;

fn hash(n: u8) -> InfoHash {
    InfoHash([n; 20])
}

#[test]
fn the_early_go_first_then_the_second_number_then_the_newest() {
    let mut ranks = [
        Rank::new(true, 0, 9),
        Rank::new(false, 3, 8),
        Rank::new(false, 0, 1),
        Rank::new(false, 0, 7),
        Rank::new(false, 255, 5),
    ];
    ranks.sort();
    let expected = [
        Rank::new(false, 0, 7),
        Rank::new(false, 0, 1),
        Rank::new(false, 3, 8),
        Rank::new(false, 127, 5),
        Rank::new(true, 0, 9),
    ];
    assert_eq!(ranks, expected);
    assert!(ranks[4].is_late() && !ranks[3].is_late());
    // When it came does not make it better
    assert!(!ranks[0].is_better(ranks[1]) && !ranks[1].is_better(ranks[0]));
    assert!(ranks[1].is_better(ranks[2]) && ranks[3].is_better(ranks[4]));
}

#[test]
fn who_rests_comes_back_when_its_time_is_over_and_not_before() {
    let mut l = Line::default();
    let [a, b] = [1, 2].map(|n| Rank::new(false, 0, n));
    let until = tenths(Duration::from_millis(1234));
    assert_eq!(until, 13);
    l.put(a, until, hash(1));
    l.put(b, 0, hash(2));
    assert_eq!((l.len(), l.first()), (2, Some((b, hash(2)))));
    assert_eq!(l.next(), Some(Duration::from_millis(1300)));
    assert_eq!(l.wakes(Duration::from_millis(1299)), None);
    assert_eq!(l.wakes(Duration::from_millis(1300)), Some((a, hash(1))));
    assert_eq!((l.next(), l.last()), (None, Some((a, hash(1)))));
    l.take(a, 0);
    l.take(b, 0);
    assert_eq!((l.len(), l.first(), l.last()), (0, None, None));
}

#[test]
fn the_last_is_one_that_rests_only_when_all_do() {
    let mut l = Line::default();
    let ranks = [3, 5, 4].map(|second| Rank::new(false, second, 1));
    for (n, rank) in ranks.into_iter().enumerate() {
        l.put(rank, 10 - n as u32, hash(n as u8));
    }
    assert_eq!(l.last(), Some((ranks[1], hash(1))));
    let ready = Rank::new(false, 0, 9);
    l.put(ready, 0, hash(9));
    assert_eq!(l.last(), Some((ready, hash(9))));
    l.take(ranks[1], 9);
    assert_eq!(l.len(), 3);
}
