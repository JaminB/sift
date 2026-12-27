use super::*;
use std::cell::Cell;

#[test]
fn a_look_that_fails_leaves_nothing_standing() {
    let tried = Cell::new(0);
    let from = |works_at: usize| {
        tried.set(0);
        judged(|| {
            tried.set(tried.get() + 1);
            let card = Card {
                id: 1,
                kind: routes::Kind::Tunnel,
            };
            let route = Route {
                first: [0; 4].into(),
                bits: 0,
                turn: 0,
                cost: 0,
                to: routes::To::Card(1),
            };
            (tried.get() == works_at).then(|| (vec![card], vec![route]))
        })
    };
    assert_eq!(from(1), Seen::On);
    assert_eq!(from(TRIES), Seen::On);
    assert_eq!((from(TRIES + 1), tried.get()), (Seen::NotKnown, TRIES));
}

/// Whatever this machine has: its lists are read whole. What they come to is not said, here or in a failure.
#[test]
fn the_lists_of_this_machine_are_understood() {
    let mut looker = Looker::open();
    let lists = (0..TRIES).find_map(|_| looker.lists());
    let there = lists.is_some_and(|(cards, _)| !cards.is_empty());
    assert!(there);
    looker.look();
}

/// To try a VPN by hand: `cargo test -p sift-keeper what_is_seen_here -- --ignored --nocapture`. Prints one of three words
/// and nothing about cards.
#[test]
#[ignore = "prints what is seen on this machine, checks nothing"]
fn what_is_seen_here() {
    println!("{:?}", Looker::open().look());
}
