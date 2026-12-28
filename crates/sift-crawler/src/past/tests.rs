use super::*;
use sift_store::deny::Set;
use std::collections::HashSet;

const HOUR: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Shelf(HashSet<InfoHash>);

impl Stored for Shelf {
    fn holds(&self, hash: &InfoHash) -> bool {
        self.0.contains(hash)
    }

    fn add(&mut self, hash: &InfoHash) {
        self.0.insert(*hash);
    }
}

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

fn past_with(set: &Set) -> Past<Shelf> {
    let bytes: Vec<u8> = set.pieces(&key()).iter().flatten().copied().collect();
    let denied = View::read(&bytes[..], &key()).unwrap();
    Past::new(&key(), Shelf::default(), denied)
}

fn hash(n: u8) -> InfoHash {
    InfoHash([n; 20])
}

fn marks(a: u8, b: u8) -> [Mark; 2] {
    [a, b].map(|n| Mark::of(&key(), &hash(n)))
}

#[test]
fn what_is_known_is_not_asked_about() {
    let mut p = past_with(&Set::new(0));
    assert_eq!(p.look(&hash(1), HOUR), Look::New);
    p.ended(&hash(1), End::Kept, false, HOUR);
    assert_eq!(p.look(&hash(1), HOUR), Look::Stored);
    p.ended(&hash(2), End::Refused(marks(2, 3)), true, HOUR);
    for n in [2, 3] {
        assert_eq!(p.look(&hash(n), HOUR), Look::Never);
    }
    assert_eq!(p.look(&hash(4), HOUR), Look::New);
}

#[test]
fn kept_and_refused_are_decided_and_a_failed_round_is_not() {
    let mut p = past_with(&Set::new(0));
    p.ended(&hash(1), End::Kept, false, HOUR);
    p.ended(&hash(2), End::Refused(marks(2, 3)), true, HOUR);
    p.ended(&hash(4), End::Failed, true, HOUR);
    p.ended(&hash(5), End::GivenUp, true, HOUR);
    let decided = [1, 2, 3, 4, 5, 6].map(|n| p.decided(&hash(n)));
    assert_eq!(decided, [true, true, true, false, false, false]);
}

/// A report can be about a torrent that is stored, whose name the filter of the store still has.
#[test]
fn of_one_that_is_barred_nothing_is_said_even_if_it_is_stored() {
    let mut p = past_with(&Set::new(0));
    p.ended(&hash(1), End::Kept, false, HOUR);
    p.learn(&Mark::of(&key(), &hash(1)));
    assert_eq!(p.look(&hash(1), HOUR), Look::Never);
}

#[test]
fn a_torrent_that_failed_has_two_rounds_and_then_waits() {
    let mut p = past_with(&Set::new(0));
    p.ended(&hash(1), End::Failed, false, HOUR);
    assert_eq!(p.look(&hash(1), HOUR), Look::New);
    p.ended(&hash(1), End::Failed, false, HOUR);
    assert_eq!(p.look(&hash(1), 24 * HOUR), Look::Never);
    assert_eq!(p.look(&hash(1), 26 * HOUR), Look::New);
}

/// Else an outage in the middle of each would let one hash be told to strangers without end.
#[test]
fn a_round_that_was_given_up_counts_when_strangers_were_asked() {
    let mut p = past_with(&Set::new(0));
    for _ in 0..9 {
        p.ended(&hash(1), End::GivenUp, false, HOUR);
    }
    assert_eq!(p.look(&hash(1), HOUR), Look::New);
    for _ in 0..2 {
        p.ended(&hash(1), End::GivenUp, true, HOUR);
    }
    assert_eq!(p.look(&hash(1), HOUR), Look::Never);
}
