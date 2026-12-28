use super::*;
use crate::panel::Share;
use sift_store::deny::Set;
use sift_wire::{
    addr::Filter,
    id::NodeId,
    krpc::Samples,
    peer::{Fetch, PeerId, Step},
};
use std::{collections::HashSet, net::SocketAddrV4};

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
    Past::new(&key(), Shelf::default(), denied, Panel::new([1; 32]))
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
    p.ended(&hash(1), End::Kept([hash(1); 2]), false, HOUR);
    assert_eq!(p.look(&hash(1), HOUR), Look::Stored);
    p.ended(&hash(2), End::Refused(marks(2, 3)), true, HOUR);
    for n in [2, 3] {
        assert_eq!(p.look(&hash(n), HOUR), Look::Never);
    }
    assert_eq!(p.look(&hash(4), HOUR), Look::New);
}

/// 1,000 hybrids, of which the other hash is `n + 1000`. The even ones are decided before anything is sampled, and the others a
/// minute after it. What is told is the same whatever the filter says.
fn crawl(end: impl Fn([InfoHash; 2]) -> End) -> Vec<Option<Figures>> {
    let of = |n: u32| {
        let mut h = [0; 20];
        h[..4].copy_from_slice(&n.to_be_bytes());
        InfoHash(h)
    };
    let mut p = past_with(&Set::new(0));
    p.panel = Panel::of_every_hash();
    let decide = |p: &mut Past<Shelf>, n: u32, now| {
        p.ended(&of(n), end([of(n), of(n + 1000)]), false, now);
    };
    (0..1000)
        .step_by(2)
        .for_each(|n| decide(&mut p, n, Duration::ZERO));
    let mut told = vec![];
    for hour in 0..30 {
        let now = hour * HOUR;
        for n in 0..100 {
            let at = SocketAddrV4::new((20 << 24 | n << 8 | 1).into(), 6881);
            let hashes = (n * 20..n * 20 + 20).map(of).collect();
            let f = Found {
                from: Filter::new(vec![]).allow(at).unwrap(),
                id: NodeId([0; 20]),
                counts: true,
                samples: Samples {
                    hashes,
                    total: None,
                },
            };
            p.met(&f, now);
        }
        if hour == 0 {
            let now = Duration::from_secs(60);
            (1..1000).step_by(2).for_each(|n| decide(&mut p, n, now));
        }
        told.push(p.figures(now));
    }
    told
}

/// Rule 3 of CLAUDE.md, SPEC 8.5. Also of the hash that a hybrid was not found under.
#[test]
fn kept_and_refused_look_the_same_to_the_panel() {
    let kept = crawl(End::Kept);
    let refused = crawl(|both| End::Refused(both.map(|h| Mark::of(&key(), &h))));
    assert_eq!(kept, refused);
    let last = kept.last().unwrap().unwrap();
    assert_eq!(last.decided, Some(Share::About(1000)));
    assert!(kept[1].unwrap().waits.is_some());
    for end in [End::Failed, End::GivenUp] {
        assert!(
            crawl(|_| end)
                .iter()
                .flatten()
                .all(|f| f.decided.is_none() && f.waits.is_none())
        );
    }
}

/// A hybrid that is stored is not fetched again under its other hash.
#[test]
fn a_kept_torrent_is_known_by_both_hashes() {
    let mut p = past_with(&Set::new(0));
    p.ended(&hash(1), End::Kept([hash(1), hash(2)]), false, HOUR);
    assert_eq!(
        [1, 2, 3].map(|n| p.look(&hash(n), HOUR)),
        [Look::Stored, Look::Stored, Look::New]
    );
}

/// A dict of one piece as a peer sends it, taken in by a real [`Fetch`].
fn fetched(dict: &[u8], asked: InfoHash) -> Verified {
    let (mut fetch, _) = Fetch::new(asked, &PeerId([1; 20]), 1000);
    let mut say = |bytes: &[u8]| fetch.receive(bytes).expect("a good peer");
    say(&[
        b"\x13BitTorrent protocol",
        &[0, 0, 0, 0, 0, 16, 0, 0][..],
        &asked.0,
        &[2; 20],
    ]
    .concat());
    let message = |id: u8, head: &str, body: &[u8]| {
        let len = (head.len() + body.len() + 2) as u32;
        [&len.to_be_bytes()[..], &[20, id], head.as_bytes(), body].concat()
    };
    let hello = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{}ee", dict.len());
    say(&message(0, &hello, &[]));
    match say(&message(1, "d8:msg_typei1e5:piecei0ee", dict)) {
        Step::Done(dict) => dict,
        other => panic!("{other:?}"),
    }
}

/// And by the same two as if it had been refused.
#[test]
fn the_hashes_of_a_kept_torrent_are_those_of_a_refused_one() {
    let dict = b"d4:name1:ae";
    let sha1 = InfoHash([
        158, 63, 113, 23, 140, 87, 125, 203, 3, 45, 45, 125, 251, 180, 54, 210, 23, 105, 212, 86,
    ]);
    let v = fetched(dict, sha1);
    let End::Kept(both) = End::kept(&v) else {
        panic!("it was kept");
    };
    assert_eq!(both[0], sha1);
    assert_ne!(both[0], both[1]);
    assert_eq!(both.map(|h| Mark::of(&key(), &h)), Mark::both(&key(), &v));
}

/// A report can be about a torrent that is stored, whose name the filter of the store still has.
#[test]
fn of_one_that_is_barred_nothing_is_said_even_if_it_is_stored() {
    let mut p = past_with(&Set::new(0));
    p.ended(&hash(1), End::Kept([hash(1); 2]), false, HOUR);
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
