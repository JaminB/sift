use super::*;
use sift_core::pipe::{Fetched, ToKeeper, Wanted};
use sift_filter::rules::{Draft, Then};
use sift_wire::{
    id::InfoHash,
    peer::{Fetch, PeerId, Step, Verified},
};
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

/// For the tests of the stages.
pub mod crawl;

/// The start message with this rule set.
pub fn with(rules: &[u8]) -> Start {
    let mut start = Start::default();
    start.set_rules(rules.to_vec().into());
    start
}

pub fn rule_set() -> Vec<u8> {
    let mut draft = Draft::new([7; 32], 1, [0, 0, 1]);
    draft.whole("quokkel", Then::Refuse, false).unwrap();
    draft.finish().unwrap()
}

/// A dict of one piece as a peer sends it, taken in by a real [`Fetch`].
pub fn fetched(dict: &[u8], asked: InfoHash) -> Verified {
    let (mut fetch, _) = Fetch::new(asked, &PeerId([1; 20]), u32::MAX);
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

/// It ends by itself without one, and with one only when it is asked to.
#[test]
fn without_a_rule_set_there_is_no_crawl() {
    let mut cx = Context::from_waker(Waker::noop());
    for (start, goes_on) in [
        (Start::default(), false),
        (with(b"plum"), false),
        (with(&rule_set()), true),
    ] {
        let (out, mut frames) = Outbox::new(1, 10);
        let (stop, stopping) = Stopping::when_told();
        let (ask, wishes) = Wishes::to_ask();
        let mut work = pin!(work(start, out, stopping, wishes));
        assert_eq!(work.as_mut().poll(&mut cx).is_pending(), goes_on);
        if goes_on {
            // It has no way out, and says so
            ask.try_send((Wanted::Rules, None)).unwrap();
            assert!(work.as_mut().poll(&mut cx).is_pending());
            let said = frames.try_recv().unwrap().0;
            let none = ToKeeper::Fetched(Fetched::NoWayOut);
            assert_eq!(said.bytes(), none.frame().unwrap().bytes());
            stop.send(true).unwrap();
            assert_eq!(work.as_mut().poll(&mut cx), Poll::Ready(()));
        }
    }
}

#[test]
fn without_a_whole_rule_set_there_is_no_filter() {
    let rules = rule_set();
    assert!(sieve(&with(&rules)).is_some());
    assert!(sieve(&Start::default()).is_none());
    assert!(sieve(&with(b"")).is_none());
    assert!(sieve(&with(&rules[..rules.len() - 1])).is_none());
    // For a newer Sift
    let mut draft = Draft::new([7; 32], 1, [u16::MAX; 3]);
    draft.whole("quokkel", Then::Refuse, false).unwrap();
    assert!(sieve(&with(&draft.finish().unwrap())).is_none());
}
