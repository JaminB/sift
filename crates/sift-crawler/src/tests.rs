use super::*;
use sift_filter::rules::{Draft, Then};
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The start message with this rule set.
fn with(rules: &[u8]) -> Start {
    let mut start = Start::default();
    start.set_rules(rules.to_vec().into());
    start
}

fn rule_set() -> Vec<u8> {
    let mut draft = Draft::new([7; 32], 1, [0, 0, 1]);
    draft.whole("quokkel", Then::Refuse, false).unwrap();
    draft.finish().unwrap()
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
        let (out, _frames) = Outbox::new(1, 10);
        let (stop, stopping) = Stopping::when_told();
        let mut work = pin!(work(start, out, stopping));
        assert_eq!(work.as_mut().poll(&mut cx).is_pending(), goes_on);
        if goes_on {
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
