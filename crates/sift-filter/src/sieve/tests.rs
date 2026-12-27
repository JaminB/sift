//! Every word here is invented.

use super::*;
use crate::{
    engine::tests::{
        panic_in, rules,
        through_the_parser::{fetched, torrent},
    },
    rules::Then,
};

fn sieve() -> Sieve {
    Sieve::new(rules(|d| d.whole("quokkel", Then::Refuse, false)))
}

/// Whether it is kept.
fn kept(sieve: &mut Sieve, name: &str) -> bool {
    let dict = fetched(&torrent(&[], name.as_bytes(), &["vel/dro.mkv", "zorb"]));
    let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
    sieve.filter(info).is_ok()
}

#[test]
fn it_answers_as_its_engine_does() {
    let mut s = sieve();
    assert!(kept(&mut s, "veldro blick"));
    assert!(!kept(&mut s, "veldro quokkel"));
    assert_eq!((s.panics(), s.unreadable()), (0, 0));
}

/// A real panic at every place where the engine counts work. Each refuses that one torrent, which would have passed, and
/// the next is read as if nothing had been.
#[test]
fn a_panic_refuses_that_torrent_and_no_other() {
    let mut s = sieve();
    panic_in(u64::MAX);
    assert!(kept(&mut s, "z0rb blick"));
    let places = u64::MAX - panic_in(u64::MAX);
    assert!(places > 20, "{places}");
    for place in 0..places {
        panic_in(place);
        assert!(!kept(&mut s, "z0rb blick"), "{place}");
        panic_in(u64::MAX);
        assert_eq!(s.panics(), place + 1);
        assert!(kept(&mut s, "z0rb blick"), "{place}");
        assert!(!kept(&mut s, "z0rb quokkel"), "{place}");
    }
}

#[test]
fn what_was_counted_outlives_the_engine() {
    let mut s = sieve();
    let dict = fetched(&torrent(&[], b"v\xf6ldro", &["zorb"]));
    let unreadable = |s: &mut Sieve| {
        let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
        assert_eq!(s.filter(info).err(), Some(Refused));
    };
    unreadable(&mut s);
    panic_in(0);
    assert!(!kept(&mut s, "veldro"));
    panic_in(u64::MAX);
    assert_eq!((s.panics(), s.unreadable()), (1, 1));
    unreadable(&mut s);
    assert_eq!((s.panics(), s.unreadable()), (1, 2));
}
