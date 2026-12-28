use super::*;
use sift_core::pipe::{Fetched, ToKeeper, Wanted};
use sift_filter::rules::{Draft, Then};
use sift_wire::{
    id::InfoHash,
    peer::{Fetch, PIECE, PeerId, Step, Verified},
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

/// A dict as a peer sends it, taken in by a real [`Fetch`].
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
    for (n, piece) in dict.chunks(PIECE).enumerate() {
        let head = format!("d8:msg_typei1e5:piecei{n}ee");
        if let Step::Done(dict) = say(&message(1, &head, piece)) {
            return dict;
        }
    }
    panic!("it wants more")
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

/// A machine without a network can have one later. The keeper hears of it once, however often it is tried.
#[test]
fn a_way_out_that_does_not_open_is_tried_every_ten_seconds() {
    sift_net::sim::run(async {
        let began = tokio::time::Instant::now();
        let (out, mut frames) = Outbox::new(100, 10_000);
        let tried = std::cell::RefCell::new(Vec::new());
        let open = async || {
            tried.borrow_mut().push(began.elapsed().as_secs());
            match tried.borrow().len() {
                1..4 => Err(io::ErrorKind::NetworkUnreachable.into()),
                n => Ok(n),
            }
        };
        assert_eq!(again_and_again(open, &out).await, 4);
        assert_eq!(*tried.borrow(), [0, 10, 20, 30]);
        let lost = ToKeeper::Event(Event::WayOutLost).frame().unwrap();
        assert_eq!(frames.try_recv().unwrap().0.bytes(), lost.bytes());
        assert!(frames.try_recv().is_err(), "said twice");
        // Nothing to say when it opens at once
        assert_eq!(again_and_again(async || Ok(1), &out).await, 1);
        assert!(frames.try_recv().is_err());
    });
}

/// With settings that no tunnel can be made of, as with a system that refuses for ever.
#[test]
fn a_stop_is_heard_while_the_way_out_does_not_open() {
    sift_net::sim::run(async {
        let mut start = with(&rule_set());
        start.settings.tunnel = Some(b"invented".to_vec().into());
        let (out, mut frames) = Outbox::new(100, 10_000);
        let (stop, stopping) = Stopping::when_told();
        let (ask, wishes) = Wishes::to_ask();
        let mut work = pin!(work(start, out, stopping, wishes));
        let long = tokio::time::timeout(Duration::from_secs(95), &mut work).await;
        assert!(long.is_err(), "it gave up");
        let lost = ToKeeper::Event(Event::WayOutLost).frame().unwrap();
        assert_eq!(frames.try_recv().unwrap().0.bytes(), lost.bytes());
        assert!(frames.try_recv().is_err(), "said twice");
        // Whoever wishes for a file is not left waiting
        let none = ToKeeper::Fetched(Fetched::NoWayOut).frame().unwrap();
        for _ in 0..2 {
            ask.try_send((Wanted::Rules, None)).unwrap();
            let long = tokio::time::timeout(Duration::from_millis(1), &mut work).await;
            assert!(long.is_err());
            assert_eq!(frames.try_recv().unwrap().0.bytes(), none.bytes());
        }
        stop.send_replace(true);
        let soon = tokio::time::timeout(Duration::from_millis(1), work);
        soon.await.expect("it goes on trying");
    });
}

/// The login of the proxy, here one that nobody runs, and the key of a tunnel are held no longer than it takes to open it.
#[test]
fn the_secrets_are_gone_once_the_way_out_is_open() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    rt.unwrap().block_on(async {
        let at = sift_wire::socks::Proxy::new("127.0.0.1:1".parse().unwrap()).unwrap();
        let login = sift_wire::socks::Login::read(b"plum\npear").unwrap();
        let settings = Settings {
            proxy: Some(sift_core::pipe::ProxyWay {
                at,
                login: Some(login),
            }),
            bootstrap: vec![sift_core::pipe::Bootstrap::At(
                "127.0.0.1:2".parse().unwrap(),
            )],
            ..Settings::default()
        };
        let (out, _frames) = Outbox::new(100, 10_000);
        let (_stop, stopping) = Stopping::when_told();
        let (way, left) = open(settings, &stopping, &out).await.unwrap();
        assert!(matches!(way, Way::Socks(_)));
        assert!(left.proxy.is_none() && left.tunnel.is_none());
        assert_eq!(left.bootstrap.len(), 1);
    });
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
