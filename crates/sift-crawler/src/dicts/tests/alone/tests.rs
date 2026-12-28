//! The workers with peers that do what a test says, to the millisecond. This is no simulator: the bytes that Sift sends are
//! compared here where they matter, and the emission check reads those of the runs in `tests.rs`.

use super::*;
use crate::{
    peers::Ended,
    tests::{crawl::key, rule_set, with},
};
use sha1::{Digest, Sha1};
use sift_core::{info::Unfiltered, mark::Mark};
use sift_net::{gate::Gate, gate::Lost, transport::Inspect};
use sift_wire::{addr::Filter, encode::Out};
use std::{
    future::pending,
    net::{Ipv4Addr, SocketAddrV4},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// A claim of these tests only carries it.
const KEPT: End = End::Kept([InfoHash([0; 20]); 2]);
const MS: Duration = Duration::from_millis(1);

/// What a peer does on a connection, in this order. Whatever Sift says is taken down and changes nothing.
#[derive(Clone)]
enum Act {
    Wait(Duration),
    Say(Vec<u8>),
    /// Hangs up. Without it the connection stays open.
    Close,
}
use Act::{Close, Say, Wait};

#[derive(Clone)]
enum Peer {
    Dead,
    /// After 0.2 s.
    Fails(io::ErrorKind),
    /// Connects after this time.
    Up(Duration, Vec<Act>),
}

#[derive(Default)]
struct Seen {
    /// When each connection was begun, to whom, what Sift said and when it was over.
    dials: Vec<(Duration, Contact, Vec<u8>, Option<Duration>)>,
}

struct Fake {
    gate: Gate,
    start: Instant,
    peers: Mutex<std::collections::BTreeMap<Contact, Peer>>,
    seen: Arc<Mutex<Seen>>,
}

impl Transport for Fake {
    type Stream = DuplexStream;

    fn send(&self, _: Contact, _: &[u8]) -> Result<(), Lost> {
        panic!("a worker sends no datagram")
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        pending().await
    }

    async fn connect(&self, to: Contact) -> io::Result<DuplexStream> {
        let (n, start) = (lock(&self.seen).dials.len(), self.start);
        lock(&self.seen)
            .dials
            .push((start.elapsed(), to, vec![], None));
        let over = Over(n, start, self.seen.clone());
        let peer = lock(&self.peers).get(&to).cloned();
        let acts = match peer.unwrap_or(Peer::Dead) {
            Peer::Dead => return pending().await,
            Peer::Fails(kind) => {
                sleep(200 * MS).await;
                return Err(kind.into());
            }
            Peer::Up(after, acts) => {
                sleep(after).await;
                acts
            }
        };
        let (near, far) = duplex(1 << 23);
        tokio::spawn(async move {
            let over = over;
            let (mut read, mut write) = tokio::io::split(far);
            let acting = async {
                for act in acts {
                    match act {
                        Wait(time) => sleep(time).await,
                        Say(bytes) => drop(write.write_all(&bytes).await),
                        Close => return,
                    }
                }
                pending().await
            };
            let reading = async {
                let mut buf = [0; 4096];
                while let Ok(n @ 1..) = read.read(&mut buf).await {
                    lock(&over.2).dials[over.0].2.extend(&buf[..n]);
                }
            };
            first(reading, acting).await;
        });
        Ok(near)
    }

    fn state(&self) -> watch::Receiver<State> {
        self.gate.watch()
    }

    fn stop(&self) {
        self.gate.set(State::Lost);
    }

    fn inspect(&self, _: Inspect) {}
}

/// Says when a connection, or an attempt, was over.
struct Over(usize, Instant, Arc<Mutex<Seen>>);

impl Drop for Over {
    fn drop(&mut self) {
        lock(&self.2).dials[self.0].3 = Some(self.1.elapsed());
    }
}

struct Bench {
    way: Arc<Fake>,
    crew: Crew<Fake>,
    queue: mpsc::Receiver<Fetched>,
    alive: Alive,
}

impl Bench {
    fn new() -> Self {
        Self::with(Budget::default(), ALL)
    }

    fn with(budget: Budget, tries: Tries) -> Self {
        let way = Arc::new(Fake {
            gate: Gate::default(),
            start: Instant::now(),
            peers: Mutex::default(),
            seen: Arc::default(),
        });
        way.gate.set(State::Ready);
        let budgets = Budgets::new(&budget).unwrap();
        let mut rng = Rng::new(1);
        let alive = Alive::alone();
        let (crew, queue) = Crew::with(
            way.clone(),
            &budgets,
            alive.clone(),
            move || rng.bytes(),
            tries,
        );
        Self {
            way,
            crew,
            queue,
            alive,
        }
    }

    fn peer(&self, c: Contact, does: Peer) {
        lock(&self.way.peers).insert(c, does);
    }

    /// Gives a worker this torrent.
    async fn fetch(&self, hash: InfoHash, peers: &[Contact]) -> Ended {
        self.fetch_so(hash, peers, false).await
    }

    async fn fetch_so(&self, hash: InfoHash, peers: &[Contact], patient: bool) -> Ended {
        let (claim, ended) = Claim::alone(hash);
        let torrent = Torrent {
            hash,
            peers: peers.to_vec(),
            seen: 7,
            sampled: 3,
            patient,
            claim,
        };
        let worker = timeout(SEC, self.crew.idle())
            .await
            .expect("a worker is free");
        worker.unwrap().fetch(torrent);
        ended
    }

    /// Waits for the end of a torrent that brings no dict, and gives the time.
    async fn end(&self, ended: &Ended) -> (End, Duration) {
        loop {
            if let Some((_, end)) = lock(ended).first() {
                return (*end, self.way.start.elapsed());
            }
            sleep(MS).await;
        }
    }

    fn hear_all_the_time(&self) {
        let alive = self.alive.clone();
        tokio::spawn(async move {
            loop {
                alive.note();
                sleep(100 * MS).await;
            }
        });
    }

    fn dials(&self) -> Vec<(Duration, Contact, usize, Option<Duration>)> {
        let seen = lock(&self.way.seen);
        let dials = seen.dials.iter();
        dials.map(|d| (d.0, d.1, d.2.len(), d.3)).collect()
    }

    fn last(&self, c: Contact) -> Option<Last> {
        lock(&self.crew.0.inner).repute.last(c)
    }

    /// Whether this peer may be tried, for another torrent.
    fn may_dial(&self, c: Contact) -> Result<(), No> {
        let now = self.crew.0.now();
        let slot = lock(&self.crew.0.inner)
            .dials
            .dial(c, &InfoHash([99; 20]), now);
        slot.map(drop)
    }

    fn ended(&self, cause: Cause) -> u64 {
        self.crew.tally().ended(cause)
    }
}

/// An hour has to do, or something never ends.
fn go(test: impl Future<Output = ()>) {
    run(async {
        let hour = timeout(3600 * SEC, test).await;
        hour.expect("it never ends");
    });
}

/// Each in a /16 of its own.
fn peer(n: u16) -> Contact {
    let [a, b] = n.to_be_bytes();
    let at = SocketAddrV4::new(Ipv4Addr::new(20 + a, b, 1, 1), 6881);
    Filter::new(vec![]).allow(at).unwrap()
}

fn dict(n: usize) -> (InfoHash, Vec<u8>) {
    let dict: Vec<u8> = (0..n).map(|i| (i / 7) as u8).collect();
    (InfoHash(Sha1::digest(&dict).into()), dict)
}

fn handshake(hash: &InfoHash) -> Vec<u8> {
    [
        b"\x13BitTorrent protocol",
        &[0, 0, 0, 0, 0, 0x10, 0, 0][..],
        &hash.0,
        &[5; 20],
    ]
    .concat()
}

fn extended(id: u8, body: &[u8]) -> Vec<u8> {
    let len = (2 + body.len() as u32).to_be_bytes();
    [&len[..], &[20, id], body].concat()
}

fn hello(size: i64) -> Vec<u8> {
    let names = Out::dict([(b"ut_metadata", Out::Int(3))]);
    let hello = [(&b"m"[..], names), (b"metadata_size", Out::Int(size))];
    extended(0, &Out::dict(hello).encode())
}

fn piece(dict: &[u8], n: usize) -> Vec<u8> {
    let head = Out::dict([
        (&b"msg_type"[..], Out::Int(1)),
        (b"piece", Out::Int(n as i64)),
        (b"total_size", Out::Int(dict.len() as i64)),
    ]);
    let end = dict.len().min((n + 1) << 14);
    extended(1, &[&head.encode(), &dict[n << 14..end]].concat())
}

/// Both handshakes at once and then a piece every so often.
fn serves(hash: &InfoHash, dict: &[u8], every: Duration) -> Vec<Act> {
    let mut acts = vec![Say(handshake(hash)), Say(hello(dict.len() as i64))];
    for n in 0..dict.len().div_ceil(1 << 14) {
        acts.extend([Wait(every), Say(piece(dict, n))]);
    }
    acts
}

/// Has the dict and gives it at once.
fn good(hash: &InfoHash, dict: &[u8]) -> Peer {
    Peer::Up(100 * MS, serves(hash, dict, 50 * MS))
}

/// If one of these has to change, SPEC 8.2 and 13 change with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!((HANDSHAKES, STALL, WHOLE), (5 * SEC, 3 * SEC, 15 * SEC));
    assert_eq!(
        (VERIFIED, PATIENCE, TORRENT, CLOSING),
        (256, 5 * SEC, 30 * SEC, 2 * SEC)
    );
}

#[test]
fn a_dict_comes_out_with_what_is_known_of_it_and_shows_nothing() {
    go(async {
        let mut b = Bench::new();
        let (hash, dict) = dict(40_000);
        b.peer(peer(1), good(&hash, &dict));
        let ended = b.fetch(hash, &[peer(1)]).await;
        let f = b.queue.recv().await.unwrap();
        assert_eq!(f.dict.bytes(), dict);
        assert_eq!((f.seen, f.sampled), (7, 3));
        assert_eq!(format!("{f:?}"), "Fetched");
        // Nobody has said anything of it yet, and its room is still taken
        assert!(lock(&ended).is_empty());
        assert_eq!(b.crew.0.metadata.used(), 40_000);
        f.claim.end(KEPT);
        drop(f.room);
        assert_eq!(lock(&ended)[..], [(hash, KEPT)]);
        assert_eq!(b.crew.0.metadata.used(), 0);
        // The connection was closed before
        let (_, _, _, over) = b.dials()[0];
        assert_eq!(over, Some(250 * MS));
        assert_eq!(b.last(peer(1)), Some(Last::Dict));
        // Its address rests for a second and not longer
        assert!(matches!(b.may_dial(peer(1)), Err(No::Rest(_))));
        sleep(1100 * MS).await;
        assert_eq!(b.may_dial(peer(1)), Ok(()));
        let t = b.crew.tally();
        assert_eq!((t.torrents, t.dials, t.connected, t.dicts), (1, 1, 1, 1));
        assert!(t.useful > 40_000 && t.wasted == 0);
    });
}

/// Every limit in time of SPEC 13, just in time and just too late.
#[test]
fn a_peer_has_so_long_and_no_longer() {
    let (hash, dict) = dict(5 << 14);
    let shake = Say(handshake(&hash));
    let hello = Say(hello(dict.len() as i64));
    let all = |every| serves(&hash, &dict, every);
    let with = |acts: &[Act]| [acts, &all(MS)[2..]].concat();
    let up = |acts: Vec<Act>| Peer::Up(100 * MS, acts);
    for (what, peer_does, over) in [
        ("connects in time", Peer::Up(1999 * MS, all(MS)), None),
        (
            "connects late",
            Peer::Up(2001 * MS, all(MS)),
            Some((2000, Cause::Silent)),
        ),
        (
            "both handshakes in time",
            up(with(&[
                Wait(2500 * MS),
                shake.clone(),
                Wait(2499 * MS),
                hello.clone(),
            ])),
            None,
        ),
        (
            "the second is late",
            up(with(&[
                Wait(2500 * MS),
                shake.clone(),
                Wait(2501 * MS),
                hello.clone(),
            ])),
            Some((5100, Cause::Slow)),
        ),
        ("a piece every 2.9 s", up(all(2900 * MS)), None),
        (
            "no piece for 3 s",
            up(all(3001 * MS)),
            Some((3100, Cause::Stalled)),
        ),
        (
            "15 s in all",
            up([
                &[shake.clone(), Wait(590 * MS), hello.clone()],
                &all(2860 * MS)[2..],
            ]
            .concat()),
            None,
        ),
        (
            "more than 15 s in all",
            up([&[shake, Wait(610 * MS), hello], &all(2860 * MS)[2..]].concat()),
            Some((15_000, Cause::Stalled)),
        ),
    ] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            b.peer(peer(1), peer_does);
            let ended = b.fetch(hash, &[peer(1)]).await;
            match over {
                None => {
                    let f = timeout(20 * SEC, b.queue.recv()).await;
                    assert!(f.is_ok(), "{what}");
                }
                Some((ms, cause)) => {
                    assert_eq!(b.end(&ended).await.0, End::Failed, "{what}");
                    assert_eq!(b.dials()[0].3, Some(ms * MS), "{what}");
                    assert_eq!(b.ended(cause), 1, "{what}: {:?}", b.crew.tally());
                }
            }
        });
    }
}

/// What each kind of end says of the torrent and of the peer, and for how long the peer is let alone.
#[test]
fn every_end_has_its_verdict() {
    use io::ErrorKind::*;
    let (hash, dict) = dict(20_000);
    let up = |acts: Vec<Act>| Peer::Up(100 * MS, acts);
    let shaken = |more: Vec<Act>| up([vec![Say(handshake(&hash))], more].concat());
    let no_ext = {
        let mut h = handshake(&hash);
        h[25] = 0;
        up(vec![Say(h)])
    };
    let mut wrong = dict.clone();
    wrong[19_999] ^= 1;
    let reject = Out::dict([(b"msg_type", Out::Int(2)), (b"piece", Out::Int(0))]).encode();
    let no_name = Out::dict([(b"m", Out::dict([(b"ut_pex", Out::Int(1))]))]).encode();
    let size = hello(20_000);
    // 10 minutes after no connection, and a minute after one
    let (long, short) = (600 * SEC, 60 * SEC);
    let failed = |cause, last, rest| (End::Failed, cause, Some(last), rest);
    let dead = |cause| failed(cause, Last::Dead, long);
    let nothing = |cause| failed(cause, Last::Nothing, short);
    // This machine's own trouble, which counts against nobody. The place rests all the same: a packet may have left
    let ours = |end| (end, Cause::NoWord, None, long);
    for (does, (end, cause, last, rest)) in [
        (Peer::Dead, dead(Cause::Silent)),
        (Peer::Fails(ConnectionRefused), dead(Cause::Refused)),
        (Peer::Fails(HostUnreachable), dead(Cause::Silent)),
        (Peer::Fails(TimedOut), dead(Cause::Silent)),
        (Peer::Fails(Other), dead(Cause::Silent)),
        (Peer::Fails(NetworkUnreachable), ours(End::Unreached)),
        (Peer::Fails(NetworkDown), ours(End::GivenUp)),
        (Peer::Fails(PermissionDenied), ours(End::Unreached)),
        (Peer::Fails(AddrInUse), ours(End::Unreached)),
        (up(vec![Close]), nothing(Cause::HungUp)),
        (up(vec![Say(vec![7; 96])]), nothing(Cause::Foreign)),
        (
            up(vec![Say(handshake(&InfoHash([1; 20])))]),
            nothing(Cause::OtherHash),
        ),
        (no_ext, nothing(Cause::NoExtensions)),
        (
            shaken(vec![Say(extended(0, &no_name))]),
            nothing(Cause::NoMetadata),
        ),
        (shaken(vec![Say(hello(0))]), nothing(Cause::NoMetadata)),
        (
            shaken(vec![Say(hello((4 << 20) + 1))]),
            nothing(Cause::TooLarge),
        ),
        (
            shaken(vec![Say(size.clone()), Say(extended(1, &reject))]),
            nothing(Cause::Rejected),
        ),
        (
            shaken(vec![Say(size.clone()), Say(piece(&dict, 0)), Close]),
            nothing(Cause::HungUp),
        ),
        (up(serves(&hash, &wrong, MS)), nothing(Cause::WrongHash)),
        (
            shaken(vec![Say(size), Say(extended(1, b"plum"))]),
            nothing(Cause::Broken),
        ),
    ] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            let c = peer(1);
            b.peer(c, does);
            let ended = b.fetch(hash, &[c]).await;
            assert_eq!(b.end(&ended).await.0, end, "{cause:?}");
            assert_eq!(b.ended(cause), 1, "{cause:?}: {:?}", b.crew.tally());
            assert_eq!(b.last(c), last, "{cause:?}");
            // The rest began when the attempt ended, and not when somebody asks
            let now = b.crew.0.now();
            sleep(30 * SEC).await;
            let Err(No::Rest(until)) = b.may_dial(c) else {
                panic!("{cause:?}: no rest");
            };
            assert!(
                until <= now + rest + 100 * MS && until > now + rest / 2,
                "{cause:?}"
            );
            assert!(b.queue.try_recv().is_err());
            assert_eq!(b.crew.0.metadata.used(), 0);
            assert!(b.dials()[0].3.is_some(), "{cause:?}: still open");
        });
    }
}

/// SPEC 13: the claim alone ends it, and nothing was asked for.
#[test]
fn a_size_is_taken_up_to_the_limit_and_refused_above_it() {
    let (hash, dict) = dict(100_000);
    for (most, taken) in [(100_000, true), (99_999, false)] {
        go(async {
            let budget = Budget {
                info_dict_bytes: most,
                ..Budget::default()
            };
            let mut b = Bench::with(budget, ALL);
            b.peer(peer(1), good(&hash, &dict));
            let ended = b.fetch(hash, &[peer(1)]).await;
            if taken {
                assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), dict);
                return;
            }
            // Its word is no refusal (SPEC 4.4)
            assert_eq!(b.end(&ended).await.0, End::Failed);
            assert_eq!(b.ended(Cause::TooLarge), 1);
            sleep(SEC).await;
            let hello = Fetch::new(hash, &PeerId([0; 20]), 1).1;
            assert_eq!(b.dials()[0].2, hello.len(), "more than the handshakes");
        });
    }
}

#[test]
fn peers_are_tried_one_after_the_other_and_whoever_gave_something_first() {
    go(async {
        let mut b = Bench::new();
        b.hear_all_the_time();
        let (first, one) = dict(5000);
        let [none, gave, nothing, new, also_new] = [1, 2, 3, 4, 5].map(peer);
        b.peer(gave, good(&first, &one));
        b.peer(nothing, Peer::Up(100 * MS, vec![Close]));
        // Each once, for a torrent of its own
        let ended = b.fetch(first, &[gave]).await;
        b.queue.recv().await.unwrap().claim.end(KEPT);
        for (n, c) in [none, nothing].into_iter().enumerate() {
            let ended = b.fetch(InfoHash([n as u8; 20]), &[c]).await;
            assert_eq!(b.end(&ended).await.0, End::Failed);
        }
        assert_eq!(b.end(&ended).await.0, KEPT);
        sleep(601 * SEC).await;
        let before = b.dials().len();
        b.peer(gave, Peer::Fails(io::ErrorKind::ConnectionRefused));
        let (hash, _) = dict(6000);
        let ended = b.fetch(hash, &[none, nothing, new, also_new, gave]).await;
        assert_eq!(b.end(&ended).await.0, End::Failed);
        let dials = &b.dials()[before..];
        let order: Vec<_> = dials.iter().map(|d| d.1).collect();
        assert!(order == [gave, new, also_new, nothing, none]);
        // Never two at once
        let mut pairs = dials.windows(2);
        assert!(pairs.all(|d| d[0].3.unwrap() <= d[1].0));
    });
}

/// The next peer has its turn when one gives nothing, and the first that gives the dict ends it.
#[test]
fn the_first_dict_ends_it() {
    go(async {
        let mut b = Bench::new();
        let (hash, dict) = dict(5000);
        b.peer(peer(1), Peer::Up(100 * MS, vec![Close]));
        b.peer(peer(2), good(&hash, &dict));
        b.peer(peer(3), good(&hash, &dict));
        b.fetch(hash, &[1, 2, 3].map(peer)).await;
        assert!(b.queue.recv().await.is_some());
        sleep(60 * SEC).await;
        assert_eq!(b.dials().len(), 2);
    });
}

/// Without a word from anybody a silence can be that of the way out.
#[test]
fn a_silence_counts_only_while_others_are_heard() {
    for (heard_after, end, last) in [
        (None, End::GivenUp, None),
        (Some(1), End::Failed, Some(Last::Dead)),
        (Some(1900), End::Failed, Some(Last::Dead)),
    ] {
        go(async {
            let b = Bench::new();
            // Before it began says nothing
            b.alive.note();
            let ended = b.fetch(InfoHash([1; 20]), &[peer(1)]).await;
            sleep(Duration::ZERO).await;
            if let Some(ms) = heard_after {
                sleep(ms * MS).await;
                b.alive.note();
            }
            let (how, at) = b.end(&ended).await;
            assert_eq!(how, end);
            assert!(at >= MOST && at < MOST + 5 * MS, "{at:?}");
            assert_eq!(b.last(peer(1)), last);
        });
    }
}

/// Somebody names a good peer for made-up torrents, or another port of its address, so that it rests when its own torrent
/// comes. That torrent has not failed.
#[test]
fn a_peer_that_rests_for_another_torrent_says_nothing_about_this_one() {
    go(async {
        let mut b = Bench::new();
        b.hear_all_the_time();
        let (hash, dict) = dict(5000);
        let good_one = peer(1);
        let same_place = SocketAddrV4::new(*good_one.addr().ip(), 6881 + 4);
        let same_place = Filter::new(vec![]).allow(same_place).unwrap();
        b.peer(good_one, Peer::Up(100 * MS, vec![Close]));
        for (named, rest) in [(good_one, 60), (same_place, 600)] {
            let made_up = InfoHash([rest as u8; 20]);
            let ended = b.fetch(made_up, &[named]).await;
            assert_eq!(b.end(&ended).await.0, End::Failed);
            let ended = b.fetch(hash, &[good_one]).await;
            assert_eq!(b.end(&ended).await.0, End::Unreached, "{rest}");
            // Beside one that failed too: whoever has it was not asked
            let ended = b.fetch(hash, &[good_one, peer(1000 + rest)]).await;
            assert_eq!(b.end(&ended).await.0, End::Unreached, "{rest}");
            sleep(u32::from(rest) * SEC + SEC).await;
        }
        b.peer(good_one, good(&hash, &dict));
        b.fetch(hash, &[good_one]).await;
        assert!(b.queue.recv().await.is_some());
    });
}

/// One that did not connect a moment ago is dead for the next torrent as well, and one had its chance at this torrent.
#[test]
fn who_had_its_chance_is_not_asked_twice() {
    go(async {
        let b = Bench::new();
        b.hear_all_the_time();
        for hash in [1, 2] {
            let ended = b.fetch(InfoHash([hash; 20]), &[peer(1)]).await;
            assert_eq!(b.end(&ended).await.0, End::Failed);
        }
        assert_eq!(b.dials().len(), 1);
        b.peer(peer(2), Peer::Up(100 * MS, vec![Close]));
        for _ in 0..2 {
            let ended = b.fetch(InfoHash([3; 20]), &[peer(2)]).await;
            assert_eq!(b.end(&ended).await.0, End::Failed);
            sleep(61 * SEC).await;
        }
        assert_eq!(b.dials().len(), 2);
    });
}

/// An address has a second of peace after each connection. That is waited for, and a connection that takes long is not.
#[test]
fn an_address_that_is_busy_for_a_moment_is_waited_for() {
    let port = |n: u16| {
        let at = SocketAddrV4::new(*peer(1).addr().ip(), 7000 + n);
        Filter::new(vec![]).allow(at).unwrap()
    };
    let (first, one) = dict(5000);
    let (second, two) = dict(6000);
    // How long the first one takes for its dict
    for (every, waits) in [(50 * MS, true), (3 * SEC, true), (9 * SEC, false)] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            let slow = [Say(handshake(&first)), Wait(every / 2), Say(hello(5000))];
            let slow = [&slow[..], &[Wait(every / 2), Say(piece(&one, 0))]].concat();
            b.peer(port(0), Peer::Up(100 * MS, slow));
            b.peer(port(1), good(&second, &two));
            b.fetch(first, &[port(0)]).await;
            let ended = b.fetch(second, &[port(1)]).await;
            if !waits {
                assert_eq!(b.end(&ended).await.0, End::Unreached);
                return;
            }
            for dict in [&one, &two] {
                assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), dict);
            }
            let dials = b.dials();
            let pause = dials[1].0 - dials[0].3.unwrap();
            assert!(pause >= SEC && pause < 1400 * MS, "{pause:?}");
        });
    }
}

/// A lost way out is nobody's fault, however short the loss.
#[test]
fn a_loss_gives_up_everything_and_counts_against_nobody() {
    for comes_back in [true, false] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            let (hash, dict) = dict(40_000);
            // One is being connected to, one shakes hands, one sends pieces, and one waits for its peer
            b.peer(peer(2), Peer::Up(100 * MS, vec![]));
            b.peer(peer(3), Peer::Up(100 * MS, serves(&hash, &dict, 900 * MS)));
            let mut ended = Vec::new();
            for n in [1, 2, 3, 3] {
                ended.push(b.fetch(hash, &[peer(n), peer(50 + n)]).await);
            }
            sleep(SEC).await;
            (0..64).for_each(|n| lock(&b.crew.0.inner).usual.heard(n, 10 * MS, MOST));
            b.way.gate.set(State::Lost);
            if comes_back {
                b.way.gate.set(State::Ready);
            }
            sleep(MS).await;
            for e in &ended {
                assert_eq!(lock(e)[..], [(hash, End::GivenUp)]);
            }
            let dials = b.dials();
            // The fourth found the address in use, and tried its other peer
            assert_eq!(dials.len(), 4);
            assert!(dials.iter().all(|d| d.3.is_some()), "{dials:?}");
            for n in [1, 2, 3, 53] {
                assert_eq!(b.last(peer(n)), None);
            }
            // Those that had connected rest for a minute, and nobody had his chance at this torrent
            let now = b.crew.0.now();
            assert!(matches!(b.may_dial(peer(3)), Err(No::Rest(t)) if t <= now + 61 * SEC));
            assert_eq!(b.crew.0.metadata.used(), 0);
            // And nobody takes a torrent before it is back
            let idle = timeout(9 * SEC, b.crew.idle()).await;
            assert_eq!(idle.is_ok(), comes_back);
            drop(idle);
            b.way.gate.set(State::Ready);
            sleep(61 * SEC).await;
            b.fetch(hash, &[peer(3)]).await;
            assert!(b.queue.recv().await.is_some());
        });
    }
}

#[test]
fn a_dict_that_is_there_survives_a_loss_but_not_the_end() {
    go(async {
        let mut b = Bench::new();
        let ended = full(&b).await;
        b.way.gate.set(State::Lost);
        sleep(60 * SEC).await;
        assert!(ended.iter().all(|e| lock(e).is_empty()));
        // Room for one more in the queue
        let f = b.queue.recv().await.unwrap();
        f.claim.end(KEPT);
        sleep(MS).await;
        assert_eq!(b.queue.len(), VERIFIED);
        let before = b.way.start.elapsed();
        b.crew.stop().await;
        assert_eq!(b.way.start.elapsed() - before, CLOSING);
        // What was in the queue is still there for the filter, and the two that waited for room are given up
        let mut ends: Vec<_> = ended.iter().flat_map(|e| lock(e).clone()).collect();
        ends.sort_by_key(|e| e.1 == KEPT);
        assert_eq!(
            ends.iter().map(|e| e.1).collect::<Vec<_>>(),
            [End::GivenUp, End::GivenUp, KEPT]
        );
        assert_eq!(b.queue.len(), VERIFIED);
    });
}

/// Fills the queue, and has three more workers wait for room in it.
async fn full(b: &Bench) -> Vec<Ended> {
    let mut ended = Vec::new();
    for n in 0..VERIFIED + 3 {
        let (hash, dict) = dict(1000 + n);
        b.peer(peer(n as u16), good(&hash, &dict));
        ended.push(b.fetch(hash, &[peer(n as u16)]).await);
        sleep(5 * MS).await;
    }
    sleep(10 * SEC).await;
    assert_eq!(b.queue.len(), VERIFIED);
    ended
}

/// SPEC 8.2: nothing that was fetched is dropped, and no more is fetched than there is room for.
#[test]
fn while_the_queue_is_full_the_workers_wait() {
    go(async {
        let mut b = Bench::new();
        full(&b).await;
        // All places but those three are free, and each that is used up now stays so
        let mut idle = Vec::new();
        while let Ok(Some(worker)) = timeout(MS, b.crew.idle()).await {
            idle.push(worker);
        }
        assert_eq!(idle.len(), 128 - 3);
        for left in [2, 1, 0] {
            b.queue.recv().await.unwrap().claim.end(KEPT);
            sleep(MS).await;
            assert_eq!(b.queue.len(), VERIFIED);
            assert!(timeout(MS, b.crew.idle()).await.unwrap().is_some());
            assert_eq!(b.crew.0.places.available_permits(), 3 - left);
        }
        b.queue.recv().await.unwrap().claim.end(KEPT);
        assert_eq!(b.queue.len(), VERIFIED - 1);
    });
}

/// One worker for each connection of the budget.
#[test]
fn there_are_as_many_workers_as_connections() {
    go(async {
        let budget = Budget {
            connections: 3,
            ..Budget::default()
        };
        let b = Bench::with(budget, ALL);
        b.hear_all_the_time();
        for n in 0..3 {
            b.fetch(InfoHash([n; 20]), &[peer(n.into())]).await;
        }
        let begun = b.way.start.elapsed();
        assert!(timeout(1900 * MS, b.crew.idle()).await.is_err());
        assert_eq!(b.dials().len(), 3);
        assert!(b.crew.idle().await.is_some());
        assert_eq!(b.way.start.elapsed() - begun, 2 * SEC);
    });
}

#[test]
fn at_the_end_all_connections_are_closed_and_nothing_begins() {
    go(async {
        let b = Bench::new();
        let (hash, dict) = dict(40_000);
        b.peer(peer(1), Peer::Up(100 * MS, serves(&hash, &dict, 900 * MS)));
        let ended = [
            b.fetch(hash, &[peer(1)]).await,
            b.fetch(hash, &[peer(2)]).await,
        ];
        sleep(SEC).await;
        let held = b.crew.idle().await;
        b.crew.stop().await;
        // One that somebody still holds is waited for, but not for ever
        assert_eq!(b.way.start.elapsed(), SEC + CLOSING + AGAIN);
        drop(held);
        let dials = b.dials();
        assert!(dials.iter().all(|d| d.3 == Some(SEC)), "{dials:?}");
        ended
            .iter()
            .for_each(|e| assert_eq!(lock(e)[..], [(hash, End::GivenUp)]));
        assert!(b.crew.idle().await.is_none());
        b.crew.stop().await;
        assert_eq!(b.crew.tally().given_up, 2);
    });
}

/// SPEC 8.4: the promise is counted before the first piece is asked for. Who finds no room waits as long as for a piece, and
/// that is Sift's doing and not the peer's.
#[test]
fn a_dict_waits_for_room_and_is_given_up_without_blame() {
    for (free_after, comes) in [(2500 * MS, true), (3500 * MS, false)] {
        go(async {
            let budget = Budget {
                metadata_bytes: 100_000,
                info_dict_bytes: 100_000,
                ..Budget::default()
            };
            let mut b = Bench::with(budget, ALL);
            let (hash, dict) = dict(60_000);
            b.peer(peer(1), good(&hash, &dict));
            let taken = b.crew.0.metadata.hold(40_001).unwrap();
            let ended = b.fetch(hash, &[peer(1)]).await;
            sleep(100 * MS + free_after).await;
            let said = b.dials()[0].2;
            drop(taken);
            if comes {
                assert!(b.queue.recv().await.is_some());
                assert!(b.dials()[0].2 > said, "asked for before there was room");
                return;
            }
            assert_eq!(b.end(&ended).await.0, End::Unreached);
            assert_eq!(b.ended(Cause::NoRoom), 1);
            assert_eq!(b.last(peer(1)), None);
            let now = b.crew.0.now();
            assert!(matches!(b.may_dial(peer(1)), Err(No::Rest(t)) if t <= now + 61 * SEC));
            // It may be asked for the same dict again
            sleep(61 * SEC).await;
            b.fetch(hash, &[peer(1)]).await;
            assert!(b.queue.recv().await.is_some());
        });
    }
}

/// A gang that is quick to connect: SPEC 8.3. It gets the wait down to its bound and no further, and one attempt in 16 waits
/// as long as ever.
#[test]
fn a_gang_cannot_make_the_wait_shorter_than_its_bound() {
    go(async {
        let b = Bench::new();
        b.hear_all_the_time();
        for n in 0..300 {
            lock(&b.crew.0.inner).usual.heard(n, Duration::ZERO, MOST);
        }
        for n in 0..32 {
            b.fetch(InfoHash([n; 20]), &[peer(n.into())]).await;
        }
        sleep(3 * SEC).await;
        let mut took: Vec<_> = b.dials().iter().map(|d| d.3.unwrap() - d.0).collect();
        took.sort_unstable();
        assert_eq!(took[..30], [400 * MS; 30]);
        assert_eq!(took[30..], [MOST; 2]);
    });
}

/// A gang whose peers give good dicts of its own torrents and nothing of others: two wasted connections cost it one.
#[test]
fn a_dict_buys_two_places_at_the_front() {
    go(async {
        let mut b = Bench::new();
        b.hear_all_the_time();
        let (own, own_dict) = dict(5000);
        let (hash, dict) = dict(6000);
        let [gang, honest] = [1, 2].map(peer);
        b.peer(honest, good(&hash, &dict));
        let mut wasted = 0;
        for round in 0..3 {
            b.peer(gang, good(&own, &own_dict));
            for _ in 0..5 {
                b.fetch(own, &[gang]).await;
                b.queue.recv().await.unwrap().claim.end(KEPT);
                sleep(2 * SEC).await;
            }
            b.peer(gang, Peer::Up(100 * MS, vec![]));
            for n in 0..5 {
                let before = b.dials().len();
                let other = InfoHash([10 * round + n; 20]);
                b.fetch(other, &[honest, gang]).await;
                sleep(20 * SEC).await;
                wasted += usize::from(b.dials()[before].1 == gang);
                sleep(61 * SEC).await;
            }
        }
        assert_eq!(wasted, 6);
    });
}

/// The way on from here (SPEC 4.1): parse, filter, and what is said of a torrent that it refused.
#[test]
fn what_the_filter_refuses_is_said_with_two_marks() {
    let info = |name: &[u8]| {
        let info = [
            (&b"length"[..], Out::Int(5)),
            (b"name", Out::bytes(name)),
            (b"piece length", Out::Int(16_384)),
            (b"pieces", Out::bytes(&[7; 20])),
        ];
        let info = Out::dict(info).encode();
        (InfoHash(Sha1::digest(&info).into()), info)
    };
    let mut sieve = crate::sieve(&with(&rule_set())).unwrap();
    for (name, passes) in [(&b"mirrel"[..], true), (b"quokkel", false)] {
        let (hash, dict) = info(name);
        let sieve = &mut sieve;
        go(async move {
            let mut b = Bench::new();
            b.peer(peer(1), good(&hash, &dict));
            let ended = b.fetch(hash, &[peer(1)]).await;
            let f = b.queue.recv().await.unwrap();
            let torrent = Unfiltered::parse(&f.dict, 4 << 20).unwrap();
            let end = match sieve.filter(torrent) {
                Ok(_) => KEPT,
                Err(_) => End::Refused(Mark::both(&key(), &f.dict)),
            };
            assert_eq!(end == KEPT, passes);
            f.claim.end(end);
            assert_eq!(lock(&ended)[..], [(hash, end)]);
            if let End::Refused(marks) = end {
                assert!(marks[0] == Mark::of(&key(), &hash));
            }
        });
    }
}

/// Whoever has a whole /16 has one voice in how long Sift waits, as `usual` says: here that it is told the /16.
#[test]
fn a_whole_network_has_one_voice_in_the_wait() {
    for (apart, shorter) in [(false, false), (true, true)] {
        go(async {
            let mut b = Bench::new();
            let [first, ..] = peer(1).addr().ip().octets();
            for n in 0..40 {
                let (hash, dict) = dict(1000 + usize::from(n));
                let [net, host] = if apart { [n, 0] } else { [0, n] };
                let at = SocketAddrV4::new(Ipv4Addr::new(first, net, host, 1), 6881);
                let c = Filter::new(vec![]).allow(at).unwrap();
                b.peer(c, good(&hash, &dict));
                b.fetch(hash, &[c]).await;
                assert!(b.queue.recv().await.is_some());
            }
            let wait = lock(&b.crew.0.inner).usual.wait();
            assert_eq!(wait < MOST, shorter, "{wait:?}");
        });
    }
}

/// A refusal is an answer, and so is a connection: the way out is there, so the silence of another peer is its own.
#[test]
fn a_refusal_or_a_connection_shows_that_the_way_out_is_there() {
    for (does, end) in [
        (Peer::Fails(io::ErrorKind::ConnectionRefused), End::Failed),
        (Peer::Up(100 * MS, vec![]), End::Failed),
        (Peer::Dead, End::GivenUp),
    ] {
        go(async {
            let b = Bench::new();
            b.peer(peer(1), does);
            let silent = b.fetch(InfoHash([2; 20]), &[peer(2)]).await;
            b.fetch(InfoHash([1; 20]), &[peer(1)]).await;
            assert_eq!(b.end(&silent).await.0, end);
        });
    }
}

/// A connection can notice the loss before the worker does. Then too it is not the peer's doing.
#[test]
fn a_loss_on_the_connection_itself_is_not_the_peers_doing() {
    go(async {
        use io::ErrorKind::{ConnectionReset, NetworkDown};
        for (kind, cause) in [
            (NetworkDown, Cause::NoWord),
            (ConnectionReset, Cause::HungUp),
        ] {
            let broken = async { Err::<(), _>(kind.into()) };
            let got = in_time(Instant::now() + SEC, Cause::Stalled, broken).await;
            assert_eq!(got, Err(cause));
        }
    });
}

/// The 5 s for peers that rest begin anew after each connection, however long that took.
#[test]
fn time_spent_with_one_peer_is_not_taken_from_the_wait_for_the_next() {
    go(async {
        let mut b = Bench::new();
        let (other, one) = dict(5000);
        let (hash, two) = dict(6000);
        b.peer(peer(1), Peer::Up(100 * MS, vec![]));
        b.peer(peer(2), good(&other, &one));
        b.fetch(hash, &[peer(1), peer(2)]).await;
        // Just before the first one's 5 s are over, the second is busy with another torrent
        sleep(4800 * MS).await;
        b.fetch(other, &[peer(2)]).await;
        assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), one);
        b.peer(peer(2), good(&hash, &two));
        assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), two);
        assert_eq!(b.dials().len(), 3);
    });
}

/// Who is not there after a shortened wait (H12) may only be slow, so that says less about him and about the torrent.
#[test]
fn a_silence_after_a_shorter_wait_is_no_failure() {
    for (voices, cause, last, end) in [
        (0, Cause::Silent, Last::Dead, End::Failed),
        (40, Cause::Late, Last::Late, End::Late),
    ] {
        go(async {
            let b = Bench::new();
            b.hear_all_the_time();
            (0..voices).for_each(|n| lock(&b.crew.0.inner).usual.heard(n, 10 * MS, MOST));
            b.peer(peer(1), Peer::Up(2500 * MS, vec![]));
            for hash in [1, 2] {
                // The second finds him at rest, for the same reason
                let ended = b.fetch(InfoHash([hash; 20]), &[peer(1)]).await;
                assert_eq!(b.end(&ended).await.0, end, "{cause:?}");
            }
            assert_eq!(b.ended(cause), 1);
            assert_eq!(b.last(peer(1)), Some(last));
            // Beside one that had nothing it stays open
            b.peer(peer(2), Peer::Up(10 * MS, vec![Close]));
            let ended = b.fetch(InfoHash([3; 20]), &[peer(2), peer(3)]).await;
            assert_eq!(b.end(&ended).await.0, end, "{cause:?}");
        });
    }
}

/// While nobody answers, a peer that then refuses does not make up for one whose silence was not his.
#[test]
fn a_silence_in_which_nobody_was_heard_is_not_forgotten_beside_a_failure() {
    go(async {
        let b = Bench::new();
        b.peer(peer(2), Peer::Fails(io::ErrorKind::ConnectionRefused));
        let ended = b.fetch(InfoHash([1; 20]), &[1, 2].map(peer)).await;
        assert_eq!(b.end(&ended).await.0, End::GivenUp);
        assert_eq!((b.ended(Cause::NoWord), b.ended(Cause::Refused)), (1, 1));
    });
}

#[test]
fn a_torrent_of_which_nobody_was_tried_has_not_failed() {
    go(async {
        let b = Bench::new();
        let ended = b.fetch(InfoHash([1; 20]), &[]).await;
        assert_eq!(b.end(&ended).await.0, End::Unreached);
        assert_eq!(b.crew.tally().failed, 0);
    });
}

/// SPEC 13: no further peer after 30 s, so that nobody can keep a worker with a list of slow peers.
#[test]
fn after_30_s_no_further_peer_is_tried() {
    let (hash, dict) = dict(8 << 14);
    let slow = || Peer::Up(100 * MS, serves(&hash, &dict, 1700 * MS));
    for (first, tried) in [(9800, true), (10_000, false)] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            let hangs = |ms| Peer::Up(100 * MS, vec![Say(handshake(&hash)), Wait(ms * MS), Close]);
            for n in 1..=6 {
                b.peer(peer(n), hangs(4900));
            }
            // The six make 30 s, or a little less
            b.peer(peer(6), hangs(first - 5100));
            b.peer(peer(7), slow());
            let ended = b.fetch(hash, &[1, 2, 3, 4, 5, 6, 7].map(peer)).await;
            if tried {
                // And that one has all its time
                assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), dict);
                assert!(b.way.start.elapsed() > 40 * SEC);
                return;
            }
            let (end, at) = b.end(&ended).await;
            // Who has it was not asked
            assert_eq!(end, End::Unreached);
            assert!(at >= 30 * SEC && at < 30 * SEC + 10 * MS, "{at:?}");
            assert_eq!(b.dials().len(), 6);
        });
    }
}

/// 32 peers that send a piece just in time. It was eight minutes.
#[test]
fn a_list_of_slow_peers_holds_a_worker_for_45_s_at_most() {
    go(async {
        let b = Bench::new();
        b.hear_all_the_time();
        let (hash, dict) = dict(4 << 20);
        let all: Vec<_> = (0..32).map(peer).collect();
        for c in &all {
            b.peer(*c, Peer::Up(100 * MS, serves(&hash, &dict, 2900 * MS)));
        }
        let ended = b.fetch(hash, &all).await;
        let (end, at) = b.end(&ended).await;
        assert_eq!(end, End::Unreached);
        assert!(at <= TORRENT + WHOLE, "{at:?}");
        assert_eq!(b.crew.0.metadata.used(), 0);
    });
}

/// Every peer of a torrent has the same dict, so when there is no room for it the others are not bothered.
#[test]
fn for_want_of_room_one_peer_is_connected_to_and_not_all() {
    go(async {
        let b = Bench::new();
        b.hear_all_the_time();
        let (hash, dict) = dict(600_000);
        let all: Vec<_> = (0..10).map(peer).collect();
        all.iter().for_each(|c| b.peer(*c, good(&hash, &dict)));
        // Half of the memory is for dicts of this size
        let large = || b.crew.0.metadata.hold(4 << 20).ok();
        let taken: Vec<_> = std::iter::from_fn(large).collect();
        assert_eq!(taken.len(), 8);
        let ended = b.fetch(hash, &all).await;
        assert_eq!(b.end(&ended).await.0, End::Unreached);
        assert_eq!(b.dials().len(), 1);
    });
}

/// The time for a piece begins anew when there is room.
#[test]
fn who_waited_for_room_has_the_whole_time_for_a_piece() {
    go(async {
        let mut b = Bench::new();
        let (hash, dict) = dict(10_000);
        let acts = [
            Say(handshake(&hash)),
            Say(hello(10_000)),
            Wait(5300 * MS),
            Say(piece(&dict, 0)),
        ];
        b.peer(peer(1), Peer::Up(100 * MS, acts.to_vec()));
        let more: Vec<_> = std::iter::from_fn(|| b.crew.0.metadata.hold(500_000).ok()).collect();
        let rest: Vec<_> = std::iter::from_fn(|| b.crew.0.metadata.hold(5000).ok()).collect();
        b.fetch(hash, &[peer(1)]).await;
        sleep(2600 * MS).await;
        assert!(b.crew.0.metadata.used() > (64 << 20) - 10_000);
        drop((more, rest));
        assert!(b.queue.recv().await.is_some());
    });
}

/// Each piece of a dict of more than 32 brings the next request, and new time.
#[test]
fn a_request_for_more_renews_the_time_for_a_piece() {
    go(async {
        let mut b = Bench::new();
        let (hash, dict) = dict(48 << 14);
        b.peer(peer(1), Peer::Up(100 * MS, serves(&hash, &dict, 300 * MS)));
        b.fetch(hash, &[peer(1)]).await;
        assert_eq!(b.queue.recv().await.unwrap().dict.bytes(), dict);
    });
}

/// More refusals at once than may be dialled in a second: that is waited for, and nobody is left out.
#[test]
fn the_pace_of_new_connections_ends_no_torrent() {
    go(async {
        let budget = Budget {
            connections: 3,
            ..Budget::default()
        };
        let b = Bench::with(budget, ALL);
        let mut all = Vec::new();
        for n in 0..3 {
            let peers: Vec<_> = (0..10).map(|m| peer(10 * n + m)).collect();
            for c in &peers {
                b.peer(*c, Peer::Fails(io::ErrorKind::ConnectionRefused));
            }
            all.push(b.fetch(InfoHash([n as u8; 20]), &peers).await);
        }
        for ended in all {
            assert_eq!(b.end(&ended).await.0, End::Failed);
        }
        let dials = b.dials();
        assert_eq!(dials.len(), 30);
        // At 6 a second
        assert!(dials[29].0 >= 4 * SEC, "{:?}", dials[29].0);
    });
}

/// The next way out can be longer, also when the loss came while no worker had a torrent.
#[test]
fn a_loss_that_no_worker_saw_ends_the_shorter_wait() {
    for lost in [false, true] {
        go(async {
            let b = Bench::new();
            b.hear_all_the_time();
            (0..64).for_each(|n| lock(&b.crew.0.inner).usual.heard(n, 10 * MS, MOST));
            if lost {
                b.way.gate.set(State::Lost);
                b.way.gate.set(State::Ready);
            }
            let ended = b.fetch(InfoHash([1; 20]), &[peer(1)]).await;
            let (end, at) = b.end(&ended).await;
            assert_eq!(at >= MOST, lost, "{at:?}");
            assert_eq!(end == End::Failed, lost);
        });
    }
}

/// Once named for a torrent that it does not have, a good peer still goes before a stranger.
#[test]
fn a_good_peer_that_is_named_for_an_invented_torrent_keeps_its_place_once() {
    go(async {
        let mut b = Bench::new();
        b.hear_all_the_time();
        let (hash, dict) = dict(5000);
        b.peer(peer(1), good(&hash, &dict));
        b.fetch(hash, &[peer(1)]).await;
        b.queue.recv().await.unwrap().claim.end(KEPT);
        b.peer(peer(1), Peer::Up(100 * MS, vec![Close]));
        sleep(2 * SEC).await;
        let ended = b.fetch(InfoHash([1; 20]), &[peer(1)]).await;
        b.end(&ended).await;
        sleep(61 * SEC).await;
        let before = b.dials().len();
        let ended = b.fetch(InfoHash([2; 20]), &[peer(9), peer(1)]).await;
        b.end(&ended).await;
        assert!(b.dials()[before].1 == peer(1));
        // That was the second time
        assert_eq!(b.last(peer(1)), Some(Last::Nothing));
    });
}

/// The round after a failed one waits in full, so that a slow peer has its chance. It leaves no voice: those that were late
/// before would make the wait longer for everybody.
#[test]
fn a_torrent_that_failed_before_gets_the_longest_wait() {
    for (patient, end) in [(false, End::Late), (true, End::Failed)] {
        go(async {
            let mut b = Bench::new();
            b.hear_all_the_time();
            (0..40).for_each(|n| lock(&b.crew.0.inner).usual.heard(n, 10 * MS, MOST));
            let (hash, dict) = dict(5000);
            b.peer(peer(1), Peer::Up(1900 * MS, serves(&hash, &dict, MS)));
            let ended = b.fetch_so(hash, &[peer(1)], patient).await;
            match patient {
                true => assert!(b.queue.recv().await.is_some()),
                false => assert_eq!(b.end(&ended).await.0, end),
            }
            let ended = b.fetch_so(hash, &[peer(2)], patient).await;
            assert_eq!(b.end(&ended).await.0, end);
            assert_eq!(lock(&b.crew.0.inner).usual.wait(), 400 * MS);
            let voices = format!("{:?}", lock(&b.crew.0.inner).usual);
            assert!(!voices.contains("1.9"), "{voices}");
        });
    }
}
