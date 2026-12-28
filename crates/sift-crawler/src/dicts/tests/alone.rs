//! The workers with peers that do what a test says, to the millisecond. This is no simulator: the bytes that Sift sends are
//! compared here where they matter, and the emission check reads those of the runs in `tests.rs`.

use super::*;
use crate::peers::Ended;
use sha1::{Digest, Sha1};
use sift_net::{gate::Gate, gate::Lost, transport::Inspect};
use sift_wire::{addr::Filter, encode::Out};
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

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
    peers: Mutex<BTreeMap<Contact, Peer>>,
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
            Peer::Fails(kind) => return Err(kind.into()),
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
        let (crew, queue) = Crew::with(way.clone(), &budgets, move || rng.bytes(), tries);
        Self { way, crew, queue }
    }

    fn peer(&self, c: Contact, does: Peer) {
        lock(&self.way.peers).insert(c, does);
    }

    /// Gives a worker this torrent. Somebody else answers all the time.
    async fn fetch(&self, hash: InfoHash, peers: &[Contact]) -> Ended {
        self.fetch_from(hash, peers, |_| false).await
    }

    async fn fetch_from(
        &self,
        hash: InfoHash,
        peers: &[Contact],
        node: impl Fn(Contact) -> bool,
    ) -> Ended {
        let (claim, ended) = Claim::alone(hash);
        let torrent = Torrent {
            hash,
            peers: peers.to_vec(),
            seen: 7,
            sampled: 3,
            claim,
        };
        let worker = timeout(SEC, self.crew.idle())
            .await
            .expect("a worker is free");
        worker.unwrap().fetch(torrent, node);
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
        let crew = self.crew.clone();
        tokio::spawn(async move {
            loop {
                crew.heard();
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
    assert_eq!((VERIFIED, PATIENCE, CLOSING), (256, 5 * SEC, 2 * SEC));
}

#[test]
fn a_dict_comes_out_with_what_is_known_of_it_and_shows_nothing() {
    run(async {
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
        f.claim.end(End::Kept);
        drop(f.room);
        assert_eq!(lock(&ended)[..], [(hash, End::Kept)]);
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
                &[shake.clone(), Wait(600 * MS), hello.clone()],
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
        run(async {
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
