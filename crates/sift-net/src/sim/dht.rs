//! A DHT and its peers, for the simulator (SPEC 8.3, 15): nodes that keep hashes as Kademlia does, peers that have the
//! torrents, and among both the broken and the hostile ones a crawler meets.
//!
//! The world knows the truth ([`Dht::truth`]), so a test can say what share of it a crawler found. What a careful
//! crawler must not believe is always invented here: a hash unknown to [`Dht::knows`] came from a node that lied, or
//! from an answer that should have been dropped.
//!
//! Everything about a node, a torrent or a peer is worked out from the seed and its number when it is asked for. In
//! memory are only two sorted lists, of node ids and of info-hashes, and what happened so far.
//!
//! The shares in the default mixes are made up, except for the two numbers of SPEC 8.1: 83% of connects never complete
//! and about 10% end in metadata.

mod node;
mod peer;
mod torrent;

pub use torrent::Format;

use super::{Answer, Reply, Rng, World};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use sift_wire::{
    bencode::{self, Limits},
    id::{InfoHash, NodeId},
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddrV4},
    ops::Range,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};
use tokio::time::Instant;
use torrent::Size;

/// A hash is announced to this many nodes, the nearest to it that listen; and as many nodes come in one answer.
const K: usize = 8;
/// Sybils in one /24.
const SYBILS: u32 = 250;

/// The first byte of the addresses that only answers name which must be dropped: a wrong transaction id or source, too
/// long, or cut off. Whoever goes there believed one.
const DECOYS: u8 = 46;

/// What a node does when it is asked. Every kind but `Silent` is told of torrents by others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    /// Answers as the BEPs say. Its samples stay the same for the length of its interval.
    Honest,
    /// Honest, but does not know BEP 51: a third of these answer with nodes alone, a third with an error and a third not
    /// at all, though they answer everything else.
    NoSamples,
    /// Honest, and 0.3 to 4 s late, so sometimes after Sift has given up.
    Slow,
    /// Honest, and has no patience: a second question within 1.5 s and it falls silent for ten minutes.
    Strict,
    /// Honest, but other samples come with every question: a temptation to ask it all the time.
    Changing,
    /// Honest, and asks Sift something in return, which must stay unanswered.
    Curious,
    /// Honest, but half of its nodes and peers have private, reserved or impossible addresses.
    PrivateNodes,
    /// Honest, but its interval is 0, negative, enormous or missing.
    LyingInterval,
    /// Gone, and still in the tables of others.
    Silent,
    /// Says another id each time, right beside the target. Its hashes are invented.
    LyingId,
    /// Answers in good form, with invented hashes close to its own id and peers that do not exist.
    Invents,
    /// Names only nodes nobody ever heard of. They answer, and name more. Hashes are invented.
    Endless,
    /// Answers with a transaction id that was not asked with.
    WrongTx,
    /// Answers from another address or port.
    WrongSource,
    /// Answers with 1,500 to 60,000 bytes. Half of the answers are over 2,048; the others can be used, but the hashes
    /// are invented.
    Giant,
    /// Answers with something that is no answer.
    Malformed,
    /// One of 250 in a /24, all naming only each other. Not for a mix: see [`Config::sybil_nets`].
    Sybil,
}

impl NodeKind {
    /// Whether the peers and nodes it tells of are true and come in a form a careful crawler accepts.
    pub fn truthful(self) -> bool {
        self == NodeKind::NoSamples || self.samples()
    }

    /// Whether its samples are true too.
    pub fn samples(self) -> bool {
        use NodeKind::*;
        matches!(
            self,
            Honest | Slow | Strict | Changing | Curious | PrivateNodes | LyingInterval
        )
    }
}

/// What a peer does with a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeerKind {
    /// Nothing ever comes back from it.
    Dead,
    Refuses,
    /// Has the dict and sends every piece as soon as it is asked for.
    Plain,
    /// Has the dict. Holds 64 requests, rejects the next, and answers what it holds every 0.5 s.
    Transmission,
    /// Has the dict. Answers at once while less than 160 KiB wait to be sent, and the rest up to ten a second.
    Libtorrent,
    /// Has the dict. Its first 1,000 bytes come one by one, a millisecond apart.
    ByteByByte,
    /// Has the dict, and talks a lot: asks for pieces and metadata itself, names peers. Nothing of it needs an answer.
    Talks,
    /// 20 bytes a second, and never the right ones.
    Drips,
    /// Takes the connection and says nothing.
    Hangs,
    /// Hangs up on the handshake.
    Closes,
    /// Takes the handshake for the start of an encrypted one and answers with noise.
    Encrypted,
    /// Does not speak BEP 10.
    NoExtensions,
    /// Speaks it, and has no dict itself.
    NoMetadata,
    /// Shakes hands for another torrent.
    OtherHash,
    /// Pieces of the right length with the wrong bytes.
    WrongHash,
    /// Claims a dict over 4 MiB, up to the largest number there is.
    Oversized,
    /// Claims a dict of 0 bytes, or of less.
    NoSize,
    /// Sends a piece that was not asked for or cannot be.
    WrongPiece,
    /// Sends more than a megabyte nobody asked for.
    Floods,
    /// Breaks off in the middle of the first piece.
    Resets,
    /// Rejects every request.
    Rejects,
}

impl PeerKind {
    /// Whether the dict can be had from it.
    pub fn serves(self) -> bool {
        use PeerKind::*;
        matches!(self, Plain | Transmission | Libtorrent | ByteByByte | Talks)
    }
}

/// How often one address may ask before a node ignores it.
#[derive(Debug, Clone, Copy)]
pub struct Patience {
    pub questions: u32,
    pub within: Duration,
    /// How long it is ignored then, counted from its latest question.
    pub silence: Duration,
}

/// The world to make. Shares in a mix are relative to their sum.
#[derive(Clone)]
pub struct Config {
    pub seed: u64,
    pub nodes: u32,
    /// Networks of 250 [`NodeKind::Sybil`] each, on top of `nodes`.
    pub sybil_nets: u8,
    pub node_mix: Vec<(NodeKind, u32)>,
    pub peers: u32,
    pub peer_mix: Vec<(PeerKind, u32)>,
    /// How many of the peers are nodes too, at the same address and port.
    pub both: u32,
    /// What those are as peers. The same mix as the others by default: that a node's peer is up more often is a
    /// hypothesis (H9), not a fact.
    pub both_mix: Vec<(PeerKind, u32)>,
    /// Torrents, with those of `own` and `huge`. A hybrid one has two hashes.
    pub torrents: u32,
    /// Info dicts of the test itself, the first of the torrents. Their peers are drawn like all others.
    pub own: Vec<Vec<u8>>,
    /// How many of the torrents have a dict of 1.2 to 4 MB.
    pub huge: u32,
    /// Of 1,000 torrents, how many have a dict of more than a piece or so.
    pub medium_per_mille: u32,
    pub formats: Vec<(Format, u32)>,
    /// Of 1,000 peers that open a connection at all, how many take 0.5 to 3 s for it. Always the same ones.
    pub slow_connect_per_mille: u32,
    /// Samples in one answer, 1 to 50: with more, an answer would be cut into fragments on the way.
    pub samples: usize,
    /// How long a node's samples stay the same, and what it says about that. Whole seconds, 1 to 21,600 (BEP 51).
    pub interval: Duration,
    /// Of 1,000 announcements of a peer to a node, how many did not arrive.
    pub missed_per_mille: u32,
    /// Of every node but the strict ones.
    pub patience: Patience,
    /// Sift's address as the nodes see it (BEP 42).
    pub seen_as: SocketAddrV4,
}

impl Default for Config {
    fn default() -> Self {
        use {NodeKind as N, PeerKind as P};
        let peer_mix = vec![
            (P::Dead, 700),
            (P::Refuses, 130),
            (P::Plain, 30),
            (P::Transmission, 25),
            (P::Libtorrent, 35),
            (P::ByteByByte, 3),
            (P::Talks, 7),
            (P::Encrypted, 20),
            (P::Closes, 10),
            (P::Hangs, 8),
            (P::NoMetadata, 8),
            (P::NoExtensions, 4),
            (P::WrongHash, 4),
            (P::Oversized, 3),
            (P::Drips, 3),
            (P::OtherHash, 2),
            (P::WrongPiece, 2),
            (P::Floods, 2),
            (P::Resets, 2),
            (P::NoSize, 1),
            (P::Rejects, 1),
        ];
        Self {
            seed: 1,
            nodes: 1000,
            sybil_nets: 0,
            node_mix: vec![
                (N::Honest, 520),
                (N::Silent, 180),
                (N::NoSamples, 150),
                (N::Slow, 40),
                (N::Strict, 20),
                (N::Curious, 20),
                (N::Changing, 10),
                (N::PrivateNodes, 10),
                (N::LyingInterval, 10),
                (N::Invents, 10),
                (N::LyingId, 5),
                (N::Endless, 5),
                (N::WrongTx, 5),
                (N::WrongSource, 5),
                (N::Giant, 5),
                (N::Malformed, 5),
            ],
            peers: 2000,
            both_mix: peer_mix.clone(),
            peer_mix,
            both: 500,
            torrents: 2000,
            own: Vec::new(),
            huge: 0,
            medium_per_mille: 20,
            formats: vec![(Format::V1, 80), (Format::V2, 5), (Format::Hybrid, 15)],
            slow_connect_per_mille: 100,
            samples: 20,
            interval: Duration::from_secs(21_600),
            missed_per_mille: 100,
            patience: Patience {
                questions: 10,
                within: Duration::from_secs(10),
                silence: Duration::from_secs(300),
            },
            // Of a range for documentation: nobody's
            seen_as: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 40_000),
        }
    }
}

impl Config {
    /// Says what is wrong with it, by a panic: only tests make one.
    fn check(&self) {
        let own = self.own.len() as u64;
        assert!(self.nodes > 0, "a world needs a node");
        assert!(self.peers > 0, "a world needs a peer");
        let both = self.both <= self.nodes.min(self.peers);
        assert!(both, "more hosts are both than are nodes, or peers");
        let hosts = u64::from(self.nodes - self.both) + u64::from(self.peers);
        assert!(hosts <= 1 << 24, "more hosts than addresses");
        assert!(self.torrents <= 1 << 30, "too many torrents");
        let special = own + u64::from(self.huge);
        let room = special <= self.torrents.into();
        assert!(room, "more own and huge torrents than torrents");
        let empty = self.own.iter().any(Vec::is_empty);
        assert!(!empty, "an empty dict of the test's own");
        let samples = (1..=50).contains(&self.samples);
        assert!(samples, "samples must be 1 to 50");
        let interval = (1..=21_600).contains(&self.interval.as_secs());
        assert!(interval, "the interval must be 1 to 21,600 s");
        let sybil = self.node_mix.iter().any(|m| m.0 == NodeKind::Sybil);
        assert!(!sybil, "sybils come by the network, not in a mix");
        fn some<T>(mix: &[(T, u32)]) -> bool {
            mix.iter().any(|m| m.1 > 0)
        }
        assert!(some(&self.node_mix), "an empty mix of nodes");
        let alone = self.peers == self.both || some(&self.peer_mix);
        assert!(alone, "an empty mix of peers");
        let both = self.both == 0 || some(&self.both_mix);
        assert!(both, "an empty mix of peers that are nodes");
        assert!(some(&self.formats), "an empty mix of formats");
    }
}

/// What a node was asked, as it understood it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    FindNode(NodeId),
    SampleInfohashes(NodeId),
    GetPeers(InfoHash),
    /// A well-formed question that Sift has no business asking.
    Other,
    /// No question at all.
    Nonsense,
}

/// One datagram that arrived somewhere. `at` is when it arrived: the way there takes a different time for each, so two
/// that left 2 s apart may arrive a little closer. When they left is in [`Sim::sent`](super::Sim::sent), in the same
/// order for one address only if the link has one latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    pub at: Duration,
    pub to: SocketAddrV4,
    pub what: Question,
    /// Whether the node had lost its patience and ignored it.
    pub ignored: bool,
}

/// One connection attempt that arrived somewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dial {
    pub at: Duration,
    pub to: SocketAddrV4,
    /// `None` where there is no peer.
    pub kind: Option<PeerKind>,
    /// What the handshake asked for.
    pub hash: Option<InfoHash>,
    /// How long the peer takes before it opens the connection. The way there and back comes on top.
    pub delay: Duration,
    /// Requests for pieces.
    pub requests: u32,
    /// How many of them were rejected.
    pub rejected: u32,
    /// Messages of other kinds than Sift may send, and bytes that are no message.
    pub strange: u32,
    /// When the peer closed, or saw that Sift did. `None` when it never opened, or is open still.
    pub ended: Option<Duration>,
}

/// What there is to find. "Found" means by a crawler that waits 2 s for an answer and 4 s for a connection, believes only
/// what it may, asks for peers without `scrape`, has all the time in the world and loses no packet. One that gives up on
/// a connection sooner misses what only slow peers have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Truth {
    /// Without sybils.
    pub nodes: usize,
    /// Those of them whose answers can be used.
    pub truthful: usize,
    /// Those of them that also give samples.
    pub sampling: usize,
    pub peers: usize,
    /// Those of them that hand out dicts.
    pub serving: usize,
    /// All hashes that exist, sorted.
    pub hashes: Vec<InfoHash>,
    /// Those that a node with true samples holds.
    pub findable: Vec<InfoHash>,
    /// Those of them whose dict is within the limit and can be had from a peer that some truthful node knows.
    pub fetchable: Vec<InfoHash>,
}

type Key = [u8; 20];

/// The world. Clones share it: one goes into the [`Sim`](super::Sim), another stays with the test.
#[derive(Clone)]
pub struct Dht {
    map: Arc<Map>,
    book: Arc<Mutex<Book>>,
}

/// What never changes.
struct Map {
    c: Config,
    /// Every node by its id. The number of a node is that of its host, or from `c.nodes` on that of a sybil.
    ids: Vec<(Key, u32)>,
    /// Those of them that listen, and so are told of torrents.
    stores: Vec<(Key, u32)>,
    /// Every hash with twice the number of its torrent, and one more for the hash of v2.
    hashes: Vec<(Key, u32)>,
    /// The length of each torrent's dict.
    sizes: Vec<u32>,
    /// How the peers are shuffled: a factor that has no divisor in common with their number, and an offset.
    shuffle: (u64, u64),
}

/// What happened so far.
#[derive(Default)]
struct Book {
    nodes: BTreeMap<SocketAddrV4, Ledger>,
    asked: Vec<Asked>,
    /// By their number, with what is gone when nothing more can happen to one.
    dials: BTreeMap<u64, (Dial, Weak<()>)>,
    dialled: u64,
}

/// One node's memory.
#[derive(Default)]
struct Ledger {
    questions: u64,
    /// When the present count of questions began, and the count.
    since: Duration,
    recent: u32,
    ignores_until: Duration,
    /// How often it lost its patience.
    angered: u32,
    /// The hashes it holds, once somebody asked: places in `Map::hashes`, sorted.
    store: Option<Arc<[u32]>>,
}

/// Who answers at an address.
#[derive(Clone, Copy)]
enum Who {
    /// A node, a peer or both.
    Host(u32),
    Sybil(u32),
    Endless,
}

/// What a random number is for, so that no two uses get the same.
#[derive(Clone, Copy)]
enum For {
    Id,
    NodeKind,
    PeerKind,
    Port,
    Table,
    Torrent,
    Swarm,
    Missed,
    Seeds,
    Samples,
    Answer,
    Dial,
    Addresses,
    Program,
    Connect,
    Shuffle,
}

impl Dht {
    /// Makes every torrent once for its hash, on all processors. What comes out does not depend on their number.
    pub fn new(c: Config) -> Self {
        c.check();
        let mut map = Map {
            c,
            ids: Vec::new(),
            stores: Vec::new(),
            hashes: Vec::new(),
            sizes: Vec::new(),
            shuffle: (1, 0),
        };
        map.shuffle = map.shuffled();
        let nodes = map.c.nodes + u32::from(map.c.sybil_nets) * SYBILS;
        map.ids = (0..nodes).map(|n| (map.id(n), n)).collect();
        map.ids.sort_unstable();
        let listens = |n: &&(Key, u32)| map.kind(n.1) != NodeKind::Silent;
        map.stores = map.ids.iter().filter(listens).copied().collect();
        (map.hashes, map.sizes) = map.hash_all();
        map.hashes.sort_unstable();
        let twice = map.hashes.array_windows().any(|[a, b]| a.0 == b.0);
        assert!(!twice, "two torrents with one hash");
        Self {
            map: Arc::new(map),
            book: Arc::default(),
        }
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().expect("no panic while it was held")
    }

    /// Honest nodes to start from.
    pub fn bootstrap(&self, most: usize) -> Vec<SocketAddrV4> {
        let honest = (0..self.map.c.nodes).filter(|n| self.map.kind(*n) == NodeKind::Honest);
        honest.take(most).map(|n| self.map.node_addr(n)).collect()
    }

    /// What the node at this address is, if there is one.
    pub fn node_kind(&self, at: SocketAddrV4) -> Option<NodeKind> {
        match self.map.who(at)? {
            Who::Host(h) => (h < self.map.c.nodes).then(|| self.map.kind(h)),
            Who::Sybil(_) => Some(NodeKind::Sybil),
            Who::Endless => Some(NodeKind::Endless),
        }
    }

    /// What the peer at this address is, if there is one.
    pub fn peer_kind(&self, at: SocketAddrV4) -> Option<PeerKind> {
        match self.map.who(at)? {
            Who::Host(h) => self.map.peer_kind(h),
            _ => None,
        }
    }

    /// Whether a torrent with this hash exists.
    pub fn knows(&self, hash: &InfoHash) -> bool {
        self.map.place(hash).is_some()
    }

    /// The dict with this hash.
    pub fn dict(&self, hash: &InfoHash) -> Option<Vec<u8>> {
        Some(self.map.dict(self.map.torrent(hash)?))
    }

    /// The addresses that have this torrent, or say so: every kind of peer.
    pub fn swarm(&self, hash: &InfoHash) -> Vec<SocketAddrV4> {
        let torrent = self.map.torrent(hash);
        let hosts = torrent.map(|t| self.map.swarm(t)).unwrap_or_default();
        hosts.into_iter().map(|h| self.map.host_addr(h)).collect()
    }

    /// What there is to find, for a crawler that takes dicts of up to `max_dict` bytes. Looks at every hash: call it
    /// once, not in a loop.
    pub fn truth(&self, max_dict: u32) -> Truth {
        let m = &self.map;
        let count =
            |kind: fn(NodeKind) -> bool| (0..m.c.nodes).filter(|n| kind(m.kind(*n))).count();
        let peers = (m.c.nodes - m.c.both..).take(m.c.peers as usize);
        let hash = |(key, _): &(Key, u32)| InfoHash(*key);
        let findable = m.hashes.iter().filter(|(key, _)| {
            let holders = m.nearest(&m.stores, key, K);
            holders.iter().any(|n| m.kind(*n).samples())
        });
        let findable: Vec<_> = findable.collect();
        let fetchable = findable.iter().filter(|(key, tag)| {
            let holders = m.nearest(&m.stores, key, K);
            let tells = |h: u32| {
                let mut told = holders.iter().filter(|n| m.kind(**n).truthful());
                told.any(|n| m.told(*n, tag / 2, h))
            };
            let serves = |h: u32| m.peer_kind(h).is_some_and(PeerKind::serves);
            m.sizes[*tag as usize / 2] <= max_dict
                && m.swarm(tag / 2).into_iter().any(|h| serves(h) && tells(h))
        });
        Truth {
            nodes: m.c.nodes as usize,
            truthful: count(NodeKind::truthful),
            sampling: count(NodeKind::samples),
            peers: m.c.peers as usize,
            serving: peers
                .filter_map(|h| m.peer_kind(h))
                .filter(|k| k.serves())
                .count(),
            hashes: m.hashes.iter().map(hash).collect(),
            fetchable: fetchable.map(|h| hash(h)).collect(),
            findable: findable.iter().map(|h| hash(h)).collect(),
        }
    }

    /// Every datagram that arrived, in order.
    pub fn asked(&self) -> Vec<Asked> {
        self.book().asked.clone()
    }

    /// Every datagram that arrived since this was last called, for long runs.
    pub fn take_asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.book().asked)
    }

    /// Every connection attempt that arrived, in order.
    pub fn dials(&self) -> Vec<Dial> {
        let book = self.book();
        book.dials.values().map(|d| d.0.clone()).collect()
    }

    /// The same, and forgets those that are over. One that is open, or may still open, stays until it is over.
    pub fn take_dials(&self) -> Vec<Dial> {
        let mut book = self.book();
        let over = book.dials.extract_if(.., |_, d| d.1.strong_count() == 0);
        over.map(|(_, d)| d.0).collect()
    }

    /// Whether nothing but an answer that must be dropped can have named this address.
    pub fn is_decoy(&self, at: SocketAddrV4) -> bool {
        at.ip().octets()[0] == DECOYS
    }

    /// The nodes that lost their patience with Sift, and how often.
    pub fn angered(&self) -> Vec<(SocketAddrV4, u32)> {
        let book = self.book();
        let angry = book.nodes.iter().filter(|(_, l)| l.angered > 0);
        angry.map(|(at, l)| (*at, l.angered)).collect()
    }
}

impl World for Dht {
    fn datagram(&mut self, to: SocketAddrV4, data: &[u8], at: Duration) -> Vec<Reply> {
        node::datagram(self, to, data, at)
    }

    fn connection(&mut self, to: SocketAddrV4, at: Duration) -> Answer {
        let host = match self.map.who(to) {
            Some(Who::Host(h)) => Some(h),
            _ => None,
        };
        let kind = host.and_then(|h| self.map.peer_kind(h));
        let mut book = self.book();
        let number = book.dialled;
        book.dialled += 1;
        let delay = host.map_or(Duration::ZERO, |h| self.map.connect_delay(h));
        let mut dial = Dial {
            at,
            to,
            kind,
            hash: None,
            delay: Duration::ZERO,
            requests: 0,
            rejected: 0,
            strange: 0,
            ended: None,
        };
        let mut alive = Weak::new();
        let answer = match (host, kind) {
            (Some(_), Some(PeerKind::Refuses)) => Answer::Refused,
            (Some(host), Some(kind)) if kind != PeerKind::Dead => {
                dial.delay = delay;
                let line = peer::Line::new(self.clone(), host, kind, number, Instant::now() - at);
                alive = Arc::downgrade(&line.alive);
                Answer::AcceptAfter(delay, Box::new(move |stream| Box::pin(line.serve(stream))))
            }
            // A machine that is up and has no such port open says so
            (Some(_), None) => Answer::Refused,
            _ => Answer::Silent,
        };
        book.dials.insert(number, (dial, alive));
        answer
    }
}

fn pick<T: Copy>(mix: &[(T, u32)], rng: &mut Rng) -> T {
    let mut n = rng.below(mix.iter().map(|m| u64::from(m.1)).sum());
    for (kind, share) in mix {
        match n.checked_sub(u64::from(*share)) {
            None => return *kind,
            Some(rest) => n = rest,
        }
    }
    unreachable!("less than the sum")
}

/// How many bits two ids have in common at the front.
fn shared(a: &Key, b: &Key) -> u32 {
    let same = a.iter().zip(b).take_while(|(a, b)| a == b).count();
    match a.get(same) {
        None => 160,
        Some(byte) => same as u32 * 8 + (byte ^ b[same]).leading_zeros(),
    }
}

fn bit(key: &Key, n: u32) -> bool {
    key[n as usize / 8] & (0x80 >> (n % 8)) != 0
}

fn flipped(key: &Key, n: u32) -> Key {
    let mut key = *key;
    key[n as usize / 8] ^= 0x80 >> (n % 8);
    key
}

/// The places in a sorted list whose keys share the first `bits` with `key`.
fn under(list: &[(Key, u32)], key: &Key, bits: u32) -> Range<usize> {
    let start = list.partition_point(|(k, _)| shared(k, key) < bits && k < key);
    let len = list[start..].partition_point(|(k, _)| shared(k, key) >= bits);
    start..start + len
}

impl Map {
    fn draw(&self, what: For, a: u64, b: u64) -> Rng {
        let first = Rng::new(self.c.seed ^ ((what as u64 + 1) << 56)).number();
        Rng::new(Rng::new(first ^ a).number() ^ b)
    }

    fn id(&self, node: u32) -> Key {
        self.draw(For::Id, node.into(), 0).bytes()
    }

    fn kind(&self, node: u32) -> NodeKind {
        if node >= self.c.nodes {
            return NodeKind::Sybil;
        }
        pick(
            &self.c.node_mix,
            &mut self.draw(For::NodeKind, node.into(), 0),
        )
    }

    /// Hosts are nodes first, then those that are both, then peers.
    fn peer_kind(&self, host: u32) -> Option<PeerKind> {
        let mix = match host {
            h if h < self.c.nodes - self.c.both => return None,
            h if h < self.c.nodes => &self.c.both_mix,
            _ => &self.c.peer_mix,
        };
        Some(pick(mix, &mut self.draw(For::PeerKind, host.into(), 0)))
    }

    /// Hosts are spread over 80.0.0.0/8 by a multiplication that can be undone. Two of 16 share an address, as behind
    /// one router, with an even and an odd port.
    fn host_addr(&self, host: u32) -> SocketAddrV4 {
        let first = if host % 16 == 15 { host - 1 } else { host };
        let offset = self.draw(For::Addresses, 0, 0).number() as u32;
        let ip = first.wrapping_mul(SPREAD).wrapping_add(offset) & 0xff_ffff;
        SocketAddrV4::new((80 << 24 | ip).into(), self.port(host))
    }

    fn port(&self, host: u32) -> u16 {
        let random = self.draw(For::Port, host.into(), 0).below(32_000) as u16;
        1024 + 2 * random + (host % 2) as u16
    }

    fn node_addr(&self, node: u32) -> SocketAddrV4 {
        match node.checked_sub(self.c.nodes) {
            None => self.host_addr(node),
            Some(sybil) => {
                let [net, last] = [sybil / SYBILS, sybil % SYBILS + 1].map(|n| n as u8);
                SocketAddrV4::new(Ipv4Addr::new(185, 77, net, last), 6881)
            }
        }
    }

    fn who(&self, at: SocketAddrV4) -> Option<Who> {
        let [a, b, net, last] = at.ip().octets();
        match a {
            80 => {
                let offset = self.draw(For::Addresses, 0, 0).number() as u32;
                let ip = at.ip().to_bits().wrapping_sub(offset);
                let first = ip.wrapping_mul(inverse(SPREAD)) & 0xff_ffff;
                let hosts = self.c.nodes - self.c.both + self.c.peers;
                let here = [first, first + 1]
                    .into_iter()
                    .find(|h| *h < hosts && self.host_addr(*h) == at);
                here.map(Who::Host)
            }
            185 if b == 77 => {
                let n = (u32::from(net) * SYBILS + u32::from(last)).checked_sub(1)?;
                let real = net < self.c.sybil_nets && u32::from(last) <= SYBILS;
                (real && last > 0 && at.port() == 6881).then_some(Who::Sybil(self.c.nodes + n))
            }
            45 => Some(Who::Endless),
            _ => None,
        }
    }

    fn rng_of(&self, torrent: u32) -> Rng {
        self.draw(For::Torrent, torrent.into(), 0)
    }

    fn dict(&self, torrent: u32) -> Vec<u8> {
        self.made(torrent).1
    }

    fn made(&self, torrent: u32) -> (Format, Vec<u8>) {
        if let Some(own) = self.c.own.get(torrent as usize) {
            return (format_of(own), own.clone());
        }
        let mut rng = self.rng_of(torrent);
        let format = pick(&self.c.formats, &mut rng);
        let (format, size) = match torrent - (self.c.own.len() as u32) < self.c.huge {
            true => (Format::V1, Size::Huge),
            false if rng.below(1000) < self.c.medium_per_mille.into() => (format, Size::Medium),
            false => (format, Size::Small),
        };
        (format, torrent::info(&mut rng, format, size))
    }

    fn hash_all(&self) -> (Vec<(Key, u32)>, Vec<u32>) {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
        let part = self.c.torrents.div_ceil(threads).max(1);
        let one = |t: u32| {
            let (format, dict) = self.made(t);
            let v1 = (format != Format::V2).then(|| (Sha1::digest(&dict).into(), 2 * t));
            let v2 = || *Sha256::digest(&dict).first_chunk().expect("32 bytes");
            let v2 = (format != Format::V1).then(|| (v2(), 2 * t + 1));
            ([v1, v2], dict.len() as u32)
        };
        let (mut hashes, mut sizes) = (Vec::new(), Vec::new());
        std::thread::scope(|s| {
            let parts: Vec<_> = (0..threads)
                .map(|n| {
                    let end = ((n + 1) * part).min(self.c.torrents);
                    s.spawn(move || (n * part..end).map(one).collect::<Vec<_>>())
                })
                .collect();
            for p in parts {
                for (keys, size) in p.join().expect("no panic") {
                    hashes.extend(keys.into_iter().flatten());
                    sizes.push(size);
                }
            }
        });
        (hashes, sizes)
    }

    fn place(&self, hash: &InfoHash) -> Option<usize> {
        self.hashes.binary_search_by_key(&hash.0, |h| h.0).ok()
    }

    fn torrent(&self, hash: &InfoHash) -> Option<u32> {
        Some(self.hashes[self.place(hash)?].1 / 2)
    }

    /// The peers of a torrent. One torrent in eight has none, one has 64 to 127, and the sizes between are as common.
    /// Some hosts are in many swarms and most in few.
    fn swarm(&self, torrent: u32) -> Vec<u32> {
        let mut rng = self.draw(For::Swarm, torrent.into(), 0);
        let count = match rng.below(8) {
            0 => 0,
            n => (1 << (n - 1)) + rng.below(1 << (n - 1)),
        };
        let first = self.c.nodes - self.c.both;
        let mut hosts: Vec<u32> = (0..count)
            .map(|_| {
                let most = 1 + rng.below(self.c.peers.into());
                first + self.shuffle(rng.below(most))
            })
            .collect();
        hosts.sort_unstable();
        hosts.dedup();
        hosts
    }

    /// Each peer's number once, in another order: which hosts are in many swarms must not go by whether they are nodes.
    fn shuffle(&self, peer: u64) -> u32 {
        let (factor, offset) = self.shuffle;
        ((peer * factor + offset) % u64::from(self.c.peers)) as u32
    }

    fn shuffled(&self) -> (u64, u64) {
        fn divisor(a: u64, b: u64) -> u64 {
            if b == 0 { a } else { divisor(b, a % b) }
        }
        let peers = self.c.peers.into();
        let mut rng = self.draw(For::Shuffle, 0, 0);
        let mut factor = 1 + rng.below(peers);
        while divisor(factor, peers) != 1 {
            factor = 1 + rng.below(peers);
        }
        (factor, rng.below(peers))
    }

    fn connect_delay(&self, host: u32) -> Duration {
        let mut rng = self.draw(For::Connect, host.into(), 0);
        match rng.below(1000) < self.c.slow_connect_per_mille.into() {
            true => Duration::from_millis(500 + rng.below(2501)),
            false => Duration::ZERO,
        }
    }

    /// Whether this peer's announcement reached this node.
    fn told(&self, node: u32, torrent: u32, host: u32) -> bool {
        let pair = u64::from(node) << 32 | u64::from(torrent);
        let mut rng = self.draw(For::Missed, pair, host.into());
        rng.below(1000) >= self.c.missed_per_mille.into()
    }

    /// The `k` nodes of a sorted list nearest to `key` by XOR, the nearest first.
    fn nearest(&self, list: &[(Key, u32)], key: &Key, k: usize) -> Vec<u32> {
        let mut found = Vec::with_capacity(k);
        near(list, key, 0, k, &mut found);
        found
    }

    /// The places of the hashes that have this node among the [`K`] nearest that listen, without asking about every
    /// hash: most of the space is out of reach, since another side of the tree has enough nodes of its own.
    fn store(&self, node: u32) -> Vec<u32> {
        let id = self.id(node);
        let mut held = Vec::new();
        for depth in 0..160 {
            if under(&self.stores, &id, depth).len() <= K {
                held.extend(under(&self.hashes, &id, depth).map(|p| p as u32));
                break;
            }
            let other = flipped(&id, depth);
            if under(&self.stores, &other, depth + 1).len() < K {
                let near = under(&self.hashes, &other, depth + 1).filter(|p| {
                    let nearest = self.nearest(&self.stores, &self.hashes[*p].0, K);
                    nearest.contains(&node)
                });
                held.extend(near.map(|p| p as u32));
            }
        }
        held.sort_unstable();
        held
    }
}

/// Odd, so that no two hosts get one address.
const SPREAD: u32 = 0x9e_3779;

/// The number that undoes a multiplication by an odd `n`, by Newton's method: each step doubles the bits that are right.
fn inverse(n: u32) -> u32 {
    (0..5).fold(n, |x, _| {
        x.wrapping_mul(2u32.wrapping_sub(n.wrapping_mul(x)))
    })
}

/// `list` holds the keys that share their first `depth` bits.
fn near(list: &[(Key, u32)], key: &Key, depth: u32, k: usize, found: &mut Vec<u32>) {
    if found.len() == k || list.is_empty() {
        return;
    }
    if list.len() == 1 || depth == 160 {
        return found.push(list[0].1);
    }
    let (zeros, ones) = list.split_at(list.partition_point(|(id, _)| !bit(id, depth)));
    let (same, other) = match bit(key, depth) {
        true => (ones, zeros),
        false => (zeros, ones),
    };
    near(same, key, depth + 1, k, found);
    near(other, key, depth + 1, k, found);
}

/// What hashes a dict from a test has. One that is no bencode can only be v1.
fn format_of(dict: &[u8]) -> Format {
    let Ok(doc) = bencode::parse(dict, &Limits::info(dict.len().max(1))) else {
        return Format::V1;
    };
    match (
        doc.root().get(b"meta version").is_some(),
        doc.root().get(b"pieces").is_some(),
    ) {
        (false, _) => Format::V1,
        (true, false) => Format::V2,
        (true, true) => Format::Hybrid,
    }
}

#[cfg(test)]
mod tests;
