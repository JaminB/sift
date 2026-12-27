//! Proves what Sift sends (SPEC 6.2, 6.3, 15): a [`Checker`] reads every byte that was recorded and fails on whatever the
//! table does not list.
//!
//! It shares nothing with Sift's own encoders and parsers, so that one mistake cannot hide in both. What is allowed is
//! compared byte by byte with a template ([`shape`]); only what does not fit is taken apart, to name what is wrong with it.
//! It also follows what Sift was told, since an info-hash may go only to those who already deal with it.
//!
//! [`super::run`] asks it at the end of every simulated run. A way out that does not go through the simulator hands its
//! own recording to [`check`].
//!
//! No text made here holds a hash, an id or a byte of a packet: only its number, time, destination and the rule.

pub mod proxied;
mod shape;
mod spread;
pub mod tls;

use super::{Sent, What};
use shape::{Question, Said};
use spread::{Names, Spread, plain};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    fmt,
    hash::{BuildHasherDefault, Hasher},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

/// Nodes one round of lookup may ask about a hash that did not sample it: the default of `lookups`, and the most it can be
/// set to (SPEC 8.4). A hash gets [`ROUNDS`] in a [`DAY`].
const LOOKUPS: u8 = 8;
const MAX_LOOKUPS: u8 = 16;
const ROUNDS: u8 = 2;
const DAY: Duration = Duration::from_secs(24 * 3600);
/// How long a question is remembered at least. An answer Sift may still believe comes within 2 s (SPEC 13).
const REMEMBERED: Duration = Duration::from_secs(30);
/// Faults kept with their place. The rest is counted.
const KEPT: usize = 5;

macro_rules! rules {
    ($($(#[$doc:meta])* $name:ident: $says:literal,)*) => {
        /// What may be wrong. Each is planted by a test.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Rule { $($(#[$doc])* $name,)* }

        impl Rule {
            pub const ALL: &[Rule] = &[$(Rule::$name,)*];

            fn says(self) -> &'static str {
                match self { $(Rule::$name => $says,)* }
            }
        }
    };
}

rules! {
    // Where to
    Destination: "sent to an address that is not public",
    // Datagrams
    TooLong: "longer than anything Sift sends",
    AnnouncePeer: "`announce_peer`",
    Ping: "`ping`",
    OtherQuery: "a query outside the three",
    Response: "a KRPC response",
    KrpcError: "a KRPC error",
    Version: "a `v` key, which names the program",
    NotReadOnly: "no `ro` = 1",
    Scrape: "`scrape`, for which libtorrent leaves the peers out",
    Token: "a token given back",
    Tracker: "a tracker request",
    LocalDiscovery: "local service discovery",
    PortMapping: "a port mapping request",
    Utp: "a uTP packet",
    // Names
    NameQuestion: "sent to a name server, and no question for the IPv4 address of a name in the config",
    NameId: "ids of questions about names that are constant or counted",
    // Hosts of the program
    NotTls: "bytes to a host that do not begin as TLS does",
    OtherHost: "another name than that of the host in the clear, or none",
    HelloField: "something in the first message of TLS that is not in the table, such as a ticket of an earlier connection",
    HelloReused: "a value of TLS that was not drawn for this connection",
    TlsRecord: "a record of TLS that has no place there",
    TooMuchSealed: "more sealed bytes to a host than one request has",
    HostRequest: "a request to a host other than the one in the table",
    // Any message
    NotBencode: "no bencode where there must be some",
    Trailing: "bytes after the end of a message",
    KeyOrder: "dictionary keys out of order, or one twice",
    ExtraKey: "a key that is not in the table",
    Field: "a field missing, or of another kind, length or value than it must have",
    // Streams
    Undialled: "bytes on a connection that was never opened to this address",
    NotBitTorrent: "a stream that does not start with the BitTorrent handshake",
    Reserved: "other reserved bits than the one for extensions",
    KeepAlive: "a keep-alive",
    Interested: "`interested`",
    Have: "`have`",
    Bitfield: "`bitfield`",
    Request: "`request`",
    Piece: "`piece`",
    OtherMessage: "a peer message that is not in the table",
    HelloKey: "a key other than `m` in the extended handshake",
    HelloName: "an extension other than `ut_metadata` offered",
    HelloMissing: "a message before the extended handshake",
    HelloTwice: "a second extended handshake",
    MetadataAnswer: "an answer or a reject to a `ut_metadata` request",
    PeerExchange: "peer or tracker exchange",
    OtherExtension: "an extension message that is no `ut_metadata` request",
    PieceNumber: "a request for a piece no info dict has",
    PieceTwice: "a request for the same piece again",
    Cut: "a stream that ends inside a message, though nothing broke it",
    // Who learns which hash
    Unheard: "an info-hash nobody told Sift of",
    NotTheSampler: "a hash asked about elsewhere before the node that sampled it",
    Budget: "more nodes asked about one hash than two rounds of lookup may",
    Stranger: "a connection to someone nobody named as a peer, or not for this hash",
    HashAsTarget: "an info-hash, or something near it, as the target of another question",
    // What must say nothing
    NodeIdChanged: "another node id than before in this run",
    NodeIdReused: "the node id of another run",
    NodeId: "a node id that is not random",
    Target: "targets that are not random, one used twice, or one near the own node id",
    Transaction: "transaction ids that are constant or predictable",
    PeerId: "peer ids that are not random, one used twice, or one made from another id",
    Name: "a name of the program, its version, this machine, its user or its address",
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.says())
    }
}

/// One breach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub rule: Rule,
    /// Which packet or write, counted from 1. 0 when it is about many together.
    pub number: u64,
    pub at: Duration,
    pub to: Option<SocketAddrV4>,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to {
            Some(to) => write!(
                f,
                "packet {} at {:?} to {to}: {}",
                self.number,
                self.at,
                self.rule.says()
            ),
            None => write!(f, "the run as a whole: {}", self.rule.says()),
        }
    }
}

/// What a run got wrong: the first faults, and how many there were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    pub faults: Vec<Fault>,
    pub all: u64,
}

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sift sent what SPEC 6.2 does not allow ({}):", self.all)?;
        self.faults.iter().try_for_each(|x| write!(f, "\n  {x}"))
    }
}

impl std::error::Error for Broken {}

/// Something that happened, for a recording made elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Sent(Sent),
    /// A datagram that reached Sift, and where it came from.
    Heard(SocketAddrV4, Vec<u8>),
    /// The config names this server and these names: it may be asked for their IPv4 addresses, and nothing else may reach
    /// it. The owner's word, so it need not be a public address.
    Names(SocketAddrV4, Vec<String>),
    /// The program names this host, and it is at this address: it may be connected to, and spoken to in TLS.
    Host(SocketAddrV4, String),
    /// This connection broke, by a loss of the way out, a reset or a failed write: it may end inside a message.
    Failed(u64),
}

/// Checks a recording from its start to its end. Rules in `waived` are left out: say why where you do.
pub fn check(events: &[Event], waived: &[Rule]) -> Result<(), Broken> {
    let mut checker = Checker::new();
    checker.waive(waived);
    for e in events {
        match e {
            Event::Sent(sent) => checker.sent(sent),
            Event::Heard(from, data) => checker.heard(*from, data),
            Event::Names(server, names) => checker.may_ask(*server, names),
            Event::Host(at, name) => checker.may_fetch(*at, name),
            Event::Failed(id) => checker.failed(*id),
        }
    }
    checker.finish()
}

/// For keys that are mixed already.
#[derive(Default)]
struct Mixed(u64);

impl Hasher for Mixed {
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64")
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type Map<T> = HashMap<u64, T, BuildHasherDefault<Mixed>>;
type Set = HashSet<u64, BuildHasherDefault<Mixed>>;

/// 64 bits stand for a hash, an address or both. Two that meet by chance would hide a fault, never invent one.
fn mix(a: u64, b: u64) -> u64 {
    let n = (a ^ b.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let n = (n ^ (n >> 32)).wrapping_mul(0x94d0_49bb_1331_11eb);
    n ^ (n >> 29)
}

fn short(id: &[u8; 20]) -> u64 {
    let part = |n: usize| u64::from_le_bytes(std::array::from_fn(|i| id[n + i]));
    mix(mix(part(0), part(8)), part(12))
}

/// The first 8 bytes. Two ids that share them were not drawn apart.
fn front(id: &[u8; 20]) -> u64 {
    mix(u64::from_le_bytes(std::array::from_fn(|i| id[i])), 1)
}

/// Whether 8 bytes in a row of one stand in the other.
fn share(a: &[u8; 20], b: &[u8; 20]) -> bool {
    a.windows(8).any(|x| b.windows(8).any(|y| x == y))
}

/// Whether an address belongs to somebody on the public internet. Written from IANA's registry of special addresses, not
/// from `sift_wire::addr`, which decides the same for Sift.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [192, 175, 48, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn place(a: SocketAddrV4) -> u64 {
    u64::from(a.ip().to_bits()) << 16 | u64::from(a.port())
}

/// What is known of a hash.
#[derive(Default)]
struct Known {
    /// Who sampled it, by 32 bits that are never 0. The eight nodes nearest to a hash hold it, so there are seldom more:
    /// those are in `Checker::samplers`. Here because one look must do: an answer names twenty hashes.
    samplers: [u32; 8],
    asked: bool,
    /// Nodes asked that did not sample it, since `from`.
    others: u8,
    from: Duration,
}

impl Known {
    fn sampled(&self) -> bool {
        self.samplers[0] != 0
    }

    /// Whether there was room for one more, or it is there already.
    fn add(&mut self, sampler: u32) -> bool {
        let free = self.samplers.iter_mut().find(|s| [0, sampler].contains(s));
        free.map(|s| *s = sampler).is_some()
    }
}

fn mark(a: SocketAddrV4) -> u32 {
    (mix(0, place(a)) >> 32) as u32 | 1
}

enum Reader {
    Peer(shape::Stream),
    Host(tls::Stream),
}

struct Stream {
    to: SocketAddrV4,
    reader: Reader,
    failed: bool,
    /// The last write on it.
    last: (u64, Duration),
}

/// Follows one run of Sift, packet by packet.
pub struct Checker {
    waived: Vec<Rule>,
    lookups: u8,
    names: Names,
    broken: Broken,
    /// Packets and writes so far, and the one looked at.
    count: u64,
    at: Duration,
    to: Option<SocketAddrV4>,
    node_id: Option<[u8; 20]>,
    targets: Spread<20>,
    targets_seen: Set,
    transactions: Spread<4>,
    peer_ids: Spread<20>,
    peer_ids_seen: Set,
    /// Questions by address and transaction, with the hash if there is one: those since `turned`, and those before.
    asked: [Map<Option<u64>>; 2],
    turned: Duration,
    hashes: Map<Known>,
    /// How each of them starts.
    fronts: Set,
    /// Hash and address: who sampled it beyond the first eight, and who was named as its peer. And every such peer.
    samplers: Set,
    named: Set,
    peers: Set,
    streams: HashMap<u64, Stream>,
    /// Name servers, each with the names it may be asked for, as the program gets them from the config.
    servers: Vec<(SocketAddrV4, Vec<String>)>,
    name_ids: Vec<u16>,
    /// Hosts of the program, and what was drawn for connections to them.
    hosts: Vec<(SocketAddrV4, String)>,
    drawn: Set,
}

impl Default for Checker {
    fn default() -> Self {
        Self::new()
    }
}

impl Checker {
    pub fn new() -> Self {
        Self {
            waived: Vec::new(),
            lookups: LOOKUPS,
            names: Names::of_this_machine(),
            broken: Broken {
                faults: Vec::new(),
                all: 0,
            },
            count: 0,
            at: Duration::ZERO,
            to: None,
            node_id: None,
            targets: Spread::default(),
            targets_seen: Set::default(),
            transactions: Spread::default(),
            peer_ids: Spread::default(),
            peer_ids_seen: Set::default(),
            asked: Default::default(),
            turned: Duration::ZERO,
            hashes: Map::default(),
            fronts: Set::default(),
            samplers: Set::default(),
            named: Set::default(),
            peers: Set::default(),
            streams: HashMap::new(),
            servers: Vec::new(),
            name_ids: Vec::new(),
            hosts: Vec::new(),
            drawn: Set::default(),
        }
    }

    /// Leaves these rules out, for a test that breaks them on purpose. Before anything is sent.
    pub fn waive(&mut self, rules: &[Rule]) {
        assert_eq!(self.count, 0, "say it before anything is sent");
        self.waived.extend(rules);
        // Counted to see whether anything is left to check
        self.waived.sort_unstable();
        self.waived.dedup();
    }

    /// For a run whose setting `lookups` is higher than its default. Before anything is sent.
    pub fn allow_lookups(&mut self, lookups: u8) {
        assert_eq!(self.count, 0, "say it before anything is sent");
        assert!(lookups <= MAX_LOOKUPS, "more than the setting can be");
        self.lookups = lookups;
    }

    /// One more name that may never be sent, of 4 bytes or more: a shorter one turns up in random bytes by chance.
    pub fn never(&mut self, name: &[u8]) {
        self.names.add(name);
    }

    /// See [`Event::Names`].
    pub fn may_ask(&mut self, server: SocketAddrV4, names: &[String]) {
        self.servers.push((server, names.to_vec()));
    }

    /// See [`Event::Host`].
    pub fn may_fetch(&mut self, at: SocketAddrV4, name: &str) {
        self.hosts.push((at, name.to_owned()));
    }

    /// To compare with other runs, unless that is waived.
    pub(super) fn node_id(&self) -> Option<[u8; 20]> {
        self.node_id
            .filter(|_| !self.waived.contains(&Rule::NodeIdReused))
    }

    /// The faults so far. What only shows over many packets is left for [`Checker::finish`].
    pub fn so_far(&self) -> Result<(), Broken> {
        match self.broken.all {
            0 => Ok(()),
            _ => Err(self.broken.clone()),
        }
    }

    fn fault(&mut self, rule: Rule) {
        if self.waived.contains(&rule) {
            return;
        }
        self.broken.all += 1;
        if self.broken.faults.len() < KEPT {
            self.broken.faults.push(Fault {
                rule,
                number: self.to.map_or(0, |_| self.count),
                at: self.at,
                to: self.to,
            });
        }
    }

    pub fn sent(&mut self, sent: &Sent) {
        self.count += 1;
        if self.waived.len() >= Rule::ALL.len() {
            return;
        }
        (self.at, self.to) = (sent.at, Some(sent.to));
        match &sent.what {
            What::Datagram(data) if self.servers.iter().any(|(at, _)| *at == sent.to) => {
                let mut may = self.servers.iter().filter(|(at, _)| *at == sent.to);
                match may.find_map(|(_, names)| shape::name_question(data, names)) {
                    Some(id) => self.name_ids.push(id),
                    None => self.fault(Rule::NameQuestion),
                }
            }
            What::Datagram(data) => {
                self.destination(sent.to);
                self.datagram(sent.to, data);
            }
            What::Connect(id) => {
                self.destination(sent.to);
                let host = self.hosts.iter().any(|(at, _)| *at == sent.to);
                if !host && !self.peers.contains(&place(sent.to)) {
                    self.fault(Rule::Stranger);
                }
                let stream = Stream {
                    to: sent.to,
                    reader: match host {
                        true => Reader::Host(tls::Stream::default()),
                        false => Reader::Peer(shape::Stream::default()),
                    },
                    failed: false,
                    last: (self.count, sent.at),
                };
                self.streams.insert(*id, stream);
            }
            What::Bytes(id, data) => self.bytes(*id, sent.to, data),
        }
    }

    /// `Contact` sees to it already. This is the second look.
    fn destination(&mut self, to: SocketAddrV4) {
        if !public(*to.ip()) || to.port() == 0 {
            self.fault(Rule::Destination);
        }
    }

    fn datagram(&mut self, to: SocketAddrV4, data: &[u8]) {
        let q = match shape::question(data) {
            Ok(q) => q,
            Err(rule) => return self.fault(rule),
        };
        match self.node_id {
            None => {
                self.node_id = Some(*q.id);
                if plain(q.id) {
                    self.fault(Rule::NodeId);
                }
                if self.names.inside(q.id) {
                    self.fault(Rule::Name);
                }
            }
            Some(before) if before != *q.id => self.fault(Rule::NodeIdChanged),
            Some(_) => {}
        }
        self.transactions.add(q.tx);
        let hash = match q.said {
            Said::Target(target) => {
                self.targets.add(target);
                let again = !self.targets_seen.insert(short(target));
                if again || front(target) == front(q.id) {
                    self.fault(Rule::Target);
                }
                if self.fronts.contains(&front(target)) {
                    self.fault(Rule::HashAsTarget);
                }
                if self.names.told(target) {
                    self.fault(Rule::Name);
                }
                None
            }
            Said::Hash(hash) => {
                let hash = short(hash);
                self.asks_about(hash, to);
                Some(hash)
            }
        };
        self.remember(to, &q, hash);
    }

    /// A hash Sift was told of.
    fn learn(&mut self, hash: &[u8; 20]) -> &mut Known {
        match self.hashes.entry(short(hash)) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(new) => {
                self.fronts.insert(front(hash));
                new.insert(Known::default())
            }
        }
    }

    fn remember(&mut self, to: SocketAddrV4, q: &Question, hash: Option<u64>) {
        if self.at >= self.turned + REMEMBERED {
            self.asked.swap(0, 1);
            self.asked[0].clear();
            self.turned = self.at;
        }
        let tx = u32::from_le_bytes(*q.tx);
        self.asked[0].insert(mix(place(to), tx.into()), hash);
    }

    fn asks_about(&mut self, hash: u64, to: SocketAddrV4) {
        let more = self.samplers.contains(&mix(hash, place(to)));
        let Some(known) = self.hashes.get_mut(&hash) else {
            return self.fault(Rule::Unheard);
        };
        let first = !std::mem::replace(&mut known.asked, true);
        if more || known.samplers.contains(&mark(to)) {
            return;
        }
        let elsewhere = first && known.sampled();
        if known.others == 0 || self.at >= known.from + DAY {
            (known.others, known.from) = (0, self.at);
        }
        known.others = known.others.saturating_add(1);
        let over = known.others > ROUNDS * self.lookups;
        if elsewhere {
            self.fault(Rule::NotTheSampler);
        }
        if over {
            self.fault(Rule::Budget);
        }
    }

    fn bytes(&mut self, id: u64, to: SocketAddrV4, data: &[u8]) {
        let Some(stream) = self.streams.get_mut(&id).filter(|s| s.to == to) else {
            return self.fault(Rule::Undialled);
        };
        stream.last = (self.count, self.at);
        let reader = match &mut stream.reader {
            Reader::Peer(reader) => reader,
            Reader::Host(reader) => {
                let names = self.hosts.iter().filter(|(at, _)| *at == to);
                let names: Vec<_> = names.map(|(_, name)| name.as_str()).collect();
                return match reader.read(data, &names) {
                    Ok(None) => {}
                    Ok(Some(drawn)) => self.drawn(&drawn),
                    Err(rule) => self.fault(rule),
                };
            }
        };
        let hello = match reader.read(data) {
            Ok(None) => return,
            Ok(Some(hello)) => hello,
            Err((hello, rule)) => {
                self.fault(rule);
                match hello {
                    None => return,
                    Some(hello) => hello,
                }
            }
        };
        let hash = short(&hello.hash);
        if !self.hashes.contains_key(&hash) {
            self.fault(Rule::Unheard);
        } else if !self.named.contains(&mix(hash, place(to))) {
            self.fault(Rule::Stranger);
        }
        self.peer_ids.add(&hello.peer_id);
        let again = !self.peer_ids_seen.insert(short(&hello.peer_id));
        let made = share(&hello.peer_id, &hello.hash)
            || self.node_id.is_some_and(|id| share(&hello.peer_id, &id));
        if again || made || plain(&hello.peer_id) {
            self.fault(Rule::PeerId);
        }
        if self.names.told(&hello.peer_id) {
            self.fault(Rule::Name);
        }
    }

    /// What stands in the clear in a connection to a host must say nothing of this machine or of another connection.
    fn drawn(&mut self, drawn: &tls::Drawn) {
        let mut used = false;
        for value in [&drawn.random, &drawn.session, &drawn.key] {
            let first = value.first_chunk().expect("32 bytes at least");
            used |= plain(first) || !self.drawn.insert(short(first));
        }
        if used {
            self.fault(Rule::HelloReused);
        }
        let all = [&drawn.random, &drawn.session, &drawn.key];
        let named = all.map(|value| self.names.anywhere(value));
        if named.contains(&true) {
            self.fault(Rule::Name);
        }
    }

    /// This connection broke: what was sent may end anywhere.
    pub fn failed(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.failed = true;
        }
    }

    /// A datagram reached Sift. Only an answer to a question asked there tells it anything, and other nodes' questions
    /// their hash (SPEC 6.8). Read a little more generously than Sift does: what is learnt here is allowed later.
    pub fn heard(&mut self, from: SocketAddrV4, data: &[u8]) {
        if self.waived.len() >= Rule::ALL.len() {
            return;
        }
        let Some(heard) = shape::heard(data) else {
            return;
        };
        if let Some(own) = heard.own_address {
            self.names.address(own);
        }
        if let Some(hash) = heard.asked_about {
            self.learn(hash);
        }
        let Some(tx) = heard.answers else {
            return;
        };
        let key = mix(place(from), u32::from_le_bytes(*tx).into());
        let Some(question) = self.asked.iter().find_map(|a| a.get(&key)).copied() else {
            return;
        };
        let sampler = mark(from);
        for hash in heard.samples() {
            if !self.learn(hash).add(sampler) {
                self.samplers.insert(mix(short(hash), place(from)));
            }
        }
        if let Some(hash) = question {
            for peer in heard.peers() {
                self.peers.insert(place(peer));
                self.named.insert(mix(hash, place(peer)));
            }
        }
    }

    /// Looks at what only shows at the end, and says what was wrong in all.
    pub fn finish(&mut self) -> Result<(), Broken> {
        let mut streams: Vec<_> = std::mem::take(&mut self.streams).into_values().collect();
        streams.sort_unstable_by_key(|s| s.last.0);
        let count = self.count;
        for s in streams {
            (self.count, self.at, self.to) = (s.last.0, s.last.1, Some(s.to));
            let end = match &s.reader {
                Reader::Peer(reader) => reader.end(),
                Reader::Host(reader) => reader.end(),
            };
            match end {
                Ok(()) | Err(Rule::Cut) if s.failed => {}
                Ok(()) => {}
                Err(rule) => self.fault(rule),
            }
        }
        (self.count, self.to) = (count, None);
        // The first question goes out before anyone can say where this machine is
        if self.node_id.is_some_and(|id| self.names.located(&id)) {
            self.fault(Rule::Name);
        }
        if !self.targets.random() {
            self.fault(Rule::Target);
        }
        if !self.transactions.random() {
            self.fault(Rule::Transaction);
        }
        if !self.peer_ids.random() {
            self.fault(Rule::PeerId);
        }
        // Chance gives four ids with the same step between them once in thousands of millions of runs
        let steps = self.name_ids.windows(2).map(|w| w[1].wrapping_sub(w[0]));
        let steps: Vec<_> = steps.collect();
        if steps.len() >= 3 && steps.iter().all(|s| *s == steps[0]) {
            self.fault(Rule::NameId);
        }
        self.so_far()
    }
}

#[cfg(test)]
mod tests;
