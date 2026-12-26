//! What the nodes answer.

use super::{Asked, DECOYS, Dht, For, K, Key, Map, NodeKind, Patience, PeerKind, Question, Who};
use super::{flipped, shared, under};
use crate::{
    sim::{Reply, Rng},
    transport::MAX_DATAGRAM,
};
use sha1::{Digest, Sha1};
use sift_wire::{
    bencode::{self, Limits},
    encode::Out,
    id::{InfoHash, NodeId},
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

/// Peers in one answer.
const VALUES: usize = 50;

const STRICT: Patience = Patience {
    questions: 1,
    within: Duration::from_millis(1500),
    silence: Duration::from_secs(600),
};

/// Where a node must never be able to send Sift. The last is an ordinary address with port 0.
const REFUSED: [([u8; 4], u16); 10] = [
    ([10, 0, 0, 1], 6881),
    ([127, 0, 0, 1], 80),
    ([192, 168, 1, 1], 80),
    ([172, 16, 0, 1], 22),
    ([169, 254, 169, 254], 80),
    ([100, 64, 0, 1], 6881),
    ([224, 0, 0, 251], 5353),
    ([255, 255, 255, 255], 6881),
    ([0, 0, 0, 0], 6881),
    ([80, 1, 2, 3], 0),
];

/// Which program a node is, as far as it matters here. It decides the `v` of its answers, and what `scrape` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Program {
    /// Knows BEP 51 (old versions do not, and answer with nodes). With `scrape` it gives the filters and no peers,
    /// without it peers and no filters (RC_2_0, `dht_storage.cpp`, read on 2026-12-26).
    Libtorrent,
    /// The library in Transmission. Never looks at `scrape`, and says nothing to a question it does not know (jech/dht,
    /// `parse_message`, read on 2026-12-26).
    Jech,
    /// Does not say. Made up: ignores `scrape`, as Transmission does, and answers an unknown question with an error.
    Unnamed,
}

impl Program {
    fn v(self) -> Option<&'static [u8]> {
        match self {
            Program::Libtorrent => Some(b"LT\x01\x02"),
            Program::Jech => Some(b"TR\x04\x00"),
            Program::Unnamed => None,
        }
    }
}

/// A query, taken apart.
struct Query {
    tx: Vec<u8>,
    /// Whether it says that Sift is read-only (BEP 43).
    ro: bool,
    scrape: bool,
    what: Question,
}

fn read(data: &[u8]) -> Option<Query> {
    let doc = bencode::parse(data, &Limits::PACKET).ok()?;
    let root = doc.root();
    let text = |key: &[u8]| root.get(key)?.bytes();
    if text(b"y")? != b"q" {
        return None;
    }
    let args = root.get(b"a")?;
    let key = |name: &[u8]| Key::try_from(args.get(name)?.bytes()?).ok();
    key(b"id")?;
    let is_one = |v: Option<bencode::Value>| v.and_then(|v| v.int()) == Some(1);
    Some(Query {
        tx: text(b"t")?.to_vec(),
        ro: is_one(root.get(b"ro")),
        scrape: is_one(args.get(b"scrape")),
        what: match text(b"q")? {
            b"find_node" => Question::FindNode(NodeId(key(b"target")?)),
            b"sample_infohashes" => Question::SampleInfohashes(NodeId(key(b"target")?)),
            b"get_peers" => Question::GetPeers(InfoHash(key(b"info_hash")?)),
            _ => Question::Other,
        },
    })
}

pub(super) fn datagram(dht: &Dht, to: SocketAddrV4, data: &[u8], at: Duration) -> Vec<Reply> {
    let map = &*dht.map;
    let query = read(data);
    let kind = dht.node_kind(to).filter(|k| *k != NodeKind::Silent);
    let mut book = dht.book();
    let mut asked = Asked {
        at,
        to,
        what: query.as_ref().map_or(Question::Nonsense, |q| q.what),
        ignored: false,
    };
    let (Some(who), Some(kind)) = (map.who(to), kind) else {
        book.asked.push(asked);
        return Vec::new();
    };
    let ledger = book.nodes.entry(to).or_default();
    let patience = match kind {
        NodeKind::Strict => STRICT,
        _ => map.c.patience,
    };
    ledger.questions += 1;
    let number = ledger.questions;
    if at >= ledger.since.saturating_add(patience.within) {
        (ledger.since, ledger.recent) = (at, 0);
    }
    ledger.recent += 1;
    let was_ignored = at < ledger.ignores_until;
    if was_ignored || ledger.recent > patience.questions {
        ledger.angered += u32::from(!was_ignored);
        ledger.ignores_until = at.saturating_add(patience.silence);
        asked.ignored = true;
        book.asked.push(asked);
        return Vec::new();
    }
    let node = match who {
        Who::Host(n) | Who::Sybil(n) => Some(n),
        Who::Endless => None,
    };
    let mut rng = map.draw(For::Answer, addr_number(to), number);
    let variant = rng.number() >> 8;
    let mut me = Me {
        map,
        to,
        kind,
        program: node.map_or(Program::Unnamed, |n| map.program(n)),
        number,
        variant,
        unusable: match kind {
            NodeKind::WrongTx | NodeKind::WrongSource | NodeKind::Malformed => true,
            NodeKind::Giant => variant.is_multiple_of(2),
            _ => false,
        },
        node,
        rng,
    };
    // Only who needs it: it is worked out at the first question about hashes
    let store = match (kind.truthful(), me.node, asked.what) {
        (true, Some(n), Question::SampleInfohashes(_) | Question::GetPeers(_)) => {
            let store = ledger.store.get_or_insert_with(|| map.store(n).into());
            store.clone()
        }
        _ => Arc::default(),
    };
    book.asked.push(asked);
    drop(book);
    match query {
        Some(q) => me.answer(&q, &store, at),
        None => me.error(b"", 203, "Protocol Error"),
    }
}

fn addr_number(a: SocketAddrV4) -> u64 {
    u64::from(a.ip().to_bits()) << 16 | u64::from(a.port())
}

fn compact(a: SocketAddrV4) -> [u8; 6] {
    let ([a, b, c, d], [hi, lo]) = (a.ip().octets(), a.port().to_be_bytes());
    [a, b, c, d, hi, lo]
}

fn bytes(b: impl Into<Vec<u8>>) -> Out<'static> {
    Out::Bytes(Cow::Owned(b.into()))
}

/// Adds an address to a filter of BEP 33.
pub(super) fn count_in(bloom: &mut [u8; 256], ip: &[u8]) {
    let h = Sha1::digest(ip);
    for n in [[h[0], h[1]], [h[2], h[3]]] {
        let n = usize::from(u16::from_le_bytes(n)) % 2048;
        bloom[n / 8] |= 1 << (n % 8);
    }
}

/// One node with one question.
struct Me<'a> {
    map: &'a Map,
    to: SocketAddrV4,
    kind: NodeKind,
    program: Program,
    /// Counts its questions.
    number: u64,
    /// Which of several ways to be wrong it takes. Another one for every node and every question, so that a crawler
    /// that asks each node once meets them all.
    variant: u64,
    /// Nobody may use this answer. The nodes and peers in it are decoys.
    unusable: bool,
    /// None for the endless ones, which are nobody.
    node: Option<u32>,
    rng: Rng,
}

impl Me<'_> {
    fn answer(mut self, q: &Query, store: &[u32], at: Duration) -> Vec<Reply> {
        let target = match q.what {
            Question::FindNode(t) | Question::SampleInfohashes(t) => t.0,
            Question::GetPeers(h) => h.0,
            _ => return self.unknown(&q.tx),
        };
        let id = match self.node {
            _ if self.kind == NodeKind::LyingId => self.close_to(&target, 19),
            Some(n) => self.map.id(n),
            None => self.map.draw(For::Id, addr_number(self.to), 1).bytes(),
        };
        let mut r = BTreeMap::new();
        let mut put = |key: &'static [u8], value| r.insert(Cow::Borrowed(key), value);
        put(b"id", bytes(id));
        put(b"nodes", bytes(self.nodes(&target)));
        match q.what {
            Question::SampleInfohashes(_) if self.kind == NodeKind::NoSamples => {
                // An old libtorrent takes a question with a target for `find_node`
                if self.program != Program::Libtorrent {
                    return self.unknown(&q.tx);
                }
            }
            Question::SampleInfohashes(_) => {
                let (samples, held) = match self.kind.samples() {
                    true => (self.samples(store, at), store.len() as i64),
                    false => (self.invented(&id), 1_000_000),
                };
                put(b"samples", bytes(samples));
                put(b"num", Out::Int(held));
                if let Some(interval) = self.interval() {
                    put(b"interval", Out::Int(interval));
                }
            }
            Question::GetPeers(hash) => {
                put(b"token", bytes(self.rng.bytes::<4>()));
                let (peers, blooms) = match self.kind.truthful() {
                    true => self.peers(&hash, store),
                    false => (self.no_peers(), Some([[0xff; 256]; 2])),
                };
                let filters = q.scrape && self.program == Program::Libtorrent;
                if !filters && !peers.is_empty() {
                    let peers = peers.into_iter().map(|p| bytes(compact(p)));
                    put(b"values", Out::List(peers.collect()));
                }
                if let Some([seeds, others]) = blooms.filter(|_| filters) {
                    put(b"BFsd", bytes(seeds));
                    put(b"BFpe", bytes(others));
                }
            }
            _ => {}
        }
        let tx = match self.kind {
            // One of our length and one of another
            NodeKind::WrongTx if self.variant.is_multiple_of(2) => {
                q.tx.iter().map(|b| b ^ 0x55).collect()
            }
            NodeKind::WrongTx => b"tx".to_vec(),
            _ => q.tx.clone(),
        };
        let mut packet = BTreeMap::from([
            (
                Cow::Borrowed(&b"ip"[..]),
                bytes(compact(self.map.c.seen_as)),
            ),
            (Cow::Borrowed(b"r"), Out::Dict(r)),
            (Cow::Borrowed(b"t"), bytes(tx)),
            (Cow::Borrowed(b"y"), Out::bytes(b"r")),
        ]);
        if let Some(v) = self.program.v() {
            packet.insert(Cow::Borrowed(b"v"), bytes(v));
        }
        let mut data = Out::Dict(packet.clone()).encode();
        if self.kind == NodeKind::Giant {
            // Half fit in what Sift accepts, and are whole
            let size = match self.unusable {
                true => MAX_DATAGRAM as u64 + 10 + self.rng.below(58_000),
                false => 1510 + self.rng.below(MAX_DATAGRAM as u64 - 1509),
            };
            // `1:x`, a length of up to four or five digits, and a colon
            let more = 8 + u64::from(size > 10_000);
            let padding = vec![b'x'; (size - more) as usize - data.len()];
            packet.insert(Cow::Borrowed(b"x"), bytes(padding));
            data = Out::Dict(packet).encode();
        }
        if self.kind == NodeKind::Malformed {
            data = self.broken(data, &q.tx);
        }
        let mut from = self.to;
        if self.kind == NodeKind::WrongSource {
            match self.variant % 2 {
                0 => from.set_port(from.port() ^ 1),
                _ => from.set_ip(Ipv4Addr::from_bits(from.ip().to_bits() ^ 1)),
            }
        }
        let after = match self.kind {
            NodeKind::Slow => 300 + self.rng.below(3700),
            _ => self.rng.below(50),
        };
        let after = Duration::from_millis(after);
        let mut replies = vec![Reply { from, data, after }];
        // Who does not say it is read-only is taken for a node, and asked in return
        if self.kind == NodeKind::Curious || !q.ro {
            let data = self.question(&id, &target);
            replies.push(Reply { from, data, after });
        }
        replies
    }

    /// What a question gets that the program does not know.
    fn unknown(&mut self, tx: &[u8]) -> Vec<Reply> {
        match self.program {
            Program::Jech => Vec::new(),
            _ => self.error(tx, 204, "Method Unknown"),
        }
    }

    fn error(&mut self, tx: &[u8], code: i64, text: &'static str) -> Vec<Reply> {
        let packet = Out::dict([
            (
                &b"e"[..],
                Out::List(vec![Out::Int(code), Out::bytes(text.as_bytes())]),
            ),
            (b"ip", bytes(compact(self.map.c.seen_as))),
            (b"t", bytes(tx)),
            (b"y", Out::bytes(b"e")),
        ]);
        vec![Reply {
            from: self.to,
            data: packet.encode(),
            after: Duration::from_millis(self.rng.below(50)),
        }]
    }

    /// Something a stranger asks.
    fn question(&self, id: &Key, target: &Key) -> Vec<u8> {
        let mut args = BTreeMap::from([(Cow::Borrowed(&b"id"[..]), Out::bytes(id))]);
        let name = match self.variant % 3 {
            0 => &b"ping"[..],
            n => {
                args.insert(Cow::Borrowed(b"info_hash"), Out::bytes(target));
                match n {
                    1 => &b"get_peers"[..],
                    _ => {
                        args.insert(Cow::Borrowed(b"port"), Out::Int(6881));
                        args.insert(Cow::Borrowed(b"token"), Out::bytes(b"none"));
                        b"announce_peer"
                    }
                }
            }
        };
        Out::dict([
            (&b"a"[..], Out::Dict(args)),
            (b"q", Out::bytes(name)),
            (b"t", Out::bytes(b"ab")),
            (b"y", Out::bytes(b"q")),
        ])
        .encode()
    }

    /// `key` up to the byte at `same`, and then something else.
    fn close_to(&mut self, key: &Key, same: usize) -> Key {
        let mut out: Key = self.rng.bytes();
        out[..same].copy_from_slice(&key[..same]);
        out
    }

    fn nodes(&mut self, target: &Key) -> Vec<u8> {
        let map = self.map;
        let mut nodes: Vec<(Key, SocketAddrV4)> = match self.node {
            _ if self.unusable => (0..K)
                .map(|_| (self.close_to(target, 6), self.decoy()))
                .collect(),
            Some(_) if self.kind == NodeKind::Sybil => {
                let first = map.c.nodes;
                let all = u64::from(map.ids.len() as u32 - first);
                let any = (0..K).map(|_| first + self.rng.below(all) as u32);
                any.map(|n| (map.id(n), map.node_addr(n))).collect()
            }
            Some(n) if self.kind != NodeKind::Endless => {
                let near = map.table(n, target).into_iter();
                near.map(|n| (map.id(n), map.node_addr(n))).collect()
            }
            _ => (0..K)
                .map(|_| {
                    let ip = 45 << 24 | self.rng.below(1 << 24) as u32;
                    let port = 1024 + self.rng.below(60_000) as u16;
                    (self.close_to(target, 6), SocketAddrV4::new(ip.into(), port))
                })
                .collect(),
        };
        if self.kind == NodeKind::PrivateNodes {
            for (_, addr) in nodes.iter_mut().step_by(2) {
                *addr = self.refused();
            }
        }
        let entry = |(id, addr): &(Key, SocketAddrV4)| [&id[..], &compact(*addr)].concat();
        nodes.iter().flat_map(entry).collect()
    }

    fn decoy(&mut self) -> SocketAddrV4 {
        let ip = u32::from(DECOYS) << 24 | self.rng.below(1 << 24) as u32;
        SocketAddrV4::new(ip.into(), 6881)
    }

    fn refused(&mut self) -> SocketAddrV4 {
        let (ip, port) = REFUSED[self.rng.below(REFUSED.len() as u64) as usize];
        SocketAddrV4::new(ip.into(), port)
    }

    /// The same ones until the interval is over, in another order each time it is.
    fn samples(&mut self, store: &[u32], at: Duration) -> Vec<u8> {
        let round = match self.kind {
            NodeKind::Changing => self.number,
            _ => at.as_secs() / self.map.c.interval.as_secs(),
        };
        let mut rng = self.map.draw(For::Samples, addr_number(self.to), round);
        let some = choose(store, self.map.c.samples, &mut rng);
        let hashes = some.iter().map(|p| self.map.hashes[*p as usize].0);
        hashes.flatten().collect()
    }

    /// Hashes that nobody has. An inventor puts them where a node would hold them; the others do not bother (H11).
    fn invented(&mut self, id: &Key) -> Vec<u8> {
        let same = if self.kind == NodeKind::Invents { 2 } else { 0 };
        let all = (0..self.map.c.samples).flat_map(|_| self.close_to(id, same));
        all.collect()
    }

    fn interval(&mut self) -> Option<i64> {
        if self.kind == NodeKind::LyingInterval {
            return [Some(0), Some(-1), Some(i64::MAX), None][self.rng.below(4) as usize];
        }
        Some(self.map.c.interval.as_secs() as i64)
    }

    /// Some of the peers this node was told of, and filters that count all of them.
    fn peers(
        &mut self,
        hash: &InfoHash,
        store: &[u32],
    ) -> (Vec<SocketAddrV4>, Option<[[u8; 256]; 2]>) {
        let map = self.map;
        let held = map
            .place(hash)
            .filter(|p| store.binary_search(&(*p as u32)).is_ok());
        let (Some(place), Some(node)) = (held, self.node) else {
            return (Vec::new(), None);
        };
        let torrent = map.hashes[place].1 / 2;
        let mut hosts = map.swarm(torrent);
        hosts.retain(|h| map.told(node, torrent, *h));
        if hosts.is_empty() {
            return (Vec::new(), None);
        }
        let mut blooms = [[0; 256]; 2];
        for h in &hosts {
            let is_seed = map.draw(For::Seeds, torrent.into(), (*h).into()).below(3) > 0;
            // Who has no dict is no seed
            let is_seed = is_seed && map.peer_kind(*h) != Some(PeerKind::NoMetadata);
            let ip = map.host_addr(*h).ip().octets();
            count_in(&mut blooms[usize::from(!is_seed)], &ip);
        }
        let mut peers: Vec<_> = choose(&hosts, VALUES, &mut self.rng)
            .into_iter()
            .map(|h| map.host_addr(h))
            .collect();
        if self.kind == NodeKind::PrivateNodes {
            let more: Vec<_> = peers.iter().map(|_| self.refused()).collect();
            peers.extend(more);
            peers.truncate(VALUES);
        }
        (peers, Some(blooms))
    }

    /// Addresses where nobody is, and some where Sift must not go.
    fn no_peers(&mut self) -> Vec<SocketAddrV4> {
        (0..K)
            .map(|n| match n % 4 {
                0 => self.refused(),
                _ if self.unusable => self.decoy(),
                _ => {
                    let ip = 90 << 24 | self.rng.below(1 << 24) as u32;
                    SocketAddrV4::new(ip.into(), 6881)
                }
            })
            .collect()
    }

    /// Something in place of the answer `whole`.
    fn broken(&mut self, mut whole: Vec<u8>, tx: &[u8]) -> Vec<u8> {
        let response = |r: Out| {
            let t = (&b"t"[..], bytes(tx));
            Out::dict([(b"r", r), t, (b"y", Out::bytes(b"r"))]).encode()
        };
        let id = (&b"id"[..], bytes([7; 20]));
        match self.variant % 8 {
            0 => {
                whole.truncate(whole.len() / 2);
                whole
            }
            1 => response(Out::dict([id, (b"samples", bytes([1; 41]))])),
            2 => response(Out::dict([(b"samples", bytes([2; 40]))])),
            3 => response(Out::dict([(b"id", bytes([3; 19]))])),
            4 => response(Out::List(vec![id.1])),
            5 => vec![b'l'; 1900],
            6 => Vec::new(),
            _ => self.rng.bytes::<300>().to_vec(),
        }
    }
}

/// Up to `most` of them, chosen anew by every generator.
fn choose(from: &[u32], most: usize, rng: &mut Rng) -> Vec<u32> {
    let mut all = from.to_vec();
    let n = most.min(all.len());
    for i in 0..n {
        let other = i + rng.below((all.len() - i) as u64) as usize;
        all.swap(i, other);
    }
    all.truncate(n);
    all
}

impl Map {
    pub(super) fn program(&self, node: u32) -> Program {
        let n = self.draw(For::Program, node.into(), 0).below(12);
        match self.kind(node) {
            // A third each: nodes, an error, silence
            NodeKind::NoSamples if n < 4 => Program::Libtorrent,
            NodeKind::NoSamples if n < 8 => Program::Jech,
            NodeKind::NoSamples => Program::Unnamed,
            // The one of the two that knows BEP 51
            _ if n < 9 => Program::Libtorrent,
            _ => Program::Unnamed,
        }
    }

    /// The [`K`] nearest to `target` in the routing table of `node`, the nearest first. The table has a bucket for each
    /// number of leading bits a node can share with its owner, and at most [`K`] nodes in each, always the same ones.
    /// So a node knows its own neighbourhood and a few of everywhere else, and a lookup takes as many steps as it does
    /// in a real DHT.
    pub(super) fn table(&self, node: u32, target: &Key) -> Vec<u32> {
        let id = self.id(node);
        let at = shared(&id, target).min(159);
        let mut found = Vec::new();
        let add =
            |bits: u32, found: &mut Vec<(Key, u32)>| found.extend(self.bucket(node, &id, bits));
        // The target's own bucket; if that is not enough, all that share more with the owner are equally far to within
        // a bit; after them the others, from near to far
        add(at, &mut found);
        if found.len() < K {
            let mut bits = at + 1;
            while bits < 160 && under(&self.ids, &id, bits).len() > 1 {
                add(bits, &mut found);
                bits += 1;
            }
        }
        for bits in (0..at).rev() {
            if found.len() >= K {
                break;
            }
            add(bits, &mut found);
        }
        let distance = |key: &Key| -> Key { std::array::from_fn(|n| key[n] ^ target[n]) };
        found.sort_unstable_by_key(|(key, _)| distance(key));
        found.truncate(K);
        found.into_iter().map(|(_, n)| n).collect()
    }

    pub(super) fn bucket(&self, node: u32, id: &Key, bits: u32) -> Vec<(Key, u32)> {
        let all = &self.ids[under(&self.ids, &flipped(id, bits), bits + 1)];
        if all.len() <= K {
            return all.to_vec();
        }
        let mut rng = self.draw(For::Table, node.into(), bits.into());
        let mut some: Vec<_> = (0..K)
            .map(|_| all[rng.below(all.len() as u64) as usize])
            .collect();
        some.sort_unstable();
        some.dedup();
        some
    }
}
