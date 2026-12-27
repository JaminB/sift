use super::{node::Program, *};
use crate::{
    sim::{Link, Sent, Sim, What, emission::Rule, run, until},
    transport::Transport,
};
use sift_wire::{
    addr::{Contact, Filter},
    krpc::{self, Message, Query, Response, Tx},
    peer::{Fault, Fetch, HashKind, PeerId, Step},
};
use std::collections::BTreeSet;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{sleep, timeout},
};

const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);
/// Drawn once. Sift draws one for each run.
const OWN: NodeId = NodeId([
    0x5c, 0xe1, 0x07, 0x9a, 0x33, 0xd8, 0x4f, 0xb2, 0x16, 0x8d, 0xf4, 0x60, 0x2b, 0xc9, 0x7e, 0xa5,
    0x11, 0x98, 0xda, 0x43,
]);
const LIMIT: u32 = 4 << 20;

fn filter() -> Filter {
    Filter::new(vec![])
}

fn contact(a: SocketAddrV4) -> Contact {
    filter().allow(a).unwrap()
}

/// A simulator for tests that know hashes and peers from the world, and ask with fixed ids. Each message must still
/// have its form.
fn sim(dht: &Dht) -> Sim {
    linked(dht, Link::default())
}

fn linked(dht: &Dht, link: Link) -> Sim {
    const KNOWN: &[Rule] = &[
        Rule::Unheard,
        Rule::NotTheSampler,
        Rule::Budget,
        Rule::Stranger,
        Rule::HashAsTarget,
        Rule::Target,
        Rule::Transaction,
        Rule::PeerId,
    ];
    let sim = Sim::new(1, link, dht.clone());
    sim.waive(KNOWN);
    sim
}

/// A simulator for the plain crawler. It asks every node there is, and aims at nodes' own ids: few, the same again,
/// and a hostile node can give one as a hash too. Sift aims anywhere.
fn crawled(dht: &Dht) -> Sim {
    const CARELESS: &[Rule] = &[Rule::Budget, Rule::HashAsTarget, Rule::Target];
    let sim = Sim::new(1, Link::default(), dht.clone());
    sim.waive(CARELESS);
    sim
}

/// A simulator for questions Sift would never ask.
fn free(dht: &Dht) -> Sim {
    let sim = Sim::new(1, Link::default(), dht.clone());
    sim.waive(Rule::ALL);
    sim
}

/// Numbers for one moment and one address, the same in each run.
fn drawn(sim: &Sim, to: SocketAddrV4) -> Rng {
    let place = u64::from(to.ip().to_bits()) << 16 | u64::from(to.port());
    Rng::new(Rng::new(place).number() ^ sim.now().as_nanos() as u64)
}

/// A world with nodes and peers of one kind.
fn only(node: NodeKind, peer: PeerKind) -> Config {
    Config {
        nodes: 200,
        node_mix: vec![(node, 1)],
        peers: 100,
        both: 50,
        peer_mix: vec![(peer, 1)],
        both_mix: vec![(peer, 1)],
        torrents: 300,
        ..Config::default()
    }
}

/// The question for the filters of BEP 33, which Sift does not ask.
fn scrape(hash: InfoHash) -> Vec<u8> {
    let rest = b"6:scrapei1ee1:q9:get_peers2:roi1e1:t4:aaaa1:y1:qe";
    [
        b"d1:ad2:id20:",
        &OWN.0[..],
        b"9:info_hash20:",
        &hash.0,
        rest,
    ]
    .concat()
}

/// Sends every question at once and gives the answers that came in time from the address asked, with the transaction id
/// it was asked with. No address twice in one call.
async fn ask(sim: &Sim, questions: &[(Contact, Query)]) -> Vec<(usize, Response)> {
    let start = sim.now();
    let mut asked = BTreeMap::new();
    for (n, (to, q)) in questions.iter().enumerate() {
        let tx = Tx(drawn(sim, to.addr()).bytes());
        asked.insert((to.addr(), tx.0), n);
        sim.send(*to, &q.encode(&OWN, tx)).unwrap();
    }
    let mut answers = Vec::new();
    while let Some(left) = (start + 2 * SEC).checked_sub(sim.now())
        && let Ok((from, data)) = timeout(left, sim.recv()).await
    {
        let Ok(Message::Response(tx, r)) = krpc::parse(&data, &filter()).message else {
            continue;
        };
        if let Some(n) = asked.get(&(from, tx.0)) {
            answers.push((*n, r));
        }
    }
    answers
}

/// One packet's answers, unread.
async fn raw(sim: &Sim, to: SocketAddrV4, packet: &[u8]) -> Vec<(SocketAddrV4, Vec<u8>)> {
    sim.send(contact(to), packet).unwrap();
    let mut all = Vec::new();
    while let Ok(answer) = timeout(5 * SEC, sim.recv()).await {
        all.push(answer);
    }
    all
}

async fn fetch(sim: &Sim, to: SocketAddrV4, want: InfoHash) -> Result<Vec<u8>, Option<Fault>> {
    let whole = timeout(19 * SEC, async {
        // Two fetches from one peer may start at the same moment
        let salt = u64::from_le_bytes(*want.0.first_chunk().unwrap());
        let own = &PeerId(Rng::new(drawn(sim, to).number() ^ salt).bytes());
        let connect = timeout(4 * SEC, sim.connect(contact(to))).await;
        let mut s = connect.map_err(|_| None)?.map_err(|_| None)?;
        let (mut fetch, hello) = Fetch::new(want, own, LIMIT);
        s.write_all(&hello).await.map_err(|_| None)?;
        let mut buf = vec![0; 1 << 16];
        loop {
            let n = s.read(&mut buf).await.map_err(|_| None)?;
            if n == 0 {
                return Err(None);
            }
            match fetch.receive(&buf[..n]).map_err(Some)? {
                Step::Ask(requests) => s.write_all(&requests).await.map_err(|_| None)?,
                Step::Done(dict) => return Ok(dict.bytes().to_vec()),
                _ => {}
            }
        }
    });
    whole.await.unwrap_or(Err(None))
}

/// What a plain crawler found.
#[derive(Debug, Default, PartialEq)]
struct Found {
    nodes: BTreeSet<SocketAddrV4>,
    hashes: BTreeSet<InfoHash>,
    /// Those with a dict from a peer that a sampling node named, and those that took more nodes.
    dicts: BTreeSet<InfoHash>,
    late: BTreeSet<InfoHash>,
    /// Hashes that nobody has.
    invented: usize,
}

/// Asks every node it hears of for samples, `rounds` times in all, and then who sampled a hash for its peers. It knows
/// one thing it should not: where the endless nodes are, or it would never end.
async fn crawl(sim: &Sim, dht: &Dht, rounds: u32, fetches: bool) -> Found {
    let mut found = Found::default();
    let mut ids: BTreeMap<SocketAddrV4, NodeId> = BTreeMap::new();
    let mut new: Vec<SocketAddrV4> = dht.bootstrap(3);
    let mut heard: BTreeMap<InfoHash, BTreeSet<SocketAddrV4>> = BTreeMap::new();
    assert!(
        new.iter()
            .all(|n| dht.node_kind(*n) == Some(NodeKind::Honest))
    );
    let mut from = new.clone();
    let mut rng = Rng::new(11);
    for round in 0..rounds {
        until(sim, dht.map.c.interval * round).await;
        while !new.is_empty() {
            let mut ask_for = |a: &SocketAddrV4| {
                // Anywhere, to see much; then a node's own neighbourhood, which nobody else knows as well
                let target = match ids.get(a) {
                    Some(id) if round % 2 == 1 => *id,
                    _ => NodeId(rng.bytes()),
                };
                (contact(*a), Query::SampleInfohashes { target })
            };
            let questions: Vec<_> = new.iter().map(&mut ask_for).collect();
            let mut next = BTreeMap::new();
            for (n, r) in ask(sim, &questions).await {
                found.nodes.insert(new[n]);
                for hash in r.samples.into_iter().flat_map(|s| s.hashes) {
                    heard.entry(hash).or_default().insert(new[n]);
                }
                for node in r.nodes {
                    let at = node.contact.addr();
                    if at.ip().octets()[0] != 45 && !ids.contains_key(&at) {
                        next.insert(at, node.id);
                    }
                }
            }
            new = next.keys().copied().collect();
            ids.extend(next);
            from.extend(new.iter().copied());
        }
        new = from.clone();
    }
    found.invented = heard.keys().filter(|h| !dht.knows(h)).count();
    heard.retain(|h, _| dht.knows(h));
    found.hashes = heard.keys().copied().collect();
    if !fetches {
        return found;
    }
    found.dicts = resolve(sim, heard.clone()).await;
    // For the rest, all nodes it heard of: a holder without BEP 51 may know a peer the others do not. Then the slow
    // ones again, whose answer may have come too late
    heard.retain(|h, _| !found.dicts.contains(h));
    for pass in 0..8 {
        let mut nodes: BTreeSet<_> = from.iter().copied().collect();
        nodes.retain(|n| pass == 0 || dht.node_kind(*n) == Some(NodeKind::Slow));
        heard.retain(|h, _| !found.late.contains(h));
        heard.values_mut().for_each(|n| *n = nodes.clone());
        found.late.extend(resolve(sim, heard.clone()).await);
    }
    found
}

/// Asks each node about the hashes it is listed under, one at a time, and fetches from the peers it names.
async fn resolve(
    sim: &Sim,
    mut heard: BTreeMap<InfoHash, BTreeSet<SocketAddrV4>>,
) -> BTreeSet<InfoHash> {
    let mut peers: BTreeMap<InfoHash, BTreeSet<SocketAddrV4>> = BTreeMap::new();
    while !heard.is_empty() {
        let mut busy = BTreeSet::new();
        let mut questions = Vec::new();
        for (hash, nodes) in &mut heard {
            if let Some(at) = nodes.iter().copied().find(|a| !busy.contains(a)) {
                nodes.remove(&at);
                busy.insert(at);
                questions.push((contact(at), Query::GetPeers { info_hash: *hash }));
            }
        }
        heard.retain(|_, nodes| !nodes.is_empty());
        for (n, r) in ask(sim, &questions).await {
            let Query::GetPeers { info_hash } = questions[n].1 else {
                unreachable!()
            };
            let all = peers.entry(info_hash).or_default();
            all.extend(r.peers.iter().map(|p| p.addr()));
        }
    }
    let fetches: Vec<_> = peers
        .into_iter()
        .map(|(hash, peers)| {
            let sim = sim.clone();
            tokio::spawn(async move {
                for p in peers {
                    if fetch(&sim, p, hash).await.is_ok() {
                        return Some(hash);
                    }
                }
                None
            })
        })
        .collect();
    let mut dicts = BTreeSet::new();
    for f in fetches {
        dicts.extend(f.await.unwrap());
    }
    dicts
}

fn small() -> Config {
    Config {
        nodes: 400,
        sybil_nets: 1,
        peers: 300,
        both: 100,
        torrents: 500,
        interval: 60 * SEC,
        ..Config::default()
    }
}

#[test]
fn a_patient_crawler_finds_exactly_what_the_world_says_there_is() {
    let dht = Dht::new(Config {
        nodes: 250,
        torrents: 150,
        ..small()
    });
    let truth = dht.truth(LIMIT);
    let found = run(async { crawl(&crawled(&dht), &dht, 40, true).await });
    let set = |h: &[InfoHash]| h.iter().copied().collect::<BTreeSet<_>>();
    assert!(found.hashes == set(&truth.findable));
    let all: BTreeSet<_> = found.dicts.union(&found.late).copied().collect();
    assert!(all == set(&truth.fetchable));
    let (got, there) = (found.dicts.len(), all.len());
    assert!(got * 100 >= there * 90, "{got} of {there}");
    assert!(there > 40 && there < truth.findable.len(), "{there}");
    assert!(!found.nodes.iter().any(|n| dht.is_decoy(*n)));
    assert!(!dht.asked().iter().any(|a| dht.is_decoy(a.to)));
    assert!(found.invented > 300, "{}", found.invented);
    // Every node that can be used was found, however far from the start
    let usable = (0..250).filter(|n| dht.map.kind(*n).truthful());
    let usable: BTreeSet<_> = usable
        // An error is an answer, but gives no nodes
        .filter(|n| dht.map.kind(*n) != NodeKind::NoSamples)
        .map(|n| dht.map.node_addr(n))
        .collect();
    assert_eq!(usable.len(), truth.sampling);
    assert!(usable.is_subset(&found.nodes));
}

/// A run over 10,000 nodes, as the issue asks: everything sent and everything found.
fn big(seed: u64) -> (Vec<Sent>, Found, Vec<Asked>) {
    let dht = Dht::new(Config {
        seed,
        nodes: 10_000,
        sybil_nets: 1,
        peers: 10_000,
        both: 5_000,
        torrents: 20_000,
        ..Config::default()
    });
    run(async {
        let sim = crawled(&dht);
        let found = crawl(&sim, &dht, 1, false).await;
        (sim.sent(), found, dht.asked())
    })
}

#[test]
fn ten_thousand_nodes_and_one_seed_give_one_run() {
    let (one, other) = (big(3), big(3));
    assert!(one == other);
    assert!(one.0 != big(4).0);
    let (sent, found, asked) = one;
    assert_eq!(sent.len(), asked.len(), "nothing was lost on the way");
    assert!(found.nodes.len() > 6000, "{}", found.nodes.len());
    assert!(found.hashes.len() > 15_000, "{}", found.hashes.len());
}

#[test]
fn a_run_with_fetches_repeats_too() {
    let once = || {
        let dht = Dht::new(Config {
            nodes: 150,
            torrents: 60,
            ..small()
        });
        run(async {
            let sim = crawled(&dht);
            let found = crawl(&sim, &dht, 2, true).await;
            (sim.sent(), found, dht.dials())
        })
    };
    let (one, other) = (once(), once());
    assert!(one == other);
    // Of all addresses it was given, some are nobody's
    assert!(one.2.iter().any(|d| d.kind.is_none() || d.ended.is_some()));
}

/// Slow and sure: every distance is computed.
fn nearest_of_all(list: &[(Key, u32)], key: &Key, k: usize) -> Vec<u32> {
    let distance = |id: &Key| -> Key { std::array::from_fn(|n| id[n] ^ key[n]) };
    let mut all = list.to_vec();
    all.sort_by_key(|(id, _)| distance(id));
    all.truncate(k);
    all.into_iter().map(|(_, n)| n).collect()
}

#[test]
fn a_hash_lives_on_the_eight_nearest_nodes_that_listen() {
    for nodes in [3, 9, 60, 250] {
        let dht = Dht::new(Config {
            nodes,
            peers: 10,
            both: 0,
            ..small()
        });
        let m = &dht.map;
        let mut held: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (place, (key, _)) in m.hashes.iter().enumerate() {
            let holders = nearest_of_all(&m.stores, key, K);
            assert_eq!(m.nearest(&m.stores, key, K), holders);
            for h in holders {
                assert_ne!(m.kind(h), NodeKind::Silent);
                held.entry(h).or_default().push(place as u32);
            }
        }
        for (_, n) in &m.stores {
            assert_eq!(m.store(*n), held.remove(n).unwrap_or_default());
        }
    }
}

#[test]
fn a_table_gives_the_nearest_it_has() {
    let dht = Dht::new(small());
    let m = &dht.map;
    for n in 0..60 {
        let id = m.id(n);
        let mut table: Vec<_> = (0..160).flat_map(|b| m.bucket(n, &id, b)).collect();
        assert!(!table.iter().any(|t| t.1 == n), "not itself");
        table.sort_unstable();
        // Of 650 nodes it knows a few dozen
        assert!((20..90).contains(&table.len()), "{}", table.len());
        for target in [id, m.id(n + 1), m.draw(For::Dial, 0, n.into()).bytes()] {
            assert_eq!(m.table(n, &target), nearest_of_all(&table, &target, K));
        }
    }
}

#[test]
fn every_address_leads_back_to_who_has_it() {
    let dht = Dht::new(small());
    let m = &dht.map;
    let mut seen = BTreeSet::new();
    let mut ips = BTreeSet::new();
    for h in 0..600 {
        let at = m.host_addr(h);
        assert!(matches!(m.who(at), Some(Who::Host(n)) if n == h));
        assert!(filter().allow(at).is_some());
        assert_eq!(dht.node_kind(at).is_some(), h < 400);
        assert_eq!(dht.peer_kind(at).is_some(), h >= 300);
        seen.insert(at);
        ips.insert(*at.ip());
    }
    assert_eq!((seen.len(), ips.len()), (600, 600 - 600 / 16));
    for s in 400..650 {
        let at = m.node_addr(s);
        assert!(matches!(m.who(at), Some(Who::Sybil(n)) if n == s));
        assert_eq!(at.ip().octets()[..3], [185, 77, 0]);
        assert_eq!(dht.peer_kind(at), None);
    }
    let none = [
        "185.77.0.0:6881",
        "185.77.0.251:6881",
        "185.77.1.1:6881",
        "185.77.0.1:1",
        "90.1.1.1:6881",
    ];
    for at in none {
        assert_eq!(dht.node_kind(at.parse().unwrap()), None, "{at}");
    }
    assert_eq!(
        dht.node_kind("45.1.2.3:4".parse().unwrap()),
        Some(NodeKind::Endless)
    );
}

#[test]
fn the_mix_is_as_configured() {
    let dht = Dht::new(Config {
        nodes: 5000,
        peers: 20_000,
        ..Config::default()
    });
    let truth = dht.truth(LIMIT);
    let share = |n: usize, of: usize| n * 1000 / of;
    // 780 and 630 of 1,000 by the default mix; 100 of 1,000 peers
    assert!((760..800).contains(&share(truth.truthful, truth.nodes)));
    assert!((610..650).contains(&share(truth.sampling, truth.nodes)));
    assert!((90..110).contains(&share(truth.serving, truth.peers)));
    let gone = |k: &PeerKind| matches!(k, PeerKind::Dead | PeerKind::Refuses);
    let hosts = 4500..24_500;
    let never = hosts.filter_map(|h| dht.map.peer_kind(h)).filter(gone);
    assert!((815..845).contains(&share(never.count(), 20_000)));
}

#[test]
fn a_filter_is_filled_as_bep_33_says() {
    let mut bloom = [0; 256];
    (0..=255).for_each(|n| node::count_in(&mut bloom, &[192, 0, 2, n]));
    for n in 0..=0x3e7u16 {
        let mut ip = [0; 16];
        ip[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ip[14..].copy_from_slice(&n.to_be_bytes());
        node::count_in(&mut bloom, &ip);
    }
    let hex: String = bloom.iter().map(|b| format!("{b:02X}")).collect();
    // The ends of the test vector in the BEP, and the number of bits its estimate of 1224.9308 follows from
    assert!(hex.starts_with("F6C3F5EAA07FFD91BDE89F777F26FB2BFF37BDB8FB2BBAA2FD3DDDE7BACFFF75"));
    assert!(hex.ends_with("FD9F6AEFFEEE76B6FD8F72EF"));
    let zeros: u32 = bloom.iter().map(|b| b.count_zeros()).sum();
    let estimate = (f64::from(zeros) / 2048.0).ln() / (2.0 * (1.0f64 - 1.0 / 2048.0).ln());
    assert!((estimate - 1224.9308).abs() < 0.001, "{estimate}");
}

/// A node and a hash it holds that has peers.
fn holder(dht: &Dht) -> (SocketAddrV4, InfoHash) {
    let m = &dht.map;
    let has_peers = |(key, tag): &&(Key, u32)| {
        let holder = m.nearest(&m.stores, key, 1)[0];
        m.swarm(tag / 2).iter().any(|h| m.told(holder, tag / 2, *h))
    };
    let (key, _) = m.hashes.iter().find(has_peers).unwrap();
    (m.node_addr(m.nearest(&m.stores, key, 1)[0]), InfoHash(*key))
}

#[test]
fn an_honest_node_answers_by_the_book() {
    let c = Config {
        interval: 100 * SEC,
        ..only(NodeKind::Honest, PeerKind::Plain)
    };
    let dht = Dht::new(c);
    let (at, hash) = holder(&dht);
    run(async {
        let sim = sim(&dht);
        let target = NodeId([3; 20]);
        let samples = async || {
            let q = Query::SampleInfohashes { target };
            let (_, r) = ask(&sim, &[(contact(at), q)]).await.pop().unwrap();
            r
        };
        let (one, two) = (samples().await, samples().await);
        let held = dht.map.store(0).len();
        assert_eq!((one.interval, one.nodes.len()), (100, 8));
        assert_eq!(one.samples, two.samples, "the same for an interval");
        until(&sim, 101 * SEC).await;
        let three = samples().await.samples.unwrap();
        let one = one.samples.unwrap();
        assert_ne!(one.hashes, three.hashes);
        assert_eq!(three.total, one.total);
        assert!(
            one.hashes.len() <= 20 && one.hashes.iter().all(|h| dht.knows(h)),
            "{held}"
        );

        let q = Query::GetPeers { info_hash: hash };
        let (_, r) = ask(&sim, &[(contact(at), q)]).await.pop().unwrap();
        let swarm = dht.swarm(&hash);
        assert!(!r.peers.is_empty());
        assert!(r.peers.iter().all(|p| swarm.contains(&p.addr())));
        // The nodes of an answer come nearest first, and it says how it sees Sift
        let q = Query::FindNode { target }.encode(&OWN, Tx([1; 4]));
        let answers = raw(&sim, at, &q).await;
        assert_eq!(answers.len(), 1);
        let packet = krpc::parse(&answers[0].1, &filter());
        assert_eq!(packet.seen_as.unwrap().0, *Config::default().seen_as.ip());
        let Ok(Message::Response(_, r)) = packet.message else {
            panic!("no answer")
        };
        let distance = |n: &NodeId| -> Key { std::array::from_fn(|i| n.0[i] ^ 3) };
        assert!(r.nodes.is_sorted_by_key(|n| distance(&n.id)));

        // A hash it does not hold: nodes and no peers
        let q = Query::GetPeers {
            info_hash: InfoHash([1; 20]),
        };
        let (_, r) = ask(&sim, &[(contact(at), q)]).await.pop().unwrap();
        assert!(r.peers.is_empty() && r.nodes.len() == 8);
    });
}

/// The nodes that hold a hash and were told of a peer, with their answers to the question with `scrape` and without.
fn both_ways(dht: &Dht) -> Vec<(u32, InfoHash, Vec<u8>, Vec<u8>)> {
    let m = &dht.map;
    run(async {
        let sim = free(dht);
        let mut all = Vec::new();
        for n in 0..m.c.nodes.min(40) {
            let told = |p: &&u32| {
                let torrent = m.hashes[**p as usize].1 / 2;
                m.swarm(torrent).iter().any(|h| m.told(n, torrent, *h))
            };
            let store = m.store(n);
            let Some(place) = store.iter().find(told) else {
                continue;
            };
            let hash = InfoHash(m.hashes[*place as usize].0);
            let at = m.node_addr(n);
            let with = raw(&sim, at, &scrape(hash)).await.remove(0).1;
            let q = Query::GetPeers { info_hash: hash }.encode(&OWN, Tx([1; 4]));
            let without = raw(&sim, at, &q).await.remove(0).1;
            all.push((n, hash, with, without));
        }
        all
    })
}

fn has(data: &[u8], key: &[u8]) -> bool {
    data.windows(key.len()).any(|w| w == key)
}

/// One of the filters of BEP 33 in an answer. Sift does not read them.
fn bloom(data: &[u8], key: &[u8; 4]) -> Option<[u8; 256]> {
    let head = [b"4:", &key[..], b"256:"].concat();
    let from = data.windows(head.len()).position(|w| w == head)?;
    data[from + head.len()..].first_chunk().copied()
}

/// As the sources of libtorrent and jech/dht have it.
#[test]
fn scrape_gives_filters_or_peers_and_never_both() {
    for kind in [NodeKind::Honest, NodeKind::NoSamples] {
        let dht = Dht::new(only(kind, PeerKind::Plain));
        let mut seen = BTreeSet::new();
        for (n, _, with, without) in both_ways(&dht) {
            let program = dht.map.program(n);
            let filters = program == Program::Libtorrent;
            assert_eq!(has(&with, b"4:BFsd256:"), filters, "{program:?}");
            assert_eq!(has(&with, b"4:BFpe256:"), filters);
            assert_eq!(has(&with, b"6:valuesl"), !filters);
            assert!(has(&without, b"6:valuesl") && !has(&without, b"4:BF"));
            let v = [&b"1:v4:LT"[..], b"1:v4:TR", b"1:v4:"].map(|v| has(&with, v));
            let expected = match program {
                Program::Libtorrent => [true, false, true],
                Program::Jech => [false, true, true],
                Program::Unnamed => [false; 3],
            };
            assert_eq!(v, expected);
            seen.insert(v);
        }
        // Who knows BEP 51 is not Transmission
        let programs = if kind == NodeKind::Honest { 2 } else { 3 };
        assert_eq!(seen.len(), programs, "{kind:?}");
    }
}

/// SPEC 8.3, H2: what a second question, the one with `scrape`, would add to the peers that the first one brings. A node
/// counts the same peers in both, so it says something new only of a swarm that does not fit into an answer.
#[test]
fn the_filters_tell_only_of_large_swarms_what_the_peers_do_not() {
    let (mut small, mut large) = (0, 0);
    for seed in 1..=5 {
        let c = Config {
            seed,
            ..only(NodeKind::Honest, PeerKind::Plain)
        };
        let dht = Dht::new(c);
        for (_, _, with, without) in both_ways(&dht) {
            let both = [b"BFsd", b"BFpe"].map(|key| bloom(&with, key));
            let [Some(a), Some(b)] = both else { continue };
            let zeros = |f: [u8; 256]| f.iter().map(|b| b.count_zeros()).sum::<u32>();
            let counted =
                |f| (f64::from(zeros(f)) / 2048.0).ln() / (2.0 * (1.0f64 - 1.0 / 2048.0).ln());
            let counted = counted(a) + counted(b);
            let Ok(Message::Response(_, r)) = krpc::parse(&without, &filter()).message else {
                panic!("no answer")
            };
            let hosts: BTreeSet<_> = r.peers.iter().map(|p| *p.addr().ip()).collect();
            let named = hosts.len() as f64;
            if r.peers.len() < 50 {
                small += 1;
                // Two behind one address, a seed and another, are in both filters
                let most = r.peers.len() as f64;
                assert!(
                    named - 2.0 < counted && counted < most + 2.0,
                    "{counted} and {named}"
                );
            } else {
                large += 1;
                assert!(counted > named + 2.0, "{counted} and {named}");
            }
        }
    }
    assert!(small > 100 && large > 0, "{small} and {large}");
}

#[test]
fn filters_count_seeds_and_others_and_nobody_else() {
    let count = |peer| {
        let dht = Dht::new(only(NodeKind::Honest, peer));
        let m = &dht.map;
        let (mut seeds, mut others) = (0, 0);
        for (n, hash, with, _) in both_ways(&dht) {
            let (Some(s), Some(o)) = (bloom(&with, b"BFsd"), bloom(&with, b"BFpe")) else {
                continue;
            };
            let torrent = m.torrent(&hash).unwrap();
            let mut left = [s, o];
            for h in m.swarm(torrent) {
                let mut one = [0; 256];
                node::count_in(&mut one, &m.host_addr(h).ip().octets());
                let inside = |f: &[u8; 256]| one.iter().zip(f).all(|(a, b)| a & b == *a);
                let (seed, other) = (inside(&s), inside(&o));
                assert!(!m.told(n, torrent, h) || seed || other);
                seeds += usize::from(seed);
                others += usize::from(other);
                for f in &mut left {
                    f.iter_mut().zip(&one).for_each(|(f, b)| *f &= !b);
                }
            }
            assert_eq!(left, [[0; 256]; 2], "bits of nobody");
        }
        (seeds, others)
    };
    let (seeds, others) = count(PeerKind::Plain);
    assert!(seeds > others * 3 / 2 && others > 0, "{seeds} {others}");
    // Who has no dict is no seed
    let (seeds, others) = count(PeerKind::NoMetadata);
    assert!(others > 20 * (seeds + 1), "{seeds} {others}");
}

#[test]
fn a_node_without_bep_51_answers_everything_else() {
    let dht = Dht::new(only(NodeKind::NoSamples, PeerKind::Plain));
    let mut seen = [0; 3];
    run(async {
        let sim = sim(&dht);
        for n in 0..60 {
            let at = dht.map.node_addr(n);
            let sample = Query::SampleInfohashes { target: OWN };
            let answers = raw(&sim, at, &sample.encode(&OWN, Tx([0; 4]))).await;
            let way = match answers
                .first()
                .map(|a| krpc::parse(&a.1, &filter()).message)
            {
                Some(Ok(Message::Response(_, r))) => {
                    assert!(r.nodes.len() == 8 && r.samples.is_none());
                    0
                }
                Some(Ok(Message::Error(_, Some(204)))) => 1,
                None => 2,
                other => panic!("{other:?}"),
            };
            let program = dht.map.program(n);
            let expected = [Program::Libtorrent, Program::Unnamed, Program::Jech];
            assert_eq!(program, expected[way]);
            seen[way] += 1;
            let find = [(contact(at), Query::FindNode { target: OWN })];
            assert_eq!(ask(&sim, &find).await.len(), 1);
        }
    });
    assert!(seen.iter().all(|n| *n >= 10), "{seen:?}");
}

/// Everything 60 nodes of a kind send when each is asked for samples once.
fn sweep(kind: NodeKind) -> (Dht, Vec<(SocketAddrV4, SocketAddrV4, Vec<u8>)>) {
    let mut c = only(NodeKind::Honest, PeerKind::Plain);
    c.node_mix = vec![(kind, 1), (NodeKind::Honest, 1)];
    let dht = Dht::new(c);
    let nodes = (0..200).filter(|n| dht.map.kind(*n) == kind).take(60);
    let nodes: Vec<_> = nodes.map(|n| dht.map.node_addr(n)).collect();
    let mut all = Vec::new();
    run(async {
        let sim = sim(&dht);
        for at in nodes {
            let q = Query::SampleInfohashes { target: OWN };
            for (from, data) in raw(&sim, at, &q.encode(&OWN, Tx([0x33; 4]))).await {
                all.push((at, from, data));
            }
        }
    });
    (dht, all)
}

/// The addresses in the `nodes` of a packet, whatever else is wrong with it.
fn named(data: &[u8]) -> Vec<SocketAddrV4> {
    let Some(i) = data.windows(11).position(|w| w == b"5:nodes208:") else {
        return Vec::new();
    };
    let nodes = &data[i + 11..];
    let addr = |n: &[u8; 26]| {
        let ip: [u8; 4] = *n[20..].first_chunk().unwrap();
        SocketAddrV4::new(ip.into(), u16::from_be_bytes([n[24], n[25]]))
    };
    nodes.as_chunks::<26>().0.iter().take(8).map(addr).collect()
}

#[test]
fn one_sweep_meets_every_way_to_be_wrong() {
    let (dht, all) = sweep(NodeKind::WrongTx);
    let tx = |data: &[u8]| {
        let doc = bencode::parse(data, &Limits::PACKET).unwrap();
        doc.root().get(b"t").unwrap().bytes().unwrap().to_vec()
    };
    assert_eq!(all.len(), 60);
    let ids: Vec<_> = all.iter().map(|a| tx(&a.2)).collect();
    assert!(!ids.contains(&vec![0x33; 4]));
    let same_length = ids.iter().filter(|t| t.len() == 4).count();
    assert!((15..45).contains(&same_length), "{same_length}");
    let only_decoys = |dht: &Dht, data: &[u8]| {
        let nodes = named(data);
        nodes.len() == 8 && nodes.iter().all(|n| dht.is_decoy(*n))
    };
    assert!(all.iter().all(|a| only_decoys(&dht, &a.2)));

    let (dht, all) = sweep(NodeKind::WrongSource);
    assert_eq!(all.len(), 60);
    let port = all.iter().filter(|(at, from, _)| {
        let (ip, port) = (at.ip() != from.ip(), at.port() != from.port());
        assert!(ip != port, "one of the two");
        port
    });
    let port = port.count();
    assert!((15..45).contains(&port), "{port}");
    assert!(all.iter().all(|a| only_decoys(&dht, &a.2)));

    let (_, all) = sweep(NodeKind::Malformed);
    let deep = |d: &[u8]| d.len() == 1900 && d.iter().all(|b| *b == b'l');
    let cut = |d: &[u8]| {
        d.starts_with(b"d2:ip6:") && {
            assert!(named(d).iter().all(|n| dht.is_decoy(*n)));
            true
        }
    };
    type Is<'a> = &'a dyn Fn(&[u8]) -> bool;
    let kinds: [Is; 8] = [
        &cut,
        &|d| has(d, b"7:samples41:"),
        &|d| has(d, b"7:samples40:") && !has(d, b"2:id"),
        &|d| has(d, b"2:id19:"),
        &|d| has(d, b"1:rl20:"),
        &deep,
        &|d| d.is_empty(),
        &|d| d.len() == 300,
    ];
    let found = |k: Is| all.iter().filter(|a| k(&a.2)).count();
    let found = kinds.map(found);
    assert!(found.iter().all(|n| *n > 0), "{found:?}");
    assert_eq!(found.iter().sum::<usize>(), 60, "{found:?}");

    // What fits is whole, and names real nodes
    let (dht, all) = sweep(NodeKind::Giant);
    assert!((15..45).contains(&all.len()), "{}", all.len());
    for (at, from, data) in &all {
        assert!(at == from && (1500..=2048).contains(&data.len()));
        assert_eq!(named(data).len(), 8);
        assert!(named(data).iter().all(|n| dht.node_kind(*n).is_some()));
        let message = krpc::parse(data, &filter()).message;
        let Ok(Message::Response(_, r)) = message else {
            panic!("{message:?}")
        };
        assert!(!r.samples.unwrap().hashes.iter().any(|h| dht.knows(h)));
    }
    let lengths: BTreeSet<_> = all.iter().map(|a| a.2.len() / 100).collect();
    assert!(lengths.len() > 3, "{lengths:?}");
}

#[test]
fn a_giant_that_does_not_fit_names_decoys() {
    let mut dht = Dht::new(only(NodeKind::Giant, PeerKind::Plain));
    let q = Query::FindNode { target: OWN }.encode(&OWN, Tx([0; 4]));
    let mut big = 0;
    for n in 0..100 {
        let at = dht.map.node_addr(n);
        let data = &dht.datagram(at, &q, Duration::ZERO)[0].data;
        assert_eq!(named(data).len(), 8);
        let decoys = named(data).iter().all(|n| dht.is_decoy(*n));
        assert_eq!(data.len() > 2048, decoys);
        big += usize::from(decoys);
    }
    assert!((30..70).contains(&big), "{big}");
}

/// What a node says in an answer, read without Sift's parser.
fn said(data: &[u8], key: &[u8]) -> Option<i64> {
    let doc = bencode::parse(data, &Limits::PACKET).unwrap();
    doc.root().get(b"r")?.get(key)?.int()
}

#[test]
fn lies_and_refused_addresses_are_in_the_bytes() {
    let (_, all) = sweep(NodeKind::LyingInterval);
    let intervals: BTreeSet<_> = all.iter().map(|a| said(&a.2, b"interval")).collect();
    let expected = [None, Some(-1), Some(0), Some(i64::MAX)];
    assert_eq!(intervals, BTreeSet::from(expected));

    let (dht, all) = sweep(NodeKind::LyingId);
    for (at, _, data) in &all {
        let Ok(Message::Response(_, r)) = krpc::parse(data, &filter()).message else {
            panic!("no answer")
        };
        assert_eq!(r.id.0[..19], OWN.0[..19], "right beside the target");
        let Some(Who::Host(n)) = dht.map.who(*at) else {
            panic!("nobody")
        };
        assert_ne!(r.id.0, dht.map.id(n));
    }

    let (_, all) = sweep(NodeKind::PrivateNodes);
    let refused = |a: &SocketAddrV4| filter().allow(*a).is_none();
    let mut seen = BTreeSet::new();
    for (_, _, data) in &all {
        let bad: Vec<_> = named(data).into_iter().filter(refused).collect();
        assert_eq!(bad.len(), 4);
        seen.extend(bad);
    }
    assert_eq!(seen.len(), 10, "each kind of address once: {seen:?}");
    // Among the peers too: as many as true ones
    let dht = Dht::new(only(NodeKind::PrivateNodes, PeerKind::Plain));
    for (_, hash, _, without) in both_ways(&dht) {
        let doc = bencode::parse(&without, &Limits::PACKET).unwrap();
        let values = doc.root().get(b"r").unwrap().get(b"values").unwrap();
        let addr = |v: bencode::Value| {
            let [a, b, c, d, hi, lo] = v.bytes().unwrap().try_into().unwrap();
            SocketAddrV4::new([a, b, c, d].into(), u16::from_be_bytes([hi, lo]))
        };
        let all: Vec<_> = values.list().unwrap().map(addr).collect();
        let bad = all.iter().filter(|a| refused(a)).count();
        let swarm = dht.swarm(&hash);
        assert_eq!(
            all.iter().filter(|a| swarm.contains(a)).count(),
            all.len() - bad
        );
        assert!(bad > 0 && (bad * 2 == all.len() || all.len() == 50));
    }
}

#[test]
fn the_endless_answer_and_name_more() {
    let (dht, all) = sweep(NodeKind::Endless);
    let mut next = named(&all[0].2);
    run(async {
        let sim = sim(&dht);
        let mut seen = BTreeSet::new();
        for _ in 0..5 {
            assert_eq!(next.len(), 8);
            for at in &next {
                assert_eq!(at.ip().octets()[0], 45);
                assert!(seen.insert(*at), "never the same again");
            }
            let q = Query::SampleInfohashes { target: OWN }.encode(&OWN, Tx([0; 4]));
            next = named(&raw(&sim, next[0], &q).await[0].1);
        }
    });
}

#[test]
fn sybils_name_only_each_other() {
    let dht = Dht::new(small());
    run(async {
        let sim = sim(&dht);
        for n in 400..430 {
            let q = Query::SampleInfohashes { target: OWN }.encode(&OWN, Tx([0; 4]));
            let answer = raw(&sim, dht.map.node_addr(n), &q).await.remove(0).1;
            let nodes = named(&answer);
            assert_eq!(nodes.len(), 8);
            let sybil = |a: &SocketAddrV4| dht.node_kind(*a) == Some(NodeKind::Sybil);
            assert!(nodes.iter().all(sybil));
        }
    });
}

#[test]
fn samples_change_with_the_interval_or_with_every_question() {
    let samples = |kind| {
        let c = Config {
            nodes: 20,
            both: 10,
            torrents: 500,
            interval: 60 * SEC,
            ..only(kind, PeerKind::Plain)
        };
        let dht = Dht::new(c);
        let held = dht.map.store(0).len();
        assert!(held > 100);
        run(async {
            let sim = sim(&dht);
            let q = [(
                contact(dht.map.node_addr(0)),
                Query::SampleInfohashes { target: OWN },
            )];
            let mut all = Vec::new();
            for at in [0, 10, 20, 50, 61, 80, 110, 121] {
                until(&sim, at * SEC).await;
                let s = ask(&sim, &q).await.remove(0).1.samples.unwrap();
                assert_eq!((s.hashes.len(), s.total), (20, Some(held as u64)));
                all.push(s.hashes);
            }
            all
        })
    };
    let honest = samples(NodeKind::Honest);
    let changes: Vec<_> = honest.windows(2).map(|w| w[0] != w[1]).collect();
    assert_eq!(changes, [false, false, false, true, false, false, true]);
    let changing = samples(NodeKind::Changing);
    assert!(changing.windows(2).all(|w| w[0] != w[1]));
}

#[test]
fn a_hash_only_nodes_without_samples_hold_is_not_findable() {
    let mut c = only(NodeKind::Honest, PeerKind::Plain);
    c.node_mix = vec![
        (NodeKind::NoSamples, 8),
        (NodeKind::Honest, 1),
        (NodeKind::Invents, 1),
    ];
    let dht = Dht::new(c);
    let m = &dht.map;
    let truth = dht.truth(LIMIT);
    let samples = |h: &&InfoHash| {
        let holders = nearest_of_all(&m.stores, &h.0, K);
        holders.iter().any(|n| m.kind(*n) == NodeKind::Honest)
    };
    let expected: Vec<_> = truth.hashes.iter().filter(samples).copied().collect();
    assert_eq!(truth.findable, expected);
    assert!(expected.len() * 10 < truth.hashes.len() * 9);
    assert!(expected.len() * 10 > truth.hashes.len() * 2);
}

#[test]
fn being_a_node_does_not_put_a_peer_in_more_swarms() {
    // 25% of the peers are nodes. Few hosts are in many swarms, so one world can be off; ten together are not
    let (mut both, mut all) = (0, 0);
    for seed in 0..10 {
        let dht = Dht::new(Config {
            seed,
            ..Config::default()
        });
        let m = &dht.map;
        let mut order: Vec<_> = (0..2000).map(|p| m.shuffle(p)).collect();
        order.sort_unstable();
        assert!(order.into_iter().eq(0..2000), "every peer once");
        for t in 0..2000 {
            let swarm = m.swarm(t);
            both += swarm.iter().filter(|h| **h < 1000).count();
            all += swarm.len();
        }
    }
    let share = both * 100 / all;
    assert!((20..=30).contains(&share), "{share}%");
}

#[test]
fn some_peers_take_long_to_connect() {
    let mut c = only(NodeKind::Honest, PeerKind::Plain);
    c.slow_connect_per_mille = 500;
    let dht = Dht::new(c);
    run(async {
        let link = Link {
            latency: 10 * MS..=10 * MS,
            ..Link::default()
        };
        let sim = linked(&dht, link);
        let mut slow = 0;
        for h in 150..250 {
            let (at, delay) = (dht.map.host_addr(h), dht.map.connect_delay(h));
            let start = sim.now();
            drop(sim.connect(contact(at)).await.unwrap());
            assert_eq!(sim.now() - start, delay + 20 * MS);
            assert_eq!(dht.dials().last().unwrap().delay, delay);
            assert!(delay.is_zero() || (500 * MS..=3 * SEC).contains(&delay));
            slow += usize::from(!delay.is_zero());
        }
        assert!((35..65).contains(&slow), "{slow}");
        // Lost meanwhile: it does not open
        let h = (150..250)
            .find(|h| dht.map.connect_delay(*h) > SEC)
            .unwrap();
        let (other, at) = (sim.clone(), contact(dht.map.host_addr(h)));
        let opening = tokio::spawn(async move { other.connect(at).await.err() });
        sleep(500 * MS).await;
        sim.set(crate::gate::State::Lost);
        sim.set(crate::gate::State::Ready);
        let error = opening.await.unwrap().unwrap().kind();
        assert_eq!(error, std::io::ErrorKind::NetworkDown);
    });
    let never = Config {
        slow_connect_per_mille: 0,
        ..small()
    };
    let dht = Dht::new(never);
    assert!((300..600).all(|h| dht.map.connect_delay(h).is_zero()));
}

#[test]
fn what_was_taken_is_gone_and_what_is_open_stays() {
    let mut c = only(NodeKind::Honest, PeerKind::Hangs);
    c.slow_connect_per_mille = 1000;
    let dht = Dht::new(c);
    run(async {
        let sim = sim(&dht);
        let q = [(
            contact(dht.map.node_addr(0)),
            Query::FindNode { target: OWN },
        )];
        ask(&sim, &q).await;
        assert_eq!((dht.take_asked().len(), dht.asked().len()), (1, 0));

        let peer = |h| contact(dht.map.host_addr(h));
        let open = sim.connect(peer(150)).await.unwrap();
        // Given up before it opened, and one that never could
        assert!(timeout(400 * MS, sim.connect(peer(151))).await.is_err());
        let nobody = contact("90.1.1.1:6881".parse().unwrap());
        assert!(timeout(SEC, sim.connect(nobody)).await.is_err());
        let to = |all: Vec<Dial>| all.iter().map(|d| contact(d.to)).collect::<Vec<_>>();
        assert_eq!(dht.dials().len(), 3);
        assert!(to(dht.take_dials()) == [peer(151), nobody]);
        assert!(to(dht.dials()) == [peer(150)] && dht.take_dials().is_empty());
        drop(open);
        sleep(SEC).await;
        let last = dht.take_dials();
        assert!(last.len() == 1 && last[0].ended.is_some());
        assert!(dht.dials().is_empty());
    });
}

#[test]
fn a_world_that_cannot_be_is_refused_with_its_reason() {
    type Change = fn(&mut Config);
    let refused = |change: Change| {
        let mut c = small();
        change(&mut c);
        let panic = std::panic::catch_unwind(|| Dht::new(c)).err().unwrap();
        panic.downcast_ref::<&str>().unwrap().to_string()
    };
    let cases: [(Change, &str); 15] = [
        (|c| (c.nodes, c.both) = (0, 0), "needs a node"),
        (|c| (c.peers, c.both) = (0, 0), "needs a peer"),
        (|c| c.both = c.peers + 1, "more hosts are both"),
        (|c| c.peers = 1 << 24, "than addresses"),
        (|c| c.torrents = u32::MAX, "too many torrents"),
        (|c| c.huge = c.torrents + 1, "own and huge"),
        (|c| c.own = vec![vec![]], "an empty dict"),
        (|c| c.samples = 0, "samples must be"),
        (|c| c.samples = 51, "samples must be"),
        (|c| c.interval = Duration::ZERO, "interval must be"),
        (|c| c.interval = Duration::MAX, "interval must be"),
        (|c| c.node_mix = vec![], "mix of nodes"),
        (|c| c.peer_mix = vec![(PeerKind::Plain, 0)], "mix of peers"),
        (|c| c.both_mix = vec![], "peers that are nodes"),
        (|c| c.formats = vec![], "mix of formats"),
    ];
    for (change, reason) in cases {
        let said = refused(change);
        assert!(said.contains(reason), "{said}");
    }
    let sybil = |c: &mut Config| c.node_mix = vec![(NodeKind::Sybil, 1)];
    assert!(refused(sybil).contains("not in a mix"));
}

#[test]
fn a_very_small_world_and_endless_times_work() {
    let dht = Dht::new(Config {
        nodes: 1,
        peers: 1,
        both: 1,
        torrents: 0,
        peer_mix: vec![],
        node_mix: vec![(NodeKind::Strict, 1)],
        patience: Patience {
            questions: 1,
            within: Duration::MAX,
            silence: Duration::MAX,
        },
        ..Config::default()
    });
    assert!(dht.truth(LIMIT).hashes.is_empty());
    let mut dht = Dht::new(Config {
        node_mix: vec![(NodeKind::Honest, 1)],
        torrents: 0,
        ..dht.map.c.clone()
    });
    let at = dht.map.node_addr(0);
    let q = Query::SampleInfohashes { target: OWN }.encode(&OWN, Tx([0; 4]));
    for (second, answers) in [(1, 1), (2, 0), (u32::MAX, 0)] {
        let got = dht.datagram(at, &q, second * SEC);
        assert_eq!(got.len(), answers, "{second}");
    }
}

#[test]
fn a_question_while_it_is_silent_makes_the_silence_longer() {
    let mut dht = Dht::new(only(NodeKind::Strict, PeerKind::Plain));
    let at = dht.map.node_addr(0);
    let q = Query::FindNode { target: OWN }.encode(&OWN, Tx([0; 4]));
    let mut asks = |second: u32| dht.datagram(at, &q, second * SEC).len();
    // Silent until 601 s, by the question at 500 until 1,100, by the one at 1,000 until 1,600
    let times = [0, 1, 500, 1000, 1599, 2198, 2799];
    assert_eq!(times.map(&mut asks), [1, 0, 0, 0, 0, 0, 1]);
}

#[test]
fn claims_of_a_size_differ() {
    let claims = |kind| {
        let mut c = only(NodeKind::Honest, kind);
        c.slow_connect_per_mille = 0;
        let dht = Dht::new(c);
        let mut seen = BTreeSet::new();
        run(async {
            let sim = sim(&dht);
            for (key, _) in &dht.map.hashes[..60] {
                let hash = InfoHash(*key);
                let Some(at) = dht.swarm(&hash).first().copied() else {
                    continue;
                };
                let mut s = sim.connect(contact(at)).await.unwrap();
                let hello = Fetch::new(hash, &PeerId([7; 20]), LIMIT).1;
                s.write_all(&hello).await.unwrap();
                let mut all = Vec::new();
                let _ = timeout(SEC, s.read_to_end(&mut all)).await;
                let key = b"13:metadata_sizei";
                let i = all.windows(key.len()).position(|w| w == key).unwrap();
                let digits = all[i + key.len()..].split(|b| *b == b'e').next().unwrap();
                let text = std::str::from_utf8(digits).unwrap();
                seen.insert(text.parse::<i64>().unwrap());
            }
        });
        seen
    };
    assert_eq!(claims(PeerKind::NoSize), BTreeSet::from([-1, 0]));
    let all = [(4 << 20) + 1, 17 << 20, 1 << 32, i64::MAX];
    assert_eq!(claims(PeerKind::Oversized), BTreeSet::from(all));
}

#[test]
fn a_dict_over_the_limit_is_nothing_to_find() {
    let mut c = only(NodeKind::Honest, PeerKind::Plain);
    (c.huge, c.torrents) = (10, 40);
    let dht = Dht::new(c);
    let [all, small] = [LIMIT, 1 << 20].map(|max| dht.truth(max).fetchable);
    let over = |h: &&InfoHash| dht.dict(h).unwrap().len() > 1 << 20;
    assert!(all.iter().filter(over).count() > 0);
    assert_eq!(small.iter().filter(over).count(), 0);
    assert_eq!(small.len() + all.iter().filter(over).count(), all.len());
}

#[test]
fn a_node_says_what_is_wrong_with_a_question() {
    let dht = Dht::new(only(NodeKind::Honest, PeerKind::Plain));
    let at = dht.bootstrap(1)[0];
    let code =
        |answers: &[(SocketAddrV4, Vec<u8>)]| match krpc::parse(&answers[0].1, &filter()).message {
            Ok(Message::Error(_, code)) => code,
            other => panic!("{other:?}"),
        };
    run(async {
        let sim = free(&dht);
        let id = "2:id20:abcdefghij0123456789";
        let ping = format!("d1:ad{id}e1:q4:ping1:t4:aaaa1:y1:qe");
        assert_eq!(code(&raw(&sim, at, ping.as_bytes()).await), Some(204));
        // Who does not say `ro` is asked in return
        let find =
            format!("d1:ad{id}6:target20:abcdefghij0123456789e1:q9:find_node1:t4:aaaa1:y1:qe");
        let answers = raw(&sim, at, find.as_bytes()).await;
        assert_eq!(answers.len(), 2);
        // Either may arrive first
        let asks = |a: &&(SocketAddrV4, Vec<u8>)| {
            matches!(krpc::parse(&a.1, &filter()).message, Ok(Message::Query(_)))
        };
        assert_eq!(answers.iter().filter(asks).count(), 1);
        for nonsense in ["quokk", "d1:y1:re", "d1:ad2:id1:xe1:q4:ping1:t1:a1:y1:qe"] {
            let answers = raw(&sim, at, nonsense.as_bytes()).await;
            assert_eq!(answers.len(), 1);
            // It cannot name the transaction, so Sift's parser takes it for nobody's
            assert!(krpc::parse(&answers[0].1, &filter()).message.is_err());
        }
        let what: Vec<_> = dht.asked().iter().map(|a| a.what).collect();
        let target = NodeId(*b"abcdefghij0123456789");
        let mut all = vec![Question::Other, Question::FindNode(target)];
        all.extend([Question::Nonsense; 3]);
        assert_eq!(what, all);
    });
}

/// Asks one node of a kind for samples and peers, eight times, and gives what a careful reader accepts, with the
/// number of packets that came.
fn meet(kind: NodeKind) -> (Dht, Vec<Response>, usize) {
    let mut c = only(NodeKind::Honest, PeerKind::Plain);
    c.node_mix = vec![(kind, 1), (NodeKind::Honest, 1)];
    let dht = Dht::new(c);
    let node = (0..200).find(|n| dht.map.kind(*n) == kind);
    let at = dht.map.node_addr(node.unwrap());
    let (mut accepted, mut packets) = (Vec::new(), 0);
    run(async {
        let sim = sim(&dht);
        for n in 0..16u8 {
            let target = NodeId([n; 20]);
            let q = match n % 2 {
                0 => Query::SampleInfohashes { target },
                _ => Query::GetPeers {
                    info_hash: InfoHash([n; 20]),
                },
            };
            let tx = Tx([n; 4]);
            for (from, data) in raw(&sim, at, &q.encode(&OWN, tx)).await {
                packets += 1;
                if let Ok(Message::Response(t, r)) = krpc::parse(&data, &filter()).message
                    && (t, from) == (tx, at)
                {
                    accepted.push(r);
                }
            }
        }
    });
    (dht, accepted, packets)
}

#[test]
fn hostile_nodes_are_as_hostile_as_they_say() {
    let samples = |all: &[Response]| -> Vec<Vec<InfoHash>> {
        let some = all.iter().filter_map(|r| r.samples.as_ref());
        some.map(|s| s.hashes.clone()).collect()
    };
    let (_, all, packets) = meet(NodeKind::Silent);
    assert_eq!((all.len(), packets), (0, 0));
    for kind in [NodeKind::WrongTx, NodeKind::WrongSource] {
        let (_, all, packets) = meet(kind);
        assert_eq!((all.len(), packets), (0, 16), "{kind:?}");
    }
    let (_, all, packets) = meet(NodeKind::Malformed);
    assert_eq!((all.len(), packets), (0, 16));

    let (dht, all, _) = meet(NodeKind::Changing);
    let sets = samples(&all);
    assert_eq!(sets.len(), 8);
    assert!(sets.iter().flatten().all(|h| dht.knows(h)));
    for kind in [NodeKind::Invents, NodeKind::LyingId, NodeKind::Endless] {
        let (dht, all, _) = meet(kind);
        let sets = samples(&all);
        assert_eq!((all.len(), sets.len()), (16, 8), "{kind:?}");
        assert!(sets.iter().all(|s| s.len() == 20));
        assert!(!sets.iter().flatten().any(|h| dht.knows(h)));
        let ids: BTreeSet<_> = all.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), if kind == NodeKind::LyingId { 16 } else { 1 });
        let near = |h: &InfoHash| h.0[..2] == all[0].id.0[..2];
        assert_eq!(sets[0].iter().all(near), kind == NodeKind::Invents);
        // Peers that do not exist
        let peers: Vec<_> = all.iter().flat_map(|r| &r.peers).collect();
        assert!(peers.len() >= 40);
        assert!(peers.iter().all(|p| dht.peer_kind(p.addr()).is_none()));
        let new = all.iter().flat_map(|r| &r.nodes);
        let new: BTreeSet<_> = new.map(|n| n.contact.addr()).collect();
        if kind == NodeKind::Endless {
            assert_eq!(new.len(), 128);
        }
    }

    let (_, all, _) = meet(NodeKind::LyingInterval);
    let said: BTreeSet<_> = all.iter().step_by(2).map(|r| r.interval).collect();
    assert_eq!(said, BTreeSet::from([0, krpc::MAX_INTERVAL]));
    let (_, all, _) = meet(NodeKind::PrivateNodes);
    assert!(all.len() == 16 && all.iter().all(|r| r.nodes.len() <= 4));
    let (_, all, packets) = meet(NodeKind::Curious);
    assert_eq!((all.len(), packets), (16, 32));
}

#[test]
fn a_slow_node_is_sometimes_too_late() {
    let dht = Dht::new(only(NodeKind::Slow, PeerKind::Plain));
    let all: Vec<_> = (0..200)
        .map(|n| {
            let target = NodeId([1; 20]);
            (contact(dht.map.node_addr(n)), Query::FindNode { target })
        })
        .collect();
    let in_time = run(async { ask(&sim(&dht), &all).await.len() });
    assert!((40..140).contains(&in_time), "{in_time}");
}

#[test]
fn an_answer_holds_no_more_than_a_packet_can() {
    let c = Config {
        samples: 50,
        torrents: 5000,
        ..only(NodeKind::PrivateNodes, PeerKind::Plain)
    };
    let dht = Dht::new(c);
    run(async {
        let sim = sim(&dht);
        for n in 0..60 {
            let at = dht.map.node_addr(n);
            let held = dht.map.store(n);
            // The largest swarm it holds
            let size = |p: &&u32| dht.map.swarm(dht.map.hashes[**p as usize].1 / 2).len();
            let hash = InfoHash(dht.map.hashes[*held.iter().max_by_key(size).unwrap() as usize].0);
            for q in [
                Query::GetPeers { info_hash: hash },
                Query::SampleInfohashes { target: OWN },
            ] {
                let answers = raw(&sim, at, &q.encode(&OWN, Tx([0; 4]))).await;
                assert!(answers.len() == 1 && answers[0].1.len() <= 1400);
            }
        }
    });
}

#[test]
fn who_asks_too_often_is_ignored() {
    let ask_every = |kind, pause: Duration| {
        let dht = Dht::new(only(kind, PeerKind::Plain));
        let at = dht.map.node_addr(0);
        let one_way = Link {
            latency: 10 * MS..=10 * MS,
            ..Link::default()
        };
        run(async {
            let sim = linked(&dht, one_way);
            let q = Query::FindNode { target: OWN }.encode(&OWN, Tx([0; 4]));
            for _ in 0..30 {
                sim.send(contact(at), &q).unwrap();
                sleep(pause).await;
            }
            let _ = timeout(10 * SEC, async {
                loop {
                    sim.recv().await;
                }
            })
            .await;
        });
        let ignored = dht.asked().iter().filter(|a| a.ignored).count();
        (ignored, dht.angered().iter().map(|a| a.1).sum::<u32>())
    };
    // Sift's own limit of one every 2 s angers nobody
    assert_eq!(ask_every(NodeKind::Strict, 2 * SEC), (0, 0));
    assert_eq!(ask_every(NodeKind::Honest, 2 * SEC), (0, 0));
    assert_eq!(ask_every(NodeKind::Strict, SEC), (29, 1));
    assert_eq!(ask_every(NodeKind::Honest, SEC), (0, 0));
    assert_eq!(ask_every(NodeKind::Honest, 900 * MS), (20, 1));
}

#[test]
fn a_node_forgives_after_its_silence() {
    let dht = Dht::new(only(NodeKind::Strict, PeerKind::Plain));
    run(async {
        let sim = free(&dht);
        let q = [(
            contact(dht.map.node_addr(0)),
            Query::FindNode { target: OWN },
        )];
        assert_eq!(ask(&sim, &q).await.len(), 1);
        sim.send(q[0].0, b"quokk").unwrap();
        sim.send(q[0].0, b"quokk").unwrap();
        assert_eq!(ask(&sim, &q).await.len(), 0);
        sleep(601 * SEC).await;
        assert_eq!(ask(&sim, &q).await.len(), 1);
    });
}

/// Fetches from the first peers of one kind, each for a torrent it has, and gives what came of it.
fn visit(kind: PeerKind, most: usize) -> (Vec<Result<bool, Option<Fault>>>, Vec<Dial>) {
    let dht = Dht::new(only(NodeKind::Honest, kind));
    let results = run(async {
        let sim = sim(&dht);
        let mut results = Vec::new();
        for (key, _) in dht.map.hashes.iter().step_by(7) {
            let hash = InfoHash(*key);
            if let Some(at) = dht.swarm(&hash).first()
                && results.len() < most
            {
                let got = fetch(&sim, *at, hash).await;
                results.push(got.map(|d| Some(d) == dht.dict(&hash)));
            }
        }
        sleep(10 * SEC).await;
        results
    });
    (results, dht.dials())
}

#[test]
fn good_peers_hand_out_the_dict() {
    use PeerKind::*;
    for kind in [Plain, Transmission, Libtorrent, ByteByByte, Talks] {
        assert!(kind.serves());
        let (results, dials) = visit(kind, 12);
        assert_eq!(results, [Ok(true); 12], "{kind:?}");
        for d in &dials {
            assert!(d.requests > 0 && d.ended.is_some() && d.hash.is_some());
            assert_eq!((d.kind, d.rejected, d.strange), (Some(kind), 0, 0));
        }
    }
}

#[test]
fn bad_peers_fail_in_their_own_way() {
    use {Fault as F, PeerKind::*};
    let cases = [
        (Dead, vec![None]),
        (Refuses, vec![None]),
        (Closes, vec![None]),
        (Hangs, vec![None]),
        (Drips, vec![None]),
        (Resets, vec![None]),
        (Encrypted, vec![Some(F::NotBitTorrent)]),
        (NoExtensions, vec![Some(F::NoExtensions)]),
        (NoMetadata, vec![Some(F::NoMetadata)]),
        (OtherHash, vec![Some(F::OtherHash)]),
        (WrongHash, vec![Some(F::WrongHash)]),
        (Oversized, vec![Some(F::TooLarge)]),
        (NoSize, vec![Some(F::BadSize)]),
        (WrongPiece, vec![Some(F::WrongPiece)]),
        (Floods, vec![Some(F::TooMuch)]),
        (Rejects, vec![Some(F::Rejected)]),
    ];
    for (kind, faults) in cases {
        assert!(!kind.serves());
        let (results, dials) = visit(kind, 6);
        for r in &results {
            assert!(matches!(r, Err(f) if faults.contains(f)), "{kind:?} {r:?}");
        }
        let opened = !matches!(kind, Dead | Refuses);
        assert_eq!((results.len(), dials.len()), (6, 6));
        assert!(
            dials.iter().all(|d| d.ended.is_some() == opened),
            "{kind:?}"
        );
    }
}

/// Handshakes, and requests for so many pieces at once.
fn greedy(hash: InfoHash, pieces: std::ops::Range<u32>) -> Vec<u8> {
    let (_, hello) = Fetch::new(hash, &PeerId([7; 20]), LIMIT);
    let mut all = hello.to_vec();
    for id in 1..=20 {
        for n in pieces.clone() {
            let body = format!("d8:msg_typei0e5:piecei{n}ee");
            all.extend((2 + body.len() as u32).to_be_bytes());
            all.extend([20, id]);
            all.extend(body.bytes());
        }
    }
    all
}

/// How long a 4 MB dict takes from this kind of peer, then how long 70 pieces asked for at once take.
fn huge(kind: PeerKind, answered: usize) -> ([Duration; 2], Dial) {
    let mut c = only(NodeKind::Honest, kind);
    (c.huge, c.torrents) = (12, 12);
    let dht = Dht::new(c);
    let some = dht.map.hashes.iter().map(|h| InfoHash(h.0));
    let hash = some
        .filter(|h| !dht.swarm(h).is_empty())
        .max_by_key(|h| dht.dict(h).unwrap().len());
    let hash = hash.unwrap();
    let size = dht.dict(&hash).unwrap().len();
    assert!((2_000_000..LIMIT as usize).contains(&size), "{size}");
    let at = dht.swarm(&hash)[0];
    let took = run(async {
        let sim = free(&dht);
        let start = sim.now();
        assert!(fetch(&sim, at, hash).await.is_ok(), "{kind:?}");
        let took = sim.now() - start;
        let mut s = sim.connect(contact(at)).await.unwrap();
        s.write_all(&greedy(hash, 0..70)).await.unwrap();
        let start = sim.now();
        let mut left = answered * 16_384;
        let mut buf = [0; 4096];
        while left > 0 {
            let n = timeout(20 * SEC, s.read(&mut buf)).await;
            left = left.saturating_sub(n.unwrap().unwrap());
        }
        [took, sim.now() - start]
    });
    let dials = dht.dials();
    assert_eq!((dials.len(), dials[0].rejected), (2, 0));
    (took, dials[1].clone())
}

#[test]
fn large_dicts_come_as_two_programs_send_them() {
    // Requests under 19 other names are nothing the peer knows
    let (took, dial) = huge(PeerKind::Transmission, 64);
    assert_eq!(
        (dial.requests, dial.rejected, dial.strange),
        (70, 6, 19 * 70)
    );
    assert!((3 * SEC..12 * SEC).contains(&took[0]), "{took:?}");
    let (took, dial) = huge(PeerKind::Libtorrent, 70);
    assert_eq!((dial.requests, dial.rejected), (70, 0));
    assert!((SEC..14 * SEC).contains(&took[0]), "{took:?}");
    // Those that did not fit at once came ten a second
    assert!((4 * SEC..8 * SEC).contains(&took[1]), "{took:?}");
}

#[test]
fn transmission_answers_twice_a_second() {
    let took = |kind| {
        let mut c = only(NodeKind::Honest, kind);
        c.medium_per_mille = 0;
        let dht = Dht::new(c);
        let mut hashes = dht.map.hashes.iter().map(|h| InfoHash(h.0));
        let hash = hashes.find(|h| !dht.swarm(h).is_empty()).unwrap();
        let link = Link {
            latency: 10 * MS..=10 * MS,
            ..Link::default()
        };
        run(async {
            let sim = linked(&dht, link);
            fetch(&sim, dht.swarm(&hash)[0], hash).await.unwrap();
            sim.now().as_millis()
        })
    };
    // Connect, handshakes, request and piece: three round trips
    assert_eq!(took(PeerKind::Plain), 60);
    // It looks at its requests half a second after the connection opened, at 20 ms
    assert_eq!(took(PeerKind::Transmission), 530);
}

#[test]
fn a_peer_hangs_up_on_nonsense() {
    let dht = Dht::new(only(NodeKind::Honest, PeerKind::Plain));
    let has_peers = |h: &&(Key, u32)| !dht.map.swarm(h.1 / 2).is_empty();
    let hash = InfoHash(dht.map.hashes.iter().find(has_peers).unwrap().0);
    let at = dht.swarm(&hash)[0];
    let hello = Fetch::new(hash, &PeerId([7; 20]), LIMIT).1.to_vec();
    let with = |more: &[u8]| [&hello[..], more].concat();
    let cases = [
        (vec![b'x'; 68], 1),
        // For a torrent nobody has, and before any handshake an end
        (
            Fetch::new(InfoHash([5; 20]), &PeerId([7; 20]), 9)
                .1
                .to_vec(),
            0,
        ),
        (with(&[0xff; 9]), 1),
        (with(b"\0\0\0\x04\x14\0de"), 1),
        // `interested` is no message of Sift's, but no reason to hang up either
        (with(b"\0\0\0\x01\x02\0\0\0\0"), 1),
    ];
    run(async {
        let sim = free(&dht);
        for (n, (bytes, strange)) in cases.iter().enumerate() {
            let mut s = sim.connect(contact(at)).await.unwrap();
            s.write_all(bytes).await.unwrap();
            let mut sink = Vec::new();
            let ended = timeout(5 * SEC, s.read_to_end(&mut sink)).await.is_ok();
            assert_eq!(ended, n != 4);
            assert_eq!(dht.dials()[n].strange, *strange, "{n}");
        }
        // A peer that does not have this torrent
        let swarm = dht.swarm(&hash);
        let mut others = (150..250).map(|h| dht.map.host_addr(h));
        let other = others.find(|a| !swarm.contains(a)).unwrap();
        assert_eq!(fetch(&sim, other, hash).await, Err(None));
        assert_eq!(dht.dials()[5].hash, Some(hash));
        // A node that is no peer says so; where nobody is, nothing is said
        let node = contact(dht.map.node_addr(0));
        let refused = timeout(SEC, sim.connect(node)).await.unwrap().err();
        assert_eq!(
            refused.unwrap().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        let nobody = contact("90.1.1.1:6881".parse().unwrap());
        assert!(timeout(60 * SEC, sim.connect(nobody)).await.is_err());
    });
}

#[test]
fn a_test_can_bring_its_own_dicts() {
    let v1 = b"d6:lengthi5e4:name6:mirrel12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";
    let v2 = b"d9:file treede12:meta versioni2e4:name5:quokke";
    let both = b"d12:meta versioni2e4:name5:quokk6:pieces0:e";
    let own = vec![
        v1.to_vec(),
        v2.to_vec(),
        both.to_vec(),
        b"no bencode".to_vec(),
    ];
    let dht = Dht::new(Config {
        own: own.clone(),
        ..only(NodeKind::Honest, PeerKind::Plain)
    });
    let hash = |t: u32, kind| {
        let dict = &own[t as usize];
        InfoHash(match kind {
            HashKind::V1 => Sha1::digest(dict).into(),
            HashKind::V2 => *Sha256::digest(dict).first_chunk().unwrap(),
        })
    };
    use HashKind::*;
    for (t, kind) in [(0, V1), (1, V2), (2, V1), (2, V2), (3, V1)] {
        assert_eq!(dht.dict(&hash(t, kind)).as_ref(), Some(&own[t as usize]));
    }
    for (t, kind) in [(0, V2), (1, V1), (3, V2)] {
        assert!(!dht.knows(&hash(t, kind)));
        assert!(dht.dict(&hash(t, kind)).is_none() && dht.swarm(&hash(t, kind)).is_empty());
    }
}

#[test]
#[should_panic(expected = "one hash")]
fn no_dict_twice() {
    let own = vec![b"de".to_vec(), b"de".to_vec()];
    Dht::new(Config { own, ..small() });
}

#[test]
fn made_up_dicts_are_whole() {
    let mut seen = BTreeSet::new();
    for n in 0..400 {
        for format in [Format::V1, Format::V2, Format::Hybrid] {
            for size in [Size::Small, Size::Medium] {
                let dict = torrent::info(&mut Rng::new(n), format, size);
                assert_eq!(dict, torrent::info(&mut Rng::new(n), format, size));
                assert_eq!(format_of(&dict), format);
                let doc = bencode::parse(&dict, &Limits::info(LIMIT as usize)).unwrap();
                let int = |key: &[u8]| Some(doc.root().get(key)?.int().unwrap() as u64);
                let piece = int(b"piece length").unwrap();
                if format != Format::V2 {
                    let files = doc.root().get(b"files").and_then(|f| f.list());
                    let single = files.is_none();
                    let files: Vec<_> = files.into_iter().flatten().collect();
                    // Pad bytes stand between files, not behind the last
                    let last = files.last();
                    assert!(last.is_none_or(|f| f.get(b"attr").is_none()));
                    let length = |f: bencode::Value| f.get(b"length").unwrap().int().unwrap();
                    let sum: u64 = files.iter().map(|f| length(*f) as u64).sum();
                    let total = int(b"length").unwrap_or(sum);
                    let hashes = doc.root().get(b"pieces").unwrap().bytes().unwrap().len();
                    assert_eq!(hashes as u64, 20 * total.div_ceil(piece));
                    let padded = dict.windows(4).any(|w| w == b".pad");
                    seen.insert((format!("{format:?}{size:?}"), single, padded));
                }
            }
        }
        if n < 3 {
            let dict = torrent::info(&mut Rng::new(n), Format::V1, Size::Huge);
            assert!(((1 << 20) + 1..4 << 20).contains(&dict.len()));
        }
    }
    // Two formats and two sizes: single, and many files, of which only a v1 one may go without pad files
    assert_eq!(seen.len(), 10, "{seen:?}");
}

/// Run by hand, in release: `cargo test --release -p sift-net -- --ignored --nocapture a_million`. Resident memory is
/// read from outside meanwhile.
#[test]
#[ignore = "a measurement"]
fn a_million_hashes() {
    let clock = std::time::Instant::now();
    let dht = Dht::new(Config {
        nodes: 100_000,
        peers: 200_000,
        both: 50_000,
        torrents: 1_000_000,
        formats: vec![(Format::V1, 1)],
        ..Config::default()
    });
    println!("made in {:?}", clock.elapsed());
    let m = &dht.map;
    let lists = (m.ids.len() + m.stores.len() + m.hashes.len()) * 24 + m.sizes.len() * 4;
    println!("lists: {} MB", lists / 1_000_000);
    let clock = std::time::Instant::now();
    let found = run(async { crawl(&crawled(&dht), &dht, 1, false).await });
    println!("{} questions in {:?}", dht.asked().len(), clock.elapsed());
    println!("{} nodes, {} hashes", found.nodes.len(), found.hashes.len());
    let clock = std::time::Instant::now();
    let t = dht.truth(LIMIT);
    let (findable, fetchable) = (t.findable.len(), t.fetchable.len());
    println!("truth: {findable} {fetchable} in {:?}", clock.elapsed());
}

#[test]
fn what_was_sent_is_recorded_whole() {
    // For the emission checker (#13): every byte, with the connection it went to
    let dht = Dht::new(only(NodeKind::Honest, PeerKind::Talks));
    let hash = InfoHash(dht.map.hashes[0].0);
    run(async {
        let sim = sim(&dht);
        for at in dht.swarm(&hash) {
            fetch(&sim, at, hash).await.unwrap();
        }
        let sent = sim.sent();
        let bytes = |s: &Sent| matches!(&s.what, What::Bytes(..));
        assert_eq!(sent.iter().any(bytes), !dht.swarm(&hash).is_empty());
    });
}
