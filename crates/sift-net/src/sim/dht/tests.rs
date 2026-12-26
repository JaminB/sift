use super::*;
use crate::{
    sim::{Link, Sent, Sim, What, run, until},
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
const OWN: NodeId = NodeId([9; 20]);
const LIMIT: u32 = 4 << 20;

fn filter() -> Filter {
    Filter::new(vec![])
}

fn contact(a: SocketAddrV4) -> Contact {
    filter().allow(a).unwrap()
}

fn sim(dht: &Dht) -> Sim {
    Sim::new(1, Link::default(), dht.clone())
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

/// Sends every question at once and gives the answers that came in time from the address asked, with the transaction id
/// it was asked with. No address twice in one call.
async fn ask(sim: &Sim, questions: &[(Contact, Query)]) -> Vec<(usize, Response)> {
    let start = sim.now();
    for (n, (to, q)) in questions.iter().enumerate() {
        let tx = Tx((n as u32).to_be_bytes());
        sim.send(*to, &q.encode(&OWN, tx)).unwrap();
    }
    let mut answers = Vec::new();
    while let Some(left) = (start + 2 * SEC).checked_sub(sim.now())
        && let Ok((from, data)) = timeout(left, sim.recv()).await
    {
        let Ok(Message::Response(tx, r)) = krpc::parse(&data, &filter()).message else {
            continue;
        };
        let n = u32::from_be_bytes(tx.0) as usize;
        if questions.get(n).is_some_and(|q| q.0.addr() == from) {
            answers.push((n, r));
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
    let whole = timeout(15 * SEC, async {
        let connect = timeout(2 * SEC, sim.connect(contact(to))).await;
        let mut s = connect.map_err(|_| None)?.map_err(|_| None)?;
        let (mut fetch, hello) = Fetch::new(want, &PeerId([7; 20]), LIMIT);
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
    // For the rest, all nodes that answered: a holder without BEP 51 may know a peer the others do not. Then the slow
    // ones again, whose answer may have come too late
    heard.retain(|h, _| !found.dicts.contains(h));
    for pass in 0..8 {
        let mut nodes = found.nodes.clone();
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
    let found = run(async { crawl(&sim(&dht), &dht, 40, true).await });
    let set = |h: &[InfoHash]| h.iter().copied().collect::<BTreeSet<_>>();
    assert!(found.hashes == set(&truth.findable));
    let all: BTreeSet<_> = found.dicts.union(&found.late).copied().collect();
    assert!(all == set(&truth.fetchable));
    let (got, there) = (found.dicts.len(), all.len());
    assert!(got * 100 >= there * 90, "{got} of {there}");
    assert!(there > 40 && there < truth.findable.len(), "{there}");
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
        let sim = sim(&dht);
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
            let sim = sim(&dht);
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
        let bits = |b: &krpc::Bloom| b.0.iter().map(|b| b.count_ones() as usize).sum::<usize>();
        let counted = bits(&r.seeds.unwrap()) + bits(&r.downloaders.unwrap());
        assert!(counted > 0 && counted <= 2 * swarm.len(), "{counted}");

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
        assert!(r.peers.is_empty() && r.seeds.is_none() && r.nodes.len() == 8);
    });
}

#[test]
fn filters_come_only_when_asked_for_and_count_no_seed_without_a_dict() {
    let dht = Dht::new(only(NodeKind::Honest, PeerKind::NoMetadata));
    let (at, hash) = holder(&dht);
    run(async {
        let sim = sim(&dht);
        let q = Query::GetPeers { info_hash: hash }.encode(&OWN, Tx([1; 4]));
        let has = |data: &[u8], key: &[u8]| data.windows(key.len()).any(|w| w == key);
        let with = raw(&sim, at, &q).await.remove(0).1;
        assert!(has(&with, &[&b"4:BFsd256:"[..], &[0; 256]].concat()));
        assert!(has(&with, b"4:BFpe256:") && !has(&with, &[0; 257]));
        let i = q.windows(11).position(|w| w == b"6:scrapei1e").unwrap();
        let plain = [&q[..i], &q[i + 11..]].concat();
        let without = raw(&sim, at, &plain).await.remove(0).1;
        assert!(has(&without, b"6:values") && !has(&without, b"4:BF"));
    });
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
        let sim = sim(&dht);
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
    let node = (0..200).find(|n| dht.map.kind(*n) == kind && n % 2 == 1);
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
    assert_eq!(all.len(), 0);
    assert!(packets >= 14, "{packets}");
    let (_, all, packets) = meet(NodeKind::Giant);
    assert!(
        packets < 5 && all.len() <= packets,
        "most are over 2,048 bytes"
    );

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
    let (_, all, packets) = meet(NodeKind::NoSamples);
    assert_eq!((samples(&all).len(), all.len(), packets), (0, 8, 16));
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
            let sim = Sim::new(1, one_way, dht.clone());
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
        let sim = sim(&dht);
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
        let sim = sim(&dht);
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
            let sim = Sim::new(1, link, dht.clone());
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
        let sim = sim(&dht);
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
    let found = run(async { crawl(&sim(&dht), &dht, 1, false).await });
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
