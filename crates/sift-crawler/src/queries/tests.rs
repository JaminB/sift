use super::*;
use crate::dial::{Dials, End, No};
use sift_core::mark::InstallKey;
use sift_net::{
    sim::{
        Link, Rng, Sim, What,
        dht::{Config, Dht, NodeKind, Patience, Question},
        run, until,
    },
    transport::Transport,
};
use sift_wire::{
    addr::Filter,
    id::{InfoHash, NodeId},
    krpc::{self, Message, Tx},
    peer::{Fetch, PeerId, Step},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{Ipv4Addr, SocketAddrV4},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

const SEC: Duration = Duration::from_secs(1);
const SAMPLE: Query = Query::SampleInfohashes {
    target: NodeId([0; 20]),
};
const FIND: Query = Query::FindNode {
    target: NodeId([0; 20]),
};

fn at(s: &str) -> Contact {
    let a: SocketAddrV4 = s.parse().unwrap();
    Filter::new(vec![]).allow(a).unwrap()
}

fn queries() -> Queries {
    Queries::new(&Budgets::default(), &InstallKey::new([7; 32]))
}

#[test]
fn a_refusal_counts_nothing_and_says_whom_it_is_about() {
    let mut q = queries();
    let (a, b) = (at("80.1.1.1:1"), at("80.1.2.1:1"));
    // The pause in the low half, the node's in the high half
    let random = u64::from(u32::MAX) << 32;
    drop(q.ask(a, &SAMPLE, false, SEC, random).unwrap());
    let Err(Wait::Pace(next)) = q.ask(b, &FIND, false, SEC, 0) else {
        panic!("the pause was not kept");
    };
    assert!(next > SEC && next <= SEC + SEC / 10, "{next:?}");
    let wait = |r: Result<Ticket, Wait>| r.err();
    let node = Some(Wait::Node(3 * SEC));
    for _ in 0..5 {
        assert_eq!(wait(q.ask(a, &FIND, false, next, 0)), node);
    }
    // The refusals moved nothing: another node may be asked at once
    drop(q.ask(b, &FIND, false, next, 0).unwrap());
    drop(q.ask(a, &FIND, false, 3 * SEC, 0).unwrap());
    let hour = Some(Wait::Node(3601 * SEC));
    assert_eq!(wait(q.ask(a, &SAMPLE, false, 9 * SEC, 0)), hour);
    q.sampled(a, 0, 9 * SEC, 0);
    drop(q.ask(a, &SAMPLE, true, 69 * SEC, 0).unwrap());
}

/// It decides how long silence counts, whose silence may be passed over, and which share of answers is expected.
#[test]
fn whether_a_node_is_known_is_passed_on() {
    let sample = |known| {
        let mut q = queries();
        let a = at("80.1.1.1:1");
        let ticket = q.ask(a, &SAMPLE, known, SEC, 0).unwrap();
        assert_eq!(ticket.is_known(), known);
        q.ask(a, &SAMPLE, known, 9 * SEC, 0).err()
    };
    assert_eq!(sample(false), Some(Wait::Node(3601 * SEC)));
    assert_eq!(sample(true), Some(Wait::Node(21_601 * SEC)));
    let mut q = queries();
    drop(q.ask(at("80.1.1.1:1"), &SAMPLE, false, SEC, 0).unwrap());
    let other = at("80.1.1.1:5");
    assert!(q.ask(other, &SAMPLE, false, 9 * SEC, 0).is_err());
    assert!(q.ask(other, &SAMPLE, true, 9 * SEC, 0).is_ok());
}

/// Everybody here loses patience at the second question within 1.5 s, and every other host shares its address.
fn touchy() -> Dht {
    Dht::new(Config {
        nodes: 400,
        sybil_nets: 1,
        peers: 300,
        both: 100,
        torrents: 300,
        interval: 60 * SEC,
        patience: Patience {
            questions: 1,
            within: Duration::from_millis(1500),
            silence: 600 * SEC,
        },
        ..Config::default()
    })
}

struct Asked {
    to: Contact,
    what: Query,
    ticket: Option<Ticket>,
}

/// A small crawler that would ask everything at once if it were let: every node for samples again and again, whoever
/// sampled a hash for its peers, and every peer for its dict. Without `polite` nothing holds it back but the rate.
async fn crawl(
    dht: &Dht,
    sim: &Sim,
    polite: bool,
    end: Duration,
) -> (usize, Vec<(SocketAddrV4, Duration)>) {
    let budgets = Budgets::default();
    let filter = Filter::new(vec![]);
    let mut q = queries();
    let mut dials = Dials::new(&budgets, [1; 20]);
    let mut rng = Rng::new(5);
    // Apart, for what is sent and must be random (SPEC 6.2)
    let mut ids = Rng::new(6);
    let own = NodeId(ids.bytes());
    let mut nodes: BTreeSet<Contact> = BTreeSet::new();
    let mut known: BTreeSet<Contact> = BTreeSet::new();
    let mut todo: VecDeque<(Duration, Contact, Query)> = VecDeque::new();
    let mut open: BTreeMap<[u8; 4], Asked> = BTreeMap::new();
    let mut peers: VecDeque<(Duration, Contact, InfoHash)> = VecDeque::new();
    let mut hashes = BTreeSet::new();
    let mut running = Vec::new();
    let mut intervals = Vec::new();
    for a in dht.bootstrap(3) {
        let c = filter.allow(a).unwrap();
        nodes.insert(c);
        todo.push_back((Duration::ZERO, c, SAMPLE));
    }
    while sim.now() < end {
        let now = sim.now();
        let mut next = now + SEC / 4;
        // Each that waits is looked at once
        for _ in 0..todo.len() {
            let (from, to, what) = todo.pop_front().unwrap();
            if from > now {
                todo.push_back((from, to, what));
                continue;
            }
            let ticket = if polite {
                match q.ask(to, &what, known.contains(&to), now, rng.number()) {
                    Ok(t) => Some(t),
                    Err(Wait::Node(until)) => {
                        todo.push_back((until, to, what));
                        continue;
                    }
                    Err(Wait::Pace(until) | Wait::Full(until)) => {
                        todo.push_front((from, to, what));
                        next = next.min(until);
                        break;
                    }
                }
            } else {
                None
            };
            let tx: [u8; 4] = ids.bytes();
            let fresh = match what {
                Query::SampleInfohashes { .. } => Query::SampleInfohashes {
                    target: NodeId(ids.bytes()),
                },
                what => what,
            };
            sim.send(to, &fresh.encode(&own, Tx(tx))).unwrap();
            // Again as soon as it is allowed
            if matches!(what, Query::SampleInfohashes { .. }) {
                todo.push_back((now + SEC, to, what));
            }
            open.insert(tx, Asked { to, what, ticket });
            if !polite {
                next = now + SEC / 100;
                break;
            }
        }
        for _ in 0..if polite { peers.len() } else { 0 } {
            let (from, to, hash) = peers.pop_front().unwrap();
            let slot = match if from > now {
                Err(No::Busy)
            } else {
                dials.dial(to, &hash, now)
            } {
                Ok(slot) => slot,
                Err(No::Never) => continue,
                Err(No::Rest(until) | No::Pace(until)) => {
                    peers.push_back((until, to, hash));
                    continue;
                }
                Err(No::Busy | No::Full) => {
                    peers.push_back((from, to, hash));
                    continue;
                }
            };
            let sim = sim.clone();
            let id = PeerId(ids.bytes());
            running.push(tokio::spawn(async move {
                let Ok(Ok(stream)) = timeout(2 * SEC, sim.connect(to)).await else {
                    return false;
                };
                let slot = slot.connected();
                let dict = fetch(stream, hash, &id).await.is_some();
                slot.end(if dict { End::Dict } else { End::NoDict });
                dict
            }));
        }
        let left = next.saturating_sub(sim.now());
        let Ok((from, data)) = timeout(left, sim.recv()).await else {
            continue;
        };
        let (tx, answer) = match krpc::parse(&data, &filter).message {
            Ok(Message::Response(tx, r)) => (tx, Some(r)),
            Ok(Message::Error(tx, _)) => (tx, None),
            _ => continue,
        };
        if open.get(&tx.0).is_none_or(|a| a.to.addr() != from) {
            continue;
        }
        let asked = open.remove(&tx.0).unwrap();
        asked.ticket.into_iter().for_each(|t| q.pace.answered(t));
        known.insert(asked.to);
        let Some(r) = answer else { continue };
        if matches!(asked.what, Query::SampleInfohashes { .. }) {
            q.sampled(asked.to, r.interval, sim.now(), rng.number() as u32);
            intervals.push((from, SEC * r.interval));
        }
        for n in r.nodes {
            // The endless nodes would fill any test
            if n.contact.addr().ip().octets()[0] != 45 && nodes.insert(n.contact) {
                todo.push_back((sim.now(), n.contact, SAMPLE));
            }
        }
        for hash in r.samples.into_iter().flat_map(|s| s.hashes) {
            if hashes.insert(hash) {
                let what = Query::GetPeers { info_hash: hash };
                todo.push_front((sim.now(), asked.to, what));
            }
        }
        if let Query::GetPeers { info_hash } = asked.what {
            peers.extend(r.peers.iter().map(|p| (Duration::ZERO, *p, info_hash)));
        }
    }
    let mut dicts = 0;
    for r in running {
        dicts += usize::from(r.await.unwrap());
    }
    (dicts, intervals)
}

async fn fetch(
    mut s: impl AsyncRead + AsyncWrite + Unpin,
    want: InfoHash,
    own: &PeerId,
) -> Option<()> {
    let whole = timeout(15 * SEC, async {
        let (mut fetch, hello) = Fetch::new(want, own, 4 << 20);
        s.write_all(&hello).await.ok()?;
        let mut buf = vec![0; 1 << 16];
        loop {
            let n = s.read(&mut buf).await.ok().filter(|n| *n > 0)?;
            match fetch.receive(&buf[..n]).ok()? {
                Step::Ask(requests) => s.write_all(&requests).await.ok()?,
                Step::Done(_) => return Some(()),
                _ => {}
            }
        }
    });
    whole.await.ok()?
}

#[test]
fn nobody_in_the_simulated_dht_is_angered() {
    let dht = touchy();
    let end = 1200 * SEC;
    let (sim, dicts, intervals) = run(async {
        let sim = Sim::new(1, Link::default(), dht.clone());
        let (dicts, intervals) = crawl(&dht, &sim, true, end).await;
        // Let the last ones arrive
        until(&sim, end + 60 * SEC).await;
        (sim, dicts, intervals)
    });
    assert_eq!(dht.angered(), []);
    let asked = dht.asked();
    assert!(!asked.iter().any(|a| a.ignored));

    // From here on by what was sent, and when it left
    let sent = sim.sent();
    let mut by_ip: BTreeMap<Ipv4Addr, Vec<Duration>> = BTreeMap::new();
    let mut by_net: BTreeMap<[u8; 3], Vec<Duration>> = BTreeMap::new();
    let mut all = Vec::new();
    for s in &sent {
        let [a, b, c, _] = s.to.ip().octets();
        match s.what {
            What::Datagram(_) => {
                by_ip.entry(*s.to.ip()).or_default().push(s.at);
                by_net.entry([a, b, c]).or_default().push(s.at);
                all.push(s.at);
            }
            What::Connect(_) | What::Bytes(..) => {}
        }
    }
    let least = |times: &BTreeMap<_, Vec<Duration>>| {
        let gaps = times
            .values()
            .flat_map(|t| t.windows(2).map(|w| w[1] - w[0]));
        gaps.min().unwrap()
    };
    assert!(least(&by_ip) >= 2 * SEC, "{:?}", least(&by_ip));
    let nets = by_net
        .values()
        .flat_map(|t| t.windows(2).map(|w| w[1] - w[0]));
    assert!(nets.min().unwrap() >= SEC / 2);
    assert!(all.windows(201).all(|w| w[200] - w[0] >= SEC));

    // Samples: never within a minute, nor within what the node asked for
    let mut said: BTreeMap<SocketAddrV4, Duration> = BTreeMap::new();
    for (node, interval) in intervals {
        let least = said.entry(node).or_insert(interval);
        *least = interval.min(*least);
    }
    let mut last: BTreeMap<SocketAddrV4, Duration> = BTreeMap::new();
    let mut again = 0;
    for a in asked
        .iter()
        .filter(|a| matches!(a.what, Question::SampleInfohashes(_)))
    {
        if let Some(before) = last.insert(a.to, a.at) {
            again += 1;
            let least = said
                .get(&a.to)
                .copied()
                .unwrap_or(21_600 * SEC)
                .max(60 * SEC);
            // Arrival, so up to 130 ms closer together than they left
            let gap = a.at - before + Duration::from_millis(130);
            assert!(gap >= least, "{gap:?} for {least:?}");
        }
    }
    assert!(again > 1000, "{again}");

    // Peers: at most eight a second to a network, one at a time to an address, and ten minutes of rest after a connection that never came about
    let mut to_net: BTreeMap<[u8; 3], Vec<Duration>> = BTreeMap::new();
    for s in sent.iter().filter(|s| matches!(s.what, What::Connect(_))) {
        let [a, b, c, _] = s.to.ip().octets();
        to_net.entry([a, b, c]).or_default().push(s.at);
    }
    for times in to_net.values() {
        assert!(times.windows(9).all(|w| w[8] - w[0] >= SEC));
    }
    let book = dht.dials();
    for (n, d) in book.iter().enumerate() {
        for e in book[n + 1..].iter().filter(|e| e.to.ip() == d.to.ip()) {
            // One that never came about has no end. The peer saw the end of any other before the next began
            let over = d.ended.is_none_or(|t| t <= e.at);
            assert!(over, "{:?} was open when {:?} came", d.kind, e.kind);
            if d.to == e.to && d.ended.is_none() && d.hash.is_none() {
                assert!(e.at - d.at >= 600 * SEC);
            }
            let twice = d.to == e.to && d.hash.is_some() && d.hash == e.hash;
            assert!(!twice, "a second try for one torrent at one peer");
        }
    }

    let sybils = asked
        .iter()
        .filter(|a| dht.node_kind(a.to) == Some(NodeKind::Sybil));
    let (sybils, all) = (sybils.count(), asked.len());
    println!(
        "{all} questions, {sybils} of them to sybils, {again} samples again, {} connections, {dicts} dicts",
        book.len()
    );
    assert!(dicts > 20, "{dicts}");
}

/// The run above proves something only if carelessness shows in this world.
#[test]
fn without_the_limits_the_same_crawler_angers_many() {
    let dht = touchy();
    run(async {
        let sim = Sim::new(1, Link::default(), dht.clone());
        crawl(&dht, &sim, false, 60 * SEC).await;
    });
    assert!(dht.angered().len() > 50, "{}", dht.angered().len());
}
