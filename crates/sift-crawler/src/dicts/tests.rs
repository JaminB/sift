use super::*;
use crate::{
    peers::Peers,
    tests::crawl::{Crawl, Fetching, filter, past},
};
use sift_core::pipe::Budget;
use sift_net::sim::{
    Link, Rng, Sim,
    dht::{Config, Dht, NodeKind, PeerKind},
    run,
};
use std::collections::BTreeMap;

const SEC: Duration = Duration::from_secs(1);

/// What a measurement gives.
#[derive(Debug)]
struct Yield {
    tally: Tally,
    /// Connections begun in the time looked at, by what there was.
    kinds: BTreeMap<Option<PeerKind>, usize>,
    /// Dicts that came, and how long they took from when a worker had the torrent, sorted.
    got: usize,
    took: Vec<Duration>,
    waiting: [usize; 3],
}

struct Plan {
    c: Config,
    tries: Tries,
    budget: Budget,
    most: u64,
    /// When fetching begins, when counting does, and the end.
    times: [Duration; 3],
}

impl Plan {
    fn new(c: Config, end: Duration) -> Self {
        Self {
            c,
            tries: ALL,
            budget: Budget::default(),
            most: u64::MAX,
            times: [Duration::ZERO, Duration::ZERO, end],
        }
    }
}

fn minus(a: Tally, b: Tally) -> Tally {
    Tally {
        torrents: a.torrents - b.torrents,
        failed: a.failed - b.failed,
        unconnected: a.unconnected - b.unconnected,
        given_up: a.given_up - b.given_up,
        dials: a.dials - b.dials,
        seconds: a.seconds - b.seconds,
        connected: a.connected - b.connected,
        dicts: a.dicts - b.dicts,
        useful: a.useful - b.useful,
        wasted: a.wasted - b.wasted,
        causes: std::array::from_fn(|n| a.causes[n] - b.causes[n]),
    }
}

fn measure(plan: Plan) -> Yield {
    let seed = plan.c.seed;
    let dht = Dht::new(plan.c);
    let b = Budgets::new(&plan.budget).unwrap();
    let [from, count, end] = plan.times;
    let (w, before, after) = run(async {
        let sim = Sim::new(seed, Link::default(), dht.clone());
        let mut w = Crawl::new(Peers::new(&b, past()), seed);
        w.small = true;
        let mut rng = Rng::new(seed ^ 0xfe7c);
        let crew = Crew::with(Arc::new(sim.clone()), &b, move || rng.bytes(), plan.tries);
        let mut f = Fetching::new(crew);
        (f.from, f.most) = (from, plan.most);
        w.fetching = Some(f);
        let nodes = dht.bootstrap(3).into_iter();
        w.d.bootstrap(nodes.map(|a| filter().allow(a).unwrap()));
        w.go(&sim, count).await;
        let before = w.fetching.as_ref().unwrap().crew.tally();
        w.go(&sim, end).await;
        let after = w.fetching.as_ref().unwrap().crew.tally();
        w.fetching.as_mut().unwrap().worker = None;
        w.fetching.as_ref().unwrap().crew.stop().await;
        (w, before, after)
    });
    let f = w.fetching.unwrap();
    for (hash, _, dict) in &f.got {
        assert_eq!(dht.dict(hash).as_ref(), Some(dict));
    }
    // What is over the limit of the spec is of no use, whatever the setting says
    let large = |g: &&(InfoHash, Duration, Vec<u8>)| g.2.len() > 4 << 20;
    let large: u64 = f.got.iter().filter(large).map(|g| g.2.len() as u64).sum();
    let mut tally = minus(after, before);
    tally.useful -= large.min(tally.useful);
    tally.wasted += large;
    let mut kinds = BTreeMap::new();
    for d in dht.dials().iter().filter(|d| (count..end).contains(&d.at)) {
        *kinds.entry(d.kind).or_default() += 1;
    }
    let late = f
        .got
        .iter()
        .filter(|(hash, took, _)| f.taken[hash] + *took >= count);
    let mut took: Vec<_> = late.map(|g| g.1).collect();
    took.sort_unstable();
    Yield {
        tally,
        kinds,
        got: took.len(),
        took,
        waiting: w.p.lengths(),
    }
}

/// The workers alone.
mod alone;

const OFF: Tries = Tries {
    repute: false,
    second: false,
    at_once: false,
    node: false,
    wait: false,
};

fn world(seed: u64) -> Config {
    Config {
        seed,
        nodes: 4000,
        torrents: 40_000,
        peers: 100_000,
        both: 2000,
        ..Config::default()
    }
}

/// More torrents wait than there are workers.
fn busy(seed: u64, tries: Tries) -> Plan {
    Plan {
        tries,
        times: [240 * SEC, 300 * SEC, 600 * SEC],
        ..Plan::new(world(seed), 600 * SEC)
    }
}

fn row(name: &str, seed: u64, plan: Plan) {
    let time = (plan.times[2] - plan.times[1]).as_secs_f64();
    let y = measure(plan);
    let t = &y.tally;
    let of = |n: u64, all: u64| n as f64 / all.max(1) as f64;
    let at = |part: usize| {
        y.took
            .get(y.took.len() * part / 100)
            .map_or(0.0, |d| d.as_secs_f64())
    };
    println!(
        "| {name} | {seed} | {:.1} | {:.2} | {:.1}% | {:.1}% | {:.2} | {:.1} | {:.1} | {} | {} | {} | {} | {:.0} | {:.0} | {} |",
        t.dials as f64 / time,
        y.got as f64 / time,
        100.0 * of(t.connected, t.dials),
        100.0 * of(t.dicts, t.dials),
        of(t.dials, t.dicts),
        at(50),
        at(90),
        t.torrents,
        t.failed,
        t.unconnected,
        t.given_up,
        t.useful as f64 / 1e6,
        t.wasted as f64 / 1e6,
        y.waiting[2],
    );
}

const HEAD: &str = "| what | seed | dials/s | dicts/s | connected | dicts of dials | dials a dict | median s | p90 s | taken | failed | none connected | given up | MB useful | MB wasted | waiting |";

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_busy() {
    println!("{HEAD}");
    let one = |f: fn(&mut Tries), mut t: Tries| {
        f(&mut t);
        t
    };
    let plans = [
        ("none", OFF),
        ("H3 alone", one(|t| t.repute = true, OFF)),
        ("H5 alone", one(|t| t.second = true, OFF)),
        ("H9 alone", one(|t| t.node = true, OFF)),
        ("H12 alone", one(|t| t.wait = true, OFF)),
        ("all", ALL),
        ("all but H3", one(|t| t.repute = false, ALL)),
        ("all but H5", one(|t| t.second = false, ALL)),
        ("all but H9", one(|t| t.node = false, ALL)),
        ("all but H12", one(|t| t.wait = false, ALL)),
    ];
    for (name, tries) in plans {
        for seed in [1, 2, 3] {
            row(name, seed, busy(seed, tries));
        }
    }
}

/// Fewer torrents than there is time for, and nobody invents any: all that is found is fetched, and what is lost is lost.
fn quiet(seed: u64, tries: Tries) -> Plan {
    let c = Config {
        node_mix: vec![(NodeKind::Honest, 85), (NodeKind::Silent, 15)],
        torrents: 4000,
        peers: 10_000,
        nodes: 2000,
        both: 500,
        ..world(seed)
    };
    Plan {
        tries,
        ..Plan::new(c, 900 * SEC)
    }
}

const SEEDS: [u64; 3] = [1, 2, 3];

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_quiet() {
    println!("{HEAD}");
    let plans = [
        ("quiet, all", ALL),
        (
            "quiet, all but H5",
            Tries {
                second: false,
                ..ALL
            },
        ),
        (
            "quiet, two at once",
            Tries {
                at_once: true,
                ..ALL
            },
        ),
        ("quiet, all but H12", Tries { wait: false, ..ALL }),
        (
            "quiet, all but H3",
            Tries {
                repute: false,
                ..ALL
            },
        ),
        (
            "quiet, all but H5 and H12",
            Tries {
                second: false,
                wait: false,
                ..ALL
            },
        ),
    ];
    for (name, tries) in plans {
        SEEDS.iter().for_each(|s| row(name, *s, quiet(*s, tries)));
    }
}

/// 128 places in every case, and 64 torrents at once where each may have two of them.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_two_at_once() {
    println!("{HEAD}");
    for wait in [true, false] {
        for (name, second, at_once, most) in [
            ("128 torrents, one", false, false, u64::MAX),
            ("64 torrents, second later", true, false, 64),
            ("64 torrents, two at once", true, true, 64),
        ] {
            for seed in SEEDS {
                let tries = Tries {
                    second,
                    at_once,
                    wait,
                    ..ALL
                };
                let plan = Plan {
                    most,
                    ..busy(seed, tries)
                };
                row(&format!("H12 {wait}: {name}"), seed, plan);
            }
        }
    }
}

/// If peers that are nodes too are up three times as often as others. That is the hypothesis, not what a DHT is like.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_nodes() {
    println!("{HEAD}");
    for (name, both, up) in [
        ("a 50th", 2000, true),
        ("a quarter", 4000, true),
        ("a quarter, no better", 4000, false),
    ] {
        for node in [true, false] {
            for seed in SEEDS {
                let mut plan = busy(seed, Tries { node, ..ALL });
                plan.c.both = both;
                if both == 4000 {
                    plan.c.peers = 16_000;
                    plan.c.torrents = 40_000;
                }
                if up {
                    for (kind, share) in &mut plan.c.both_mix {
                        match kind {
                            PeerKind::Dead => *share = 140,
                            PeerKind::Refuses => *share = 30,
                            _ => {}
                        }
                    }
                }
                row(&format!("{name} are nodes, H9 {node}"), seed, plan);
            }
        }
    }
}

/// The size limit as a setting: a dict over 4 MiB is of no use, and is asked for all the same when 16 are allowed.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_sizes() {
    println!("{HEAD}");
    for (name, most) in [("H6", 4 << 20), ("no H6", 16 << 20)] {
        for seed in SEEDS {
            let mut plan = quiet(seed, ALL);
            plan.budget.info_dict_bytes = most;
            // One torrent in 200 has a dict of 5 MB
            let mut rng = Rng::new(seed);
            let big = |_| {
                let noise = (0..5_000_000 / 8).flat_map(|_| rng.number().to_le_bytes());
                noise.collect()
            };
            plan.c.own = (0..20).map(big).collect();
            row(name, seed, plan);
        }
    }
}
