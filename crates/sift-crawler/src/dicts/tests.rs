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

const SEC: Duration = Duration::from_secs(1);

/// What a measurement gives.
#[derive(Debug)]
struct Yield {
    tally: Tally,
    /// The longest that a connection was open, how many times pieces were asked for, and how much else was said.
    longest: Duration,
    requests: u32,
    strange: u32,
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
    let dials = dht.dials();
    let open = dials
        .iter()
        .filter_map(|d| Some(d.ended?.saturating_sub(d.at + d.delay)));
    let late = f
        .got
        .iter()
        .filter(|(hash, took, _)| f.taken[hash] + *took >= count);
    let mut took: Vec<_> = late.map(|g| g.1).collect();
    took.sort_unstable();
    Yield {
        tally,
        longest: open.max().unwrap_or_default(),
        requests: dials.iter().map(|d| d.requests).sum(),
        strange: dials.iter().map(|d| d.strange).sum(),
        got: took.len(),
        took,
        waiting: w.p.lengths(),
    }
}

/// The workers alone.
#[path = "tests/alone/tests.rs"]
mod alone;

/// A small world with one kind of peer.
fn only(kind: PeerKind) -> Config {
    Config {
        seed: 100 + kind as u64,
        nodes: 200,
        node_mix: vec![(NodeKind::Honest, 1)],
        torrents: 40,
        peers: 60,
        both: 0,
        peer_mix: vec![(kind, 1)],
        ..Config::default()
    }
}

/// Every kind of peer of the simulator: a dict comes only from one that has it, each other one is counted for what it did,
/// and none holds a connection for longer than SPEC 13 allows. The emission check reads all that was said.
#[test]
fn every_kind_of_peer_gets_what_it_deserves() {
    use PeerKind::*;
    for (kind, cause, longest) in [
        (Dead, Some(Cause::Silent), 0),
        (Refuses, Some(Cause::Refused), 0),
        (Plain, None, 15),
        (Transmission, None, 15),
        (Libtorrent, None, 15),
        (ByteByByte, None, 15),
        (Talks, None, 15),
        (Drips, Some(Cause::Slow), 6),
        (Hangs, Some(Cause::Slow), 6),
        (Closes, Some(Cause::HungUp), 1),
        (Encrypted, Some(Cause::Foreign), 1),
        (NoExtensions, Some(Cause::NoExtensions), 1),
        (NoMetadata, Some(Cause::NoMetadata), 1),
        (OtherHash, Some(Cause::OtherHash), 1),
        (WrongHash, Some(Cause::WrongHash), 15),
        (Oversized, Some(Cause::TooLarge), 1),
        (NoSize, Some(Cause::NoMetadata), 1),
        (WrongPiece, Some(Cause::Broken), 15),
        (Floods, Some(Cause::Broken), 15),
        (Resets, Some(Cause::HungUp), 15),
        (Rejects, Some(Cause::Rejected), 15),
    ] {
        let y = measure(Plan::new(only(kind), 40 * SEC));
        let t = &y.tally;
        assert!(y.longest <= longest * SEC, "{kind:?}: {:?}", y.longest);
        assert_eq!(y.strange, 0, "{kind:?}");
        match cause {
            None => assert!(y.got > 20, "{kind:?}: {t:?}"),
            Some(cause) => {
                assert_eq!(y.got, 0, "{kind:?}");
                // A few of any kind take long to connect
                let all = if longest == 0 { t.dials } else { t.connected };
                assert!(all > 20, "{kind:?}: {t:?}");
                assert_eq!(t.ended(cause), all, "{kind:?}: {t:?}");
            }
        }
        // The size is refused before anything is asked for (H6)
        let asks =
            kind.serves() || matches!(kind, WrongHash | WrongPiece | Floods | Resets | Rejects);
        assert_eq!(y.requests > 0, asks, "{kind:?}: {}", y.requests);
    }
}

fn small(seed: u64) -> Config {
    Config {
        seed,
        nodes: 1000,
        torrents: 4000,
        peers: 5000,
        both: 100,
        ..Config::default()
    }
}

#[test]
fn a_run_repeats_from_its_seed() {
    let run = |seed| format!("{:?}", measure(Plan::new(small(seed), 60 * SEC)));
    assert_eq!(run(7), run(7));
    assert_ne!(run(7), run(8));
}

/// SPEC 8.1: of 100 attempts 83 take the whole 2 s to fail and 17 last 1 s, so 128 connections make 70 attempts a second.
/// The simulator has other lengths (its kinds of peers hold a connection for what they do), and the model has to come
/// within a tenth of it.
#[test]
fn the_slot_model_fits_the_simulator() {
    let c = Config {
        peer_mix: vec![(PeerKind::Dead, 83), (PeerKind::Plain, 17)],
        ..small(11)
    };
    let slots = 128.0;
    let y = measure(Plan {
        tries: OFF,
        times: [60 * SEC, 70 * SEC, 130 * SEC],
        ..Plan::new(c, 130 * SEC)
    });
    let t = y.tally;
    let rate = t.dials as f64 / 60.0;
    let dead = 1.0 - t.connected as f64 / t.dials as f64;
    let model = slots / (dead * 2.0 + (1.0 - dead));
    assert!((rate / model - 1.0).abs() < 0.1, "{rate}, not {model}");
}

fn few(seed: u64, tries: Tries) -> Plan {
    Plan {
        tries,
        times: [60 * SEC, 60 * SEC, 120 * SEC],
        ..Plan::new(small(seed), 120 * SEC)
    }
}

/// H12, measured at length in SPEC 8.3: here only that it still pays. What H3 gives is too little for a run this short.
#[test]
fn a_shorter_wait_still_pays() {
    let dicts = |wait| measure(few(12, Tries { wait, ..OFF })).tally.dicts;
    assert!(dicts(true) * 10 > dicts(false) * 15);
}

const OFF: Tries = Tries {
    repute: false,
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

const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];
const SWITCHES: [(&str, Tries); 4] = [
    ("neither", OFF),
    (
        "H3",
        Tries {
            repute: true,
            ..OFF
        },
    ),
    ("H12", Tries { wait: true, ..OFF }),
    ("both", ALL),
];

const HEAD: &str = "| what | seed | dials/s | dicts/s | connected | dicts of dials | dials a dict | median s | p90 s | taken | failed | none connected | given up | MB useful | MB wasted | waiting |";

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_busy() {
    println!("{HEAD}");
    for (name, tries) in SWITCHES {
        SEEDS.iter().for_each(|s| row(name, *s, busy(*s, tries)));
    }
}

/// A world ten times smaller, in which the same peers come up more often.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_small() {
    println!("{HEAD}");
    for (name, tries) in SWITCHES {
        SEEDS.iter().for_each(|s| row(name, *s, few(*s, tries)));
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

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_quiet() {
    println!("{HEAD}");
    for (name, tries) in SWITCHES {
        SEEDS.iter().for_each(|s| row(name, *s, quiet(*s, tries)));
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
