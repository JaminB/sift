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
    /// After how many seconds the wait was right again.
    healed: Option<u64>,
}

struct Plan {
    c: Config,
    tries: Tries,
    budget: Budget,
    most: u64,
    /// When fetching begins, when counting does, and the end.
    times: [Duration; 3],
    link: Link,
    /// So long took the last connections, before all of this.
    voices: Option<Duration>,
}

impl Plan {
    fn new(c: Config, end: Duration) -> Self {
        Self {
            c,
            tries: ALL,
            budget: Budget::default(),
            most: u64::MAX,
            times: [Duration::ZERO, Duration::ZERO, end],
            link: Link::default(),
            voices: None,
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
    let mut healed = None;
    let (w, before, after) = run(async {
        let sim = Sim::new(seed, plan.link, dht.clone());
        let mut w = Crawl::new(Peers::new(&b, past()), seed);
        w.small = true;
        let mut rng = Rng::new(seed ^ 0xfe7c);
        let crew = Crew::with(
            Arc::new(sim.clone()),
            &b,
            w.open.alive(),
            move || rng.bytes(),
            plan.tries,
        );
        for n in 0..plan.voices.map_or(0, |_| 256) {
            let took = plan.voices.unwrap_or_default();
            lock(&crew.0.0.inner).usual.heard(60_000 + n, took, MOST);
        }
        let mut f = Fetching::new(crew);
        (f.from, f.most) = (from, plan.most);
        w.fetching = Some(f);
        let nodes = dht.bootstrap(3).into_iter();
        w.d.bootstrap(nodes.map(|a| filter().allow(a).unwrap()));
        if plan.voices.is_some() {
            // When the wait is long enough again, counted from the first torrent
            for s in from.as_secs()..count.max(from + 600 * SEC).as_secs() {
                w.go(&sim, s as u32 * SEC).await;
                let crew = &w.fetching.as_ref().unwrap().crew;
                if lock(&crew.0.inner).usual.wait() >= MOST {
                    healed = Some(s - from.as_secs());
                    break;
                }
            }
        }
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
        healed,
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

/// The way out becomes ten times slower without a loss, as when a tunnel changes its path. Every connection takes 0.8 s, and
/// the wait of 0.4 s is what was usual before.
#[test]
fn a_way_out_that_becomes_slow_costs_little() {
    let ms = Duration::from_millis;
    let run = |voices| {
        measure(Plan {
            link: Link {
                latency: ms(380)..=ms(420),
                ..Link::default()
            },
            voices,
            ..few(13, ALL)
        })
        .tally
    };
    let (slow, before) = (run(Some(ms(80))), run(None));
    assert!(before.dicts > 100, "{before:?}");
    assert!(slow.dicts * 10 >= before.dicts * 6, "{slow:?} {before:?}");
    // Nor is a torrent called dead for it
    assert!(
        slow.failed <= before.failed * 11 / 10,
        "{slow:?} {before:?}"
    );
}

const OFF: Tries = Tries {
    repute: false,
    wait: false,
    torrent: TORRENT,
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
    if let Some(s) = y.healed {
        println!("The wait was right again after {s} s");
    }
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

/// How long a torrent may take, by when no further peer is tried.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_torrent() {
    println!("{HEAD}");
    for world in [busy, quiet] {
        for limit in [10, 20, 30, 60, 3600] {
            let torrent = limit * SEC;
            let name = format!("{limit} s");
            for s in SEEDS.into_iter().take(3) {
                row(&name, s, world(s, Tries { torrent, ..ALL }));
            }
        }
    }
}

/// 256 voices of 80 ms, and then every connection takes 0.8 s.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #23"]
fn measured_slow() {
    println!("{HEAD}");
    for world in [busy, quiet] {
        for (name, voices) in [("slow", None), ("became slow", Some(80))] {
            for s in SEEDS.into_iter().take(3) {
                let ms = Duration::from_millis;
                let mut plan = world(s, ALL);
                plan.link.latency = ms(380)..=ms(420);
                plan.voices = voices.map(ms);
                row(name, s, plan);
            }
        }
    }
}

/// What is taken over an hour and a half, when it is fetched from the start: how much of it exists. `small` says that the walk
/// has no larger share, as it is in the program once an hour is over or hashes of 2,048 networks wait.
#[test]
#[ignore = "takes minutes; its numbers are in #23"]
fn measured_taken() {
    println!(
        "| world | interval | small | from s | dicts/s | taken | exist | new that exist | waiting |"
    );
    let honest = vec![(NodeKind::Honest, 85), (NodeKind::Silent, 15)];
    for (times, small, liars, interval, end) in [
        (1, true, true, 21_600, 1500),
        (1, false, true, 21_600, 3000),
        (1, false, false, 21_600, 1500),
        (5, false, true, 21_600, 3000),
        (5, false, true, 600, 5400),
    ] {
        let one = world(1);
        let dht = Dht::new(Config {
            nodes: one.nodes * times,
            torrents: one.torrents * times,
            peers: one.peers * times,
            both: one.both * times,
            interval: Duration::from_secs(interval),
            node_mix: if liars { one.node_mix } else { honest.clone() },
            ..one
        });
        let b = Budgets::new(&Budget::default()).unwrap();
        run(async {
            let sim = Sim::new(1, Link::default(), dht.clone());
            let mut w = Crawl::new(Peers::new(&b, past()), 1);
            w.small = small;
            let mut rng = Rng::new(3);
            let random = move || rng.bytes();
            let way = Arc::new(sim.clone());
            w.fetching = Some(Fetching::new(Crew::new(way, &b, w.open.alive(), random)));
            let nodes = dht.bootstrap(3).into_iter();
            w.d.bootstrap(nodes.map(|a| filter().allow(a).unwrap()));
            let mut old = [0; 4];
            for t in (0..end).step_by(300) {
                w.go(&sim, (t + 300) * SEC).await;
                let f = w.fetching.as_ref().unwrap();
                let exist = f.taken.keys().filter(|h| dht.knows(h)).count();
                let known = w.sampled.iter().filter(|h| dht.knows(h)).count();
                let new = [f.got.len(), f.taken.len(), exist, known];
                let d: [usize; 4] = std::array::from_fn(|n| new[n] - old[n]);
                old = new;
                let rate = d[0] as f64 / 300.0;
                let waiting = w.p.lengths();
                println!(
                    "| {times}, liars {liars} | {interval} | {small} | {t} | {rate:.2} | {} | {} | {} | {waiting:?} |",
                    d[1], d[2], d[3]
                );
            }
            w.fetching.as_mut().unwrap().worker = None;
            w.fetching.as_ref().unwrap().crew.stop().await;
        });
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
