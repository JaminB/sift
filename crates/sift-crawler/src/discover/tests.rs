use super::*;
use crate::{
    budget::Budgets,
    open::{Heard, Open},
};
use sift_core::pipe::Budget;
use sift_net::{
    sim::{
        Link, Rng, Sim,
        dht::{Config, Dht, NodeKind},
        run,
    },
    transport::Transport,
};
use std::collections::{BTreeSet, HashSet};
use tokio::time::timeout;

const SEC: Duration = Duration::from_secs(1);
/// Some day in 2027.
const WALL: Duration = Duration::from_secs(1_800_000_000);

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

fn filter() -> Filter {
    Filter::new(vec![])
}

fn at(s: &str) -> Contact {
    filter().allow(s.parse().unwrap()).unwrap()
}

/// One run of Sift, as far as this stage goes.
struct Walk<O = Arrival> {
    d: Discover<O>,
    q: Queries,
    open: Open<Step>,
    rng: Rng,
    log: Log,
}

#[derive(Default)]
struct Log {
    /// Requests for samples, and `find_node`.
    samples: Vec<(Duration, Contact)>,
    looks: u32,
    answers: u32,
    hashes: HashSet<InfoHash>,
    /// Hashes that strangers asked for.
    harvest: u32,
    /// The most nodes that waited to be asked.
    most: usize,
}

impl Log {
    fn questions(&self) -> usize {
        self.samples.len() + self.looks as usize
    }

    fn real(&self, dht: &Dht) -> usize {
        self.hashes.iter().filter(|h| dht.knows(h)).count()
    }
}

impl<O: Order> Walk<O> {
    fn new(order: O, queries: u32, seed: u64) -> Self {
        let budget = Budget {
            queries,
            ..Budget::default()
        };
        let mut rng = Rng::new(seed);
        Self {
            d: Discover::new(order),
            q: Queries::new(&Budgets::new(&budget).unwrap(), &key()),
            open: Open::new(NodeId(rng.bytes())),
            rng,
            log: Log::default(),
        }
    }

    fn bootstrap(mut self, dht: &Dht) -> Self {
        let nodes = dht.bootstrap(3);
        self.d
            .bootstrap(nodes.into_iter().map(|a| filter().allow(a).unwrap()));
        self
    }

    /// What the wiring of the stages (#24) will do. False when nobody was left.
    async fn go(&mut self, sim: &Sim, end: Duration) -> bool {
        let filter = filter();
        while sim.now() < end {
            let now = sim.now();
            while let Some(asked) = self.open.late(now) {
                self.d.silent(&asked, now);
            }
            let rng = &mut self.rng;
            let mut random = || rng.number();
            let wait = match self.d.next(&mut self.q, now, &mut random) {
                Next::Ask(asked, ticket) => {
                    let to = asked.to;
                    match asked.tag {
                        Step::Sample(_) => self.log.samples.push((now, to)),
                        Step::Look => self.log.looks += 1,
                    }
                    let packet = self.open.ask(asked, ticket, now, random);
                    sim.send(to, &packet).unwrap();
                    continue;
                }
                Next::Wait(until) => until,
                Next::Lost => match self.open.next() {
                    Some(until) => until,
                    None => return false,
                },
            };
            assert!(wait > now, "it would turn without end");
            self.log.most = self.log.most.max(self.d.places.len());
            let until = self.open.next().map_or(wait, |n| n.min(wait)).min(end);
            let heard = timeout(until.saturating_sub(now), sim.recv()).await;
            let Ok((from, data)) = heard else { continue };
            match self.open.hear(from, &data, &filter, &mut self.q.pace) {
                Heard::Answer(asked, answer, _) => {
                    self.log.answers += 1;
                    let now = sim.now();
                    let found = self
                        .d
                        .answered(&asked, answer, &mut self.q, now, &mut random);
                    let hashes = found.into_iter().flat_map(|f| f.samples.hashes);
                    self.log.hashes.extend(hashes);
                }
                Heard::Question(_) => self.log.harvest += 1,
                Heard::Nothing => {}
            }
        }
        true
    }
}

/// SPEC 8.1: a hash is missed with probability `exp(-20 Ns / D)`. Each world has every kind of bad node.
#[test]
fn a_sweep_finds_the_share_that_the_model_gives() {
    for (seed, torrents) in [(1, 20_000), (2, 40_000), (3, 80_000)] {
        let dht = Dht::new(Config {
            seed,
            nodes: 4000,
            torrents,
            peers: 100,
            both: 0,
            ..Config::default()
        });
        let truth = dht.truth(1 << 20);
        let log = run(async {
            let sim = Sim::new(seed, Link::default(), dht.clone());
            let mut w = Walk::new(Arrival, 200, seed).bootstrap(&dht);
            assert!(w.go(&sim, 600 * SEC).await);
            w.log
        });
        let all = truth.hashes.len() as f64;
        let found = log.real(&dht) as f64 / all;
        let model = 1.0 - (-20.0 * truth.sampling as f64 / all).exp();
        let asked: BTreeSet<_> = log.samples.iter().map(|s| s.1).collect();
        let samples = |c: &&Contact| dht.node_kind(c.addr()).is_some_and(NodeKind::samples);
        let good = asked.iter().filter(samples).count();
        println!(
            "{all} hashes, {} nodes with samples, {good} of them asked: model {model:.3}, found {found:.3} after {} questions, {} of them find_node; at most {} waited",
            truth.sampling,
            log.questions(),
            log.looks,
            log.most,
        );
        assert!((found - model).abs() < 0.03, "{found} for {model}");
        assert!(good as f64 > 0.99 * truth.sampling as f64);
        // From the questions that curious nodes ask
        assert!(log.harvest > 0);
    }
}

/// Every request for samples to one node comes at least its interval after the one before.
fn keeps_intervals(dht: &Dht, samples: &[(Duration, Contact)], interval: Duration) -> usize {
    let mut last = BTreeMap::new();
    let mut again = 0;
    for (now, to) in samples {
        // One that says 0 is asked after the least there is
        let least = match dht.node_kind(to.addr()) {
            Some(NodeKind::LyingInterval) => 60 * SEC,
            _ => interval,
        };
        if let Some(before) = last.insert(*to, *now) {
            assert!(
                *now - before >= least,
                "asked again after {:?}",
                *now - before
            );
            again += 1;
        }
    }
    again
}

#[test]
fn a_restart_goes_on_from_the_cache_and_asks_nobody_too_early() {
    let interval = 600 * SEC;
    // The world's clock starts with each run, so each gets its own, which is the same
    let [dht, later] = [(); 2].map(|()| {
        Dht::new(Config {
            nodes: 1500,
            torrents: 3000,
            peers: 100,
            both: 0,
            interval,
            ..Config::default()
        })
    });
    let (samples, first, looks) = run(async {
        let link = Link {
            lost_per_mille: 20,
            ..Link::default()
        };
        let sim = Sim::new(1, link.clone(), dht.clone());
        let mut w = Walk::new(Arrival, 200, 1).bootstrap(&dht);
        w.q.resume(None, WALL);
        let end = 50 * SEC;
        assert!(w.go(&sim, end).await);
        let file = w.d.cache(&w.q, sim.now(), WALL + sim.now(), &key());
        let first = w.log.samples.len();
        let mut samples = w.log.samples;

        // Nobody but the nodes of the file, and 100 s passed in between
        let off = end + 100 * SEC;
        let sim = Sim::new(2, link, later.clone());
        let mut w = Walk::new(Arrival, 200, 2);
        let cache = Cache::read(&file, &key()).unwrap();
        w.q.resume(Some(&cache), WALL + off);
        w.d.start(cached(&cache, &filter()));
        assert!(
            w.go(&sim, 1500 * SEC).await,
            "nobody was left: DNS would be asked"
        );
        let second = w.log.samples.iter().map(|(now, to)| (*now + off, *to));
        samples.extend(second);
        (samples, first, w.log.looks)
    });
    assert!(first > 100, "{first}");
    // All that were known had been asked just before, so it began with `find_node`
    assert!(looks > 0);
    let again = keeps_intervals(&dht, &samples, interval);
    assert!(again > 1000, "{again}");
    assert!(dht.angered().is_empty() && later.angered().is_empty());
    let asked: HashSet<_> = samples.iter().map(|s| s.1).collect();
    let truth = dht.truth(1 << 20);
    let samples = |c: &&Contact| dht.node_kind(c.addr()).is_some_and(NodeKind::samples);
    assert!(asked.iter().filter(samples).count() as f64 > 0.99 * truth.sampling as f64);
}

/// Most of the nodes are bad, and whole networks of them name only each other.
#[test]
fn hostile_nodes_do_not_take_the_walk_away() {
    use NodeKind as N;
    let bad = [
        N::Invents,
        N::Endless,
        N::LyingId,
        N::LyingInterval,
        N::PrivateNodes,
        N::WrongTx,
        N::WrongSource,
        N::Giant,
        N::Malformed,
    ];
    let mix = bad.map(|k| (k, 60)).into_iter();
    let dht = Dht::new(Config {
        nodes: 3000,
        sybil_nets: 8,
        node_mix: mix.chain([(N::Honest, 300), (N::Silent, 160)]).collect(),
        torrents: 3000,
        peers: 100,
        both: 0,
        ..Config::default()
    });
    let truth = dht.truth(1 << 20);
    let w = run(async {
        let sim = Sim::new(1, Link::default(), dht.clone());
        let mut w = Walk::new(Arrival, 200, 1).bootstrap(&dht);
        assert!(w.go(&sim, 900 * SEC).await);
        w
    });
    let real = w.log.real(&dht) as f64 / truth.findable.len() as f64;
    println!(
        "{real:.3} of what can be found, {} questions, {} invented, at most {} waited",
        w.log.questions(),
        w.log.hashes.len() - w.log.real(&dht),
        w.log.most
    );
    assert!(real > 0.95, "{real}");
    assert!(w.log.most <= NAMED && w.d.known.len() <= KNOWN);
    for (_, to) in &w.log.samples {
        assert!(
            !dht.is_decoy(to.addr()),
            "a name from an answer that was not one"
        );
    }
    assert!(dht.angered().is_empty());
    keeps_intervals(&dht, &w.log.samples, 3600 * SEC);
}

#[test]
fn a_run_repeats_exactly_from_its_seed() {
    let once = |seed| {
        let dht = Dht::new(Config {
            nodes: 1000,
            sybil_nets: 1,
            ..Config::default()
        });
        run(async {
            let sim = Sim::new(3, Link::default(), dht.clone());
            let mut w = Walk::new(Arrival, 200, seed).bootstrap(&dht);
            w.go(&sim, 60 * SEC).await;
            sim.sent()
        })
    };
    let first = once(1);
    assert!(first.len() > 1000);
    assert!(first == once(1), "two runs differ");
    assert!(first != once(2));
}

/// If one of these has to change, SPEC 8.2 and 13 change with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!((NAMED, NAMED_NET), (65_536, 4));
    assert_eq!((FAR, GROWN, EARLY), (2, 500, 5000));
    assert_eq!((KNOWN, TURN), (2000, 5 * SEC));
    assert_eq!((LOOK, SILENT), (SEC, 2));
    assert_eq!(nodes::LONGEST, 25_702_154);
}

/// Without a network, to put answers in by hand.
struct Bench {
    d: Discover,
    q: Queries,
    count: u64,
}

impl Bench {
    fn new() -> Self {
        Self {
            d: Discover::new(Arrival),
            q: Queries::new(&Budgets::default(), &key()),
            count: 0,
        }
    }

    fn next(&mut self, now: Duration) -> Next {
        let count = &mut self.count;
        let mut random = || {
            *count += 1;
            // No pause, and no more than the least of every other time
            *count % 1000
        };
        self.d.next(&mut self.q, now, &mut random)
    }

    /// The next to be asked, some time from now on.
    fn ask(&mut self, now: &mut Duration) -> Asked<Step> {
        loop {
            match self.next(*now) {
                Next::Ask(asked, _) => return asked,
                Next::Wait(until) => *now = until,
                Next::Lost => panic!("nobody is left"),
            }
        }
    }

    fn answer(&mut self, asked: &Asked<Step>, names: &[Contact], now: Duration) {
        let node = |c: &Contact| Node {
            id: NodeId([0xab; 20]),
            contact: *c,
        };
        let r = Response {
            id: NodeId([1; 20]),
            nodes: names.iter().map(node).collect(),
            samples: None,
            peers: vec![],
            seeds: None,
            downloaders: None,
            interval: 21_600,
            client: None,
        };
        let d = &mut self.d;
        let found = d.answered(asked, Some(r), &mut self.q, now, &mut || 0);
        assert!(found.is_none());
    }

    /// `by`, which is believed, names these.
    fn named(&mut self, by: &str, names: &[Contact]) {
        self.named_at(by, names, SEC);
    }

    fn named_at(&mut self, by: &str, names: &[Contact], now: Duration) {
        let asked = Asked {
            to: at(by),
            what: Query::FindNode {
                target: NodeId([0; 20]),
            },
            tag: Step::Look,
        };
        self.answer(&asked, names, now);
    }

    /// Drops everybody who waits to be asked.
    fn forget(&mut self) {
        for list in [BELIEVED, ONCE] {
            while let Some((n, _)) = self.d.waiting[list].first_key_value() {
                self.d.take(list, *n);
            }
        }
    }

    fn waits(&self, list: usize) -> Vec<Contact> {
        self.d.waiting[list].values().map(|n| n.to).collect()
    }
}

/// Address number `n`, each in a network of its own.
fn other(n: u32) -> Contact {
    let ip = std::net::Ipv4Addr::from_bits((60 << 24) + (n << 8) + 1);
    filter()
        .allow(std::net::SocketAddrV4::new(ip, 6881))
        .unwrap()
}

#[test]
fn a_node_that_two_networks_name_goes_first() {
    let mut b = Bench::new();
    b.named("80.1.1.1:1", &[other(1), other(2), other(3)]);
    assert_eq!(b.waits(ONCE), [other(1), other(2), other(3)]);
    // The same network says nothing new, also from another /24
    b.named("80.1.2.1:1", &[other(2)]);
    assert_eq!(b.waits(BELIEVED), []);
    b.named("80.2.1.1:1", &[other(3)]);
    assert_eq!(b.waits(BELIEVED), [other(3)]);
    assert_eq!(b.waits(ONCE), [other(1), other(2)]);
    let mut now = SEC;
    let order = [(); 3].map(|()| b.ask(&mut now).to);
    assert_eq!(order, [other(3), other(1), other(2)]);
}

/// Told by the interval table, which outlives the run.
#[test]
fn a_node_that_answered_before_needs_nobodys_word() {
    let mut b = Bench::new();
    let met = other(1);
    b.q.sampled(met, 60, SEC, 0);
    b.named_at("80.1.1.1:1", &[met], 60 * SEC);
    assert!(b.d.places.is_empty(), "its interval is not over");
    b.named_at("80.1.1.1:1", &[met], 61 * SEC);
    assert_eq!(b.waits(BELIEVED), [met]);
}

#[test]
fn a_network_gets_four_places() {
    let mut b = Bench::new();
    let names: Vec<_> = (1..=9).map(|n| at(&format!("60.1.1.{n}:1"))).collect();
    b.named("80.1.1.1:1", &names);
    assert_eq!(b.waits(ONCE), names[..4]);
    let mut now = SEC;
    b.ask(&mut now);
    b.named("80.1.1.1:1", &names[5..]);
    assert_eq!(b.waits(ONCE), [&names[1..4], &names[5..6]].concat());
}

#[test]
fn the_list_is_bounded_and_the_believed_have_a_place_in_it() {
    let mut b = Bench::new();
    let names: Vec<_> = (0..NAMED as u32 + 10).map(other).collect();
    b.named("80.1.1.1:1", &names);
    assert_eq!(b.d.places.len(), NAMED);
    let latest = names[NAMED - 1];
    assert_eq!(b.waits(ONCE).last(), Some(&latest));
    // One that answered before, for the latest that nobody else named
    let met = names[NAMED + 5];
    b.q.sampled(met, 60, Duration::ZERO, 0);
    b.named_at("80.1.1.1:1", &[met], 100 * SEC);
    assert_eq!(b.waits(BELIEVED), [met]);
    assert_eq!(b.d.places.len(), NAMED);
    assert!(!b.d.places.contains_key(&latest));
    // Nobody is dropped for more of the others, nor when all are believed
    b.named("80.1.1.1:1", &[names[NAMED + 6]]);
    assert_eq!(b.d.places.len(), NAMED);
    b.named("80.2.1.1:1", &names);
    assert_eq!(b.waits(ONCE), []);
    assert_eq!(b.d.places.len(), NAMED);
    let more = names[NAMED + 7];
    b.q.sampled(more, 60, Duration::ZERO, 0);
    b.named_at("80.1.1.1:1", &[more], 100 * SEC);
    assert!(!b.d.places.contains_key(&more));
    let nets: usize = b.d.nets.values().map(|n| usize::from(*n)).sum();
    assert_eq!(nets, NAMED);
}

/// Each names the next and nobody else does.
#[test]
fn a_chain_of_strangers_ends() {
    let steps = |known: u32, asked| {
        let mut b = Bench::new();
        for n in 0..known {
            b.d.keep(other(1000 + n), SEC);
        }
        b.d.asked = asked;
        b.named("80.1.1.1:1", &[other(0)]);
        let mut now = SEC;
        let mut steps = 0;
        while steps < 10 {
            let asked = b.ask(&mut now);
            if matches!(asked.tag, Step::Look) {
                break;
            }
            assert_eq!(asked.to, other(steps));
            steps += 1;
            b.answer(&asked, &[other(steps)], now);
        }
        steps
    };
    // The one that named the first is known too
    assert_eq!(steps(GROWN as u32 - 1, 0), FAR.into());
    // In the first minute there may be nobody else
    assert_eq!(steps(GROWN as u32 - 2, 0), 10);
    // It ends all the same. Four steps had begun when that was so
    assert_eq!(steps(0, EARLY - 4), 4);
    assert_eq!(steps(0, EARLY), FAR.into());
}

/// 1,000 addresses of a /24 that name only each other could be asked for 500 s, one after the other.
#[test]
fn others_are_looked_for_while_a_crowded_network_rests() {
    let mut b = Bench::new();
    b.d.bootstrap([at("80.9.9.9:1")]);
    let mut now = SEC;
    let first = b.ask(&mut now);
    b.answer(&first, &[], now);
    let names: Vec<_> = (1..=4).map(|n| at(&format!("60.1.1.{n}:1"))).collect();
    b.named("80.1.1.1:1", &names);
    let kinds: Vec<_> = (0..5).map(|_| b.ask(&mut now)).collect();
    assert!(kinds.iter().any(|a| matches!(a.tag, Step::Look)));
    let asked: Vec<_> = kinds.iter().map(|a| a.to).collect();
    assert!(names.iter().filter(|n| asked.contains(n)).count() >= 3);
}

/// Half a second for the network, and not the second until the next look.
#[test]
fn whoever_rests_is_asked_as_soon_as_it_may_be() {
    let mut b = Bench::new();
    b.d.bootstrap([at("80.9.9.9:1")]);
    let mut now = SEC;
    let first = b.ask(&mut now);
    b.answer(&first, &[], now);
    now += 5 * SEC;
    let look = b.ask(&mut now);
    assert!(matches!(look.tag, Step::Look));
    let two = [at("60.1.1.1:1"), at("60.1.1.2:1")];
    b.answer(&look, &two, now);
    assert_eq!(b.ask(&mut now).to, two[0]);
    let then = now;
    assert_eq!(b.ask(&mut now).to, two[1]);
    assert!(now >= then + SEC / 2 && now < then + SEC * 9 / 10);
}

/// SPEC 8.4: six hours after a silence of a node that answered before in this run, and an hour after any other.
#[test]
fn the_silence_of_a_node_that_answered_counts_in_full() {
    let mut b = Bench::new();
    let node = other(1);
    b.d.start([node]);
    let mut now = SEC;
    let first = b.ask(&mut now);
    assert!(b.q.rests(node, now + 3599 * SEC) && !b.q.rests(node, now + 3900 * SEC));
    b.answer(&first, &[], now);
    now += 25_000 * SEC;
    b.d.look = Duration::MAX;
    b.named_at("80.1.1.1:1", &[node], now);
    let again = b.ask(&mut now);
    assert!(again.to == node && matches!(again.tag, Step::Sample(_)));
    assert!(b.q.rests(node, now + 21_599 * SEC));
}

/// Nothing stays behind of those that were asked, or the memory would grow with every network ever named.
#[test]
fn nothing_is_left_of_nodes_that_were_asked() {
    let mut b = Bench::new();
    let names: Vec<_> = (0..50).map(other).collect();
    b.named("80.1.1.1:1", &names);
    let mut now = SEC;
    for _ in &names {
        assert!(matches!(b.ask(&mut now).tag, Step::Sample(_)));
    }
    assert!(b.d.places.is_empty() && b.d.nets.is_empty() && b.d.resting.is_empty());
}

#[test]
fn dns_may_be_asked_only_when_nobody_is_known() {
    let mut b = Bench::new();
    assert!(matches!(b.next(SEC), Next::Lost));
    let node = at("80.1.1.1:1");
    b.d.bootstrap([node, node]);
    assert_eq!(b.d.known.len(), 1);
    let mut now = SEC;
    let first = b.ask(&mut now);
    assert!(matches!(first.what, Query::SampleInfohashes { .. }) && first.to == node);
    // One packet can get lost
    b.d.silent(&first, now);
    let second = b.ask(&mut now);
    assert!(matches!(second.what, Query::FindNode { .. }) && second.to == node);
    assert!(!matches!(b.next(now), Next::Lost));
    b.d.silent(&second, now);
    assert!(matches!(b.next(now), Next::Lost));
}

#[test]
fn a_known_node_is_forgotten_only_when_it_is_silent_twice_in_a_row() {
    let mut b = Bench::new();
    b.d.start([at("80.1.1.1:1")]);
    let mut now = SEC;
    for _ in 0..5 {
        let asked = b.ask(&mut now);
        b.d.silent(&asked, now);
        let asked = b.ask(&mut now);
        b.answer(&asked, &[], now);
    }
    assert_eq!(b.d.known.len(), 1);
}

/// The next `find_node` comes sooner when the last one helped.
#[test]
fn the_pause_between_two_looks_follows_what_they_bring() {
    let mut b = Bench::new();
    b.d.start((0..100).map(|n| other(1000 + n)));
    b.forget();
    let mut now = SEC;
    for n in 0..12 {
        let asked = b.ask(&mut now);
        let names: Vec<_> = (0..HELPED as u32).map(|i| other(n * 10 + i)).collect();
        b.answer(&asked, &names, now);
        b.forget();
    }
    assert_eq!(b.d.pause, LOOK_LEAST);
    for _ in 0..12 {
        let asked = b.ask(&mut now);
        b.answer(&asked, &[other(1), other(2), other(3)], now);
        b.forget();
    }
    assert_eq!(b.d.pause, LOOK);
    let before = b.ask(&mut now);
    let then = now;
    b.answer(&before, &[], now);
    b.ask(&mut now);
    assert!(now >= then + LOOK);
}

#[test]
fn the_list_for_the_next_start_turns_over_slowly() {
    let mut b = Bench::new();
    b.d.start((0..KNOWN as u32 + 5).map(other));
    assert_eq!(b.d.known.len(), KNOWN);
    let has = |b: &Bench, c| b.d.known.iter().any(|k| k.at == c);
    let [x, y, z] = [other(5001), other(5002), other(5003)];
    b.d.keep(x, 10 * SEC);
    b.d.keep(y, 10 * SEC + TURN - SEC / 1000);
    assert!(has(&b, x) && !has(&b, y) && !has(&b, other(0)) && has(&b, other(1)));
    b.d.keep(z, 10 * SEC + TURN);
    assert!(has(&b, z) && !has(&b, other(1)) && b.d.known.len() == KNOWN);
    // One of each /24
    let mut b = Bench::new();
    b.d.keep(at("60.1.1.1:1"), SEC);
    b.d.keep(at("60.1.1.2:1"), SEC);
    b.d.keep(at("60.1.2.1:1"), SEC);
    assert_eq!(b.d.known.len(), 2);
}

/// Only those whose answers nobody doubts: one that a single node named may be anybody's invention.
#[test]
fn who_is_only_named_once_is_not_kept_for_the_next_start() {
    let mut b = Bench::new();
    b.named("80.1.1.1:1", &[other(1)]);
    let mut now = SEC;
    let asked = b.ask(&mut now);
    assert_eq!(asked.to, other(1));
    b.answer(&asked, &[], now);
    let known: Vec<_> = b.d.known.iter().map(|k| k.at).collect();
    assert_eq!(known, [at("80.1.1.1:1")]);
}

/// A bootstrap list says that they answer, and nothing more.
#[test]
fn only_nodes_that_answered_are_kept_for_the_next_start() {
    let mut b = Bench::new();
    let kept = |b: &Bench| {
        let file = b.d.cache(&b.q, SEC, WALL, &key());
        cached(&Cache::read(&file, &key()).unwrap(), &filter())
    };
    let [one, near, far] = ["80.1.1.1:1", "80.1.1.2:1", "80.1.2.1:1"].map(at);
    b.d.bootstrap([one, near, far]);
    assert_eq!(b.d.known.len(), 3);
    assert_eq!(kept(&b), []);
    let mut now = SEC;
    let first = b.ask(&mut now);
    b.answer(&first, &[], now);
    assert_eq!(kept(&b), [one]);
    b.named_at("80.1.1.2:1", &[], now);
    b.named_at("80.1.2.1:1", &[], now);
    assert_eq!(kept(&b), [one, far], "one of each /24");
    // Those of the last start stay, though they did not answer yet: it may end before they can
    let mut b = Bench::new();
    b.d.start([one, near, far]);
    assert_eq!(kept(&b), [one, far]);
}

/// Somebody may name it once, when it is no longer one that is believed.
#[test]
fn any_answer_ends_the_silence_of_a_known_node() {
    let mut b = Bench::new();
    let node = other(1);
    b.d.bootstrap([node]);
    let mut now = SEC;
    let first = b.ask(&mut now);
    b.d.silent(&first, now);
    now += 4000 * SEC;
    b.d.look = Duration::MAX;
    b.named_at("80.1.1.1:1", &[node], now);
    let asked = b.ask(&mut now);
    assert!(matches!(asked.tag, Step::Sample(n) if n.far == 1));
    b.answer(&asked, &[], now);
    b.d.silent(&asked, now);
    assert!(b.d.known.iter().any(|k| k.at == node));
}

/// No interval was noted for them, and the node would be asked for peers as if it had been.
#[test]
fn samples_that_nobody_asked_for_are_left_alone() {
    let r = || Response {
        id: NodeId([1; 20]),
        nodes: vec![],
        samples: Some(Samples {
            hashes: vec![InfoHash([2; 20])],
            total: None,
        }),
        peers: vec![],
        seeds: None,
        downloaders: None,
        interval: 21_600,
        client: None,
    };
    let mut b = Bench::new();
    b.d.bootstrap([other(1)]);
    let mut now = SEC;
    let sample = b.ask(&mut now);
    let found = b.d.answered(&sample, Some(r()), &mut b.q, now, &mut || 0);
    assert!(found.is_some_and(|f| f.from == other(1) && f.samples.hashes.len() == 1));
    let look = b.ask(&mut now);
    assert!(matches!(look.tag, Step::Look));
    let found = b.d.answered(&look, Some(r()), &mut b.q, now, &mut || 0);
    assert!(found.is_none());
}

/// It keeps its time, and is believed after that.
#[test]
fn a_second_network_counts_also_for_a_node_that_rests() {
    let mut b = Bench::new();
    let [first, rests] = ["60.1.1.1:1", "60.1.1.2:1"].map(at);
    b.named("80.1.1.1:1", &[first, rests]);
    b.d.look = Duration::MAX;
    let mut now = SEC;
    assert_eq!(b.ask(&mut now).to, first);
    let Next::Wait(until) = b.next(now + SEC / 10) else {
        panic!("its network was asked just now");
    };
    b.named("80.1.9.9:1", &[rests]);
    assert!(b.d.resting.values().all(|n| n.by.is_some()));
    b.named("80.2.1.1:1", &[rests, other(1)]);
    assert!(matches!(b.next(until - SEC / 1000), Next::Ask(a, _) if a.to == other(1)));
    now = until;
    let asked = b.ask(&mut now);
    assert!(asked.to == rests && now >= until);
    assert!(matches!(asked.tag, Step::Sample(n) if n.by.is_none() && n.far == 0));
}

/// What may be contacted can have changed since the file was written.
#[test]
fn the_cache_brings_back_nodes_that_may_be_contacted() {
    let mut b = Bench::new();
    let nodes = [other(1), at("80.1.2.3:4567")];
    b.d.start(nodes);
    let file = b.d.cache(&b.q, SEC, WALL, &key());
    let cache = Cache::read(&file, &key()).unwrap();
    assert_eq!(cached(&cache, &filter()), nodes);
    let own = Filter::new(vec![*other(1).addr().ip()]);
    assert_eq!(cached(&cache, &own), nodes[1..]);
}

/// SPEC 6.5: nobody is dropped from the table, so nobody new can be asked. What needs no place in it goes on.
#[test]
fn a_full_table_of_intervals_stops_the_sampling_until_there_is_room() {
    let until = WALL.as_secs() as u32 + 1000;
    let one = |place| nodes::Interval {
        place,
        until,
        heard: 1,
    };
    let entries: Vec<_> = (0..nodes::MAX_INTERVALS as u64).map(one).collect();
    let file = nodes::write(&[], entries.into_iter(), &key());
    let cache = Cache::read(&file, &key()).unwrap();
    let mut b = Bench::new();
    b.q.resume(Some(&cache), WALL);
    b.d.start([other(1), other(2)]);
    for now in [SEC, 20 * SEC, 990 * SEC] {
        assert!(matches!(b.next(now), Next::Wait(until) if until > now));
    }
    assert_eq!(b.waits(BELIEVED).len(), 2, "they keep their places");
    let find = Query::FindNode {
        target: NodeId([0; 20]),
    };
    assert!(b.q.ask(other(3), &find, false, 990 * SEC, 0).is_ok());
    let asked = |b: &mut Bench| matches!(b.next(1011 * SEC), Next::Ask(..));
    assert!(asked(&mut b));
    assert_eq!(
        b.q.intervals(SEC, WALL).len(),
        1,
        "those that were over are gone"
    );
}

/// H10 (SPEC 8.3): whoever gave the most new hashes last time first, and for a node that was never asked the nodes near it
/// count, those with the same first 12 bits. It remembers every hash and every node, which a real one could not.
struct Richest {
    seen: HashSet<InfoHash>,
    nodes: HashMap<Contact, f64>,
    near: Vec<Option<f64>>,
}

impl Richest {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            nodes: HashMap::new(),
            near: vec![None; 1 << 12],
        }
    }
}

impl Order for Richest {
    fn choose(&mut self, waiting: &BTreeMap<u64, Named>, _: &mut dyn FnMut() -> u64) -> u64 {
        let hopes = |n: &Named| {
            let own = self.nodes.get(&n.to).copied();
            // Of a place where nobody was asked the best is hoped
            own.or(self.near[usize::from(n.prefix)]).unwrap_or(20.0)
        };
        let better = |a: (u64, f64), b: (u64, f64)| if b.1 > a.1 { b } else { a };
        let all = waiting.iter().map(|(n, named)| (*n, hopes(named)));
        all.reduce(better).unwrap().0
    }

    fn sampled(&mut self, from: &Named, hashes: &[InfoHash]) {
        let new = hashes.iter().filter(|h| self.seen.insert(**h)).count() as f64;
        self.nodes.insert(from.to, new);
        let near = &mut self.near[usize::from(from.prefix)];
        *near = Some(near.map_or(new, |old| old + (new - old) / 4.0));
    }
}

/// `cargo test --release -p sift-crawler h10 -- --ignored --nocapture`
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #21"]
fn h10_measured() {
    // Queries a second, nodes, torrents, interval, and queries in all: after as many both orders are compared
    let once = |q, all| (q, 200_000, 800_000, 21_600, all);
    let again = |q, nodes, all| (q, nodes, nodes * 10, 300, all);
    for (queries, nodes, torrents, interval, all) in [
        once(25, 20_000),
        once(200, 30_000),
        again(25, 15_000, 40_000),
        again(200, 150_000, 180_000),
    ] {
        for seed in 1..=3 {
            let world = || {
                Dht::new(Config {
                    seed,
                    nodes,
                    torrents,
                    peers: 1000,
                    both: 100,
                    interval: SEC * interval,
                    ..Config::default()
                })
            };
            async fn go<O: Order>(o: O, dht: &Dht, seed: u64, queries: u32, all: usize) -> Log {
                let sim = Sim::new(seed, Link::default(), dht.clone());
                let mut w = Walk::new(o, queries, seed).bootstrap(dht);
                while w.log.questions() < all {
                    assert!(w.go(&sim, sim.now() + SEC).await);
                    // Nobody reads them, and there are gigabytes in the end
                    sim.take_sent();
                    dht.take_asked();
                }
                w.log
            }
            // A world remembers when it was asked, and time starts anew with each run
            let arrival = run(go(Arrival, &world(), seed, queries, all));
            let dht = world();
            let richest = run(go(Richest::new(), &dht, seed, queries, all));
            for (name, log) in [("arrival", arrival), ("richest", richest)] {
                let real = log.real(&dht);
                let asked: BTreeSet<_> = log.samples.iter().map(|s| s.1).collect();
                println!(
                    "{queries}/s, {nodes} nodes, interval {interval} s, seed {seed}, {name}: {} queries, {real} hashes, {:.2} a query; {} nodes, {} invented hashes, at most {} waited",
                    log.questions(),
                    real as f64 / log.questions() as f64,
                    asked.len(),
                    log.hashes.len() - real,
                    log.most,
                );
            }
        }
    }
}
