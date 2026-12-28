use super::*;
use crate::{
    budget::Budgets,
    open::{Heard, Open},
    panel::Panel,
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
    panel: Panel,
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
            panel: Panel::of_every_hash(),
        }
    }

    fn bootstrap(mut self, dht: &Dht) -> Self {
        let nodes = dht.bootstrap(3);
        self.d
            .bootstrap(nodes.into_iter().map(|a| filter().allow(a).unwrap()));
        self
    }

    /// What the loop of the crawl does. False when nobody was left.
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
                    if let Some(found) = &found {
                        self.panel.sampled(found, now, |_| false);
                    }
                    let hashes = found.into_iter().flat_map(|f| f.samples.hashes);
                    self.log.hashes.extend(hashes);
                }
                Heard::Question(_) => self.log.harvest += 1,
                Heard::Named(_) | Heard::Nothing => {}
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
        // A walk that turned in circles would find as much in the end
        let known = |c: &Contact| dht.node_kind(c.addr());
        let there = |c: &Contact| known(c).is_some_and(|k| k != NodeKind::Endless);
        let real = log.samples.iter().filter(|s| there(&s.1)).count();
        println!("{real} of them to nodes that there are");
        assert!(real < 4500, "{real} for 4,000 nodes");
        // All the honest nodes are in one /8, and one bad one answers for a whole other: it gets half of the looks, and with
        // them time that nobody else needs
        assert!(log.questions() < 70_000 && log.looks < 1800);
        assert!((found - model).abs() < 0.03, "{found} for {model}");
        assert!(good as f64 > 0.99 * truth.sampling as f64);
        // From the questions that curious nodes ask
        assert!(log.harvest > 0);
    }
}

/// SPEC 8.5, over the whole way: packets, the walk, and what a node counts for. The nodes change their samples every six hours.
#[test]
fn the_panel_stays_under_the_truth() {
    use NodeKind as N;
    for hours in [1, 7] {
        let dht = Dht::new(Config {
            nodes: 2000,
            torrents: 40_000,
            peers: 100,
            both: 0,
            node_mix: vec![(N::Honest, 700), (N::Silent, 300)],
            ..Config::default()
        });
        let truth = dht.truth(1 << 20).hashes.len() as f64;
        let w = run(async {
            let sim = Sim::new(5, Link::default(), dht.clone());
            let mut w = Walk::new(Arrival, 200, 5).bootstrap(&dht);
            assert!(w.go(&sim, hours * 3600 * SEC).await);
            w
        });
        let found = w.log.real(&dht) as f64 / truth;
        let [least, most] = w.panel.live().map(|l| l / truth);
        println!("{hours} h, {truth} hashes: found {found:.3}, estimate {least:.3} to {most:.3}");
        assert!(found <= least && least <= most && most < 1.0);
        assert!(least > 0.75, "{least}");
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
    // One of those networks is a whole /8 where everybody answers. It may not take all the time that is left, which would
    // be 180,000
    assert!(w.log.questions() < 130_000);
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
    assert_eq!((HEED, HEEDED), (21_600 * SEC, 65_536));
    assert_eq!((NAMED_BY, APART), (256, 16));
    assert_eq!((QUIET, UNANSWERED, PROBE), (10 * SEC, 10, 30 * SEC));
    assert_eq!((GONE, LOST, LOST_MOST), (60 * SEC, 60 * SEC, 3600 * SEC));
    assert_eq!((BACK, FIRST, AGAIN), (8, 64, 7200 * SEC));
    assert_eq!((FEW, NARROW), (256, 600 * SEC));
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
            (*count).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32 & 1023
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
            interval: 21_600,
            client: None,
        };
        let d = &mut self.d;
        let found = d.answered(asked, Some(r), &mut self.q, now, &mut || 0);
        assert!(found.is_none());
    }

    /// `by`, which is believed and gave samples, names these.
    fn named(&mut self, by: &str, names: &[Contact]) {
        self.named_at(by, names, SEC);
    }

    fn named_at(&mut self, by: &str, names: &[Contact], now: Duration) {
        let asked = Asked {
            at: now,
            to: at(by),
            what: Query::SampleInfohashes {
                target: NodeId([0; 20]),
            },
            tag: Step::Sample(Named {
                to: at(by),
                prefix: 0,
                by: None,
                far: 0,
                apart: false,
            }),
        };
        self.answer(&asked, names, now);
    }

    /// A known node names these when it is asked for others.
    fn looked_at(&mut self, by: Contact, names: &[Contact], now: Duration) {
        let asked = Asked {
            at: now,
            to: by,
            what: Query::FindNode {
                target: NodeId([0; 20]),
            },
            tag: Step::Look,
        };
        self.answer(&asked, names, now);
    }

    /// Asks the bootstrap node first and then for samples, and it names nobody.
    fn begun(&mut self, now: &mut Duration) {
        for _ in 0..2 {
            let asked = self.ask(now);
            self.answer(&asked, &[], *now);
        }
    }

    /// Names more than one network may name in a minute.
    fn crowd(&mut self, names: &[Contact], from: u32, now: Duration) {
        for (n, names) in (from..).zip(names.chunks(NAMED_BY.into())) {
            let by = format!("{}.{}.1.1:1", 104 + (n >> 8), n & 255);
            self.named_at(&by, names, now);
        }
    }

    /// Somebody of another network answers.
    fn elsewhere(&mut self, now: Duration) {
        self.d.heard(at("99.1.1.1:1"), now);
    }

    /// A handful of nodes is few networks, for which the bootstrap list would be asked for.
    fn enough(&mut self) {
        self.d.lost = Duration::MAX;
    }

    /// Drops everybody who waits to be asked.
    fn forget(&mut self) {
        for list in [BELIEVED, ONCE, LOOKED] {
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
    b.crowd(&names[..NAMED], 0, SEC);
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
    b.crowd(&names, 512, 100 * SEC);
    assert_eq!(b.waits(ONCE), []);
    assert_eq!(b.d.places.len(), NAMED);
    let more = names[NAMED + 7];
    b.q.sampled(more, 60, Duration::ZERO, 0);
    b.named_at("80.1.1.1:1", &[more], 100 * SEC);
    assert!(!b.d.places.contains_key(&more));
    // But for one that a known node named when it was asked for others there is a place
    let last = *b.waits(BELIEVED).last().unwrap();
    b.looked_at(at("80.1.1.1:1"), &[names[NAMED + 8]], 100 * SEC);
    assert_eq!(b.waits(LOOKED), [names[NAMED + 8]]);
    assert!(!b.d.places.contains_key(&last));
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
    assert_eq!(steps(GROWN as u32 - 1, 0), u32::from(FAR));
    // In the first minute there may be nobody else
    assert_eq!(steps(GROWN as u32 - 2, 0), 10);
    // It ends all the same. Four steps had begun when that was so
    assert_eq!(steps(0, EARLY - 4), 4);
    assert_eq!(steps(0, EARLY), u32::from(FAR));
}

/// 1,000 addresses of a /24 that name only each other could be asked for 500 s, one after the other.
#[test]
fn others_are_looked_for_while_a_crowded_network_rests() {
    let mut b = Bench::new();
    b.d.bootstrap([at("80.9.9.9:1")]);
    let mut now = SEC;
    b.begun(&mut now);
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
    b.begun(&mut now);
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
    b.enough();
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

/// SPEC 8.4: a node may want up to six hours, and gets them.
#[test]
fn a_node_that_wants_six_hours_gets_them() {
    let mut b = Bench::new();
    b.d.start([other(1)]);
    let mut now = SEC;
    let asked = b.ask(&mut now);
    b.answer(&asked, &[], now);
    assert!(b.q.rests(other(1), now + 21_599 * SEC));

    let interval = 21_600 * SEC;
    let world = || {
        Dht::new(Config {
            nodes: 100,
            node_mix: vec![(NodeKind::Honest, 1)],
            torrents: 100,
            peers: 5,
            both: 0,
            interval,
            ..Config::default()
        })
    };
    let dht = world();
    let samples = run(async {
        let sim = Sim::new(1, Link::default(), dht.clone());
        let mut w = Walk::new(Arrival, 25, 1).bootstrap(&dht);
        assert!(w.go(&sim, 25_000 * SEC).await);
        println!("{} find_node", w.log.looks);
        w.log.samples
    });
    let late = samples.iter().filter(|s| s.0 > interval).count();
    assert!(late > 50, "{late}");
    assert!(keeps_intervals(&dht, &samples, interval) > 50);
    assert!(dht.angered().is_empty());
}

/// The answers of nodes that have answered before tell the pace whether the way is free, whatever they are asked.
#[test]
fn the_pace_hears_whether_a_node_is_known() {
    let mut b = Bench::new();
    b.d.start([other(1)]);
    let mut now = SEC;
    let kinds = [false, true].map(|known| {
        loop {
            match b.next(now) {
                Next::Ask(asked, ticket) => {
                    assert_eq!(ticket.is_known(), known);
                    b.answer(&asked, &[], now);
                    break matches!(asked.tag, Step::Look);
                }
                Next::Wait(until) => now = until,
                Next::Lost => panic!("nobody is left"),
            }
        }
    });
    assert_eq!(kinds, [false, true]);
}

/// Two ports of one address: the second may be asked two seconds after the first, and is not dropped for that.
#[test]
fn who_has_to_wait_a_few_seconds_keeps_its_place() {
    let mut b = Bench::new();
    b.named("80.1.1.1:1", &[at("60.1.1.1:1"), at("60.1.1.1:2")]);
    b.d.look = Duration::MAX;
    let mut now = SEC;
    let first = b.ask(&mut now);
    let then = now;
    assert_eq!(first.to, at("60.1.1.1:1"));
    assert_eq!(b.ask(&mut now).to, at("60.1.1.1:2"));
    assert!(now >= then + 2 * SEC);
}

/// It is no secret, but it is about who was asked.
#[test]
fn nothing_is_shown_of_a_node() {
    let mut b = Bench::new();
    b.named("80.1.1.1:1", &[other(1)]);
    let named = b.d.waiting[ONCE].first_key_value().unwrap().1;
    assert_eq!(format!("{named:?}"), "Named");
    assert_eq!(format!("{:?}", Step::Sample(*named)), "Sample(Named)");
}

/// Nothing stays behind of those that were asked, or the memory would grow with every network ever named.
#[test]
fn nothing_is_left_of_nodes_that_were_asked() {
    let mut b = Bench::new();
    let names: Vec<_> = (0..50).map(other).collect();
    b.named("80.1.1.1:1", &names);
    let mut now = SEC;
    let kinds: Vec<_> = (0..53).map(|_| b.ask(&mut now).tag).collect();
    let samples = kinds.iter().filter(|k| matches!(k, Step::Sample(_)));
    assert_eq!(samples.count(), names.len());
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
    assert!(matches!(first.what, Query::FindNode { .. }) && first.to == node);
    // One packet can get lost
    b.elsewhere(now + SEC);
    b.d.silent(&first, now + 2 * SEC);
    now += 2 * SEC;
    let second = b.ask(&mut now);
    assert!(second.to == node);
    b.elsewhere(now + SEC);
    b.d.silent(&second, now + SEC);
    assert!(b.d.known.is_empty());
    // And not at once again
    let again = SEC + LOST;
    assert!(matches!(b.next(now + 2 * SEC), Next::Wait(until) if until == again));
    assert!(matches!(b.next(again), Next::Lost));
}

/// The bootstrap list is all that helps then, so it goes before what is known.
#[test]
fn the_bootstrap_list_is_asked_first() {
    let mut b = Bench::new();
    b.d.start((0..100).map(|n| other(1000 + n)));
    let list = [1, 2, 3].map(other);
    b.d.bootstrap(list);
    let mut now = SEC;
    let first = [(); 3].map(|()| b.ask(&mut now));
    assert_eq!(first.each_ref().map(|a| a.to), list);
    assert!(first.iter().all(|a| matches!(a.tag, Step::Look)));
    assert!(matches!(b.ask(&mut now).tag, Step::Sample(_)));
    b.d.bootstrap((0..1000).map(other));
    assert_eq!(b.d.first.len(), FIRST);
}

#[test]
fn a_known_node_is_forgotten_only_when_it_is_silent_twice_in_a_row() {
    let mut b = Bench::new();
    b.d.start([at("80.1.1.1:1")]);
    let mut now = SEC;
    for _ in 0..5 {
        let asked = b.ask(&mut now);
        b.elsewhere(now + SEC);
        b.d.silent(&asked, now + 2 * SEC);
        now += 10 * SEC;
        let asked = b.ask(&mut now);
        b.answer(&asked, &[], now);
    }
    assert_eq!(b.d.known.len(), 1);
    let asked = b.ask(&mut now);
    b.elsewhere(now + SEC);
    b.d.silent(&asked, now + 2 * SEC);
    assert_eq!(b.d.known.len(), 1);
    b.d.silent(&asked, now + 2 * SEC);
    assert_eq!(b.d.known.len(), 0);
}

/// When nothing gets through, it says nothing about the nodes.
#[test]
fn a_silence_counts_only_when_another_network_answered_since() {
    let known = |heard: &[(&str, Duration)]| {
        let mut b = Bench::new();
        b.d.start([at("80.1.1.1:1")]);
        let asked = b.ask(&mut (10 * SEC));
        for (from, at_) in heard {
            b.d.heard(at(from), *at_);
        }
        for _ in 0..SILENT {
            b.d.silent(&asked, 12 * SEC);
        }
        b.d.known.len()
    };
    let (before, after) = (9 * SEC, 11 * SEC);
    assert_eq!(known(&[]), 1);
    assert_eq!(known(&[("90.1.1.1:1", before)]), 1);
    assert_eq!(known(&[("90.1.1.1:1", 10 * SEC)]), 1);
    assert_eq!(known(&[("80.1.2.1:1", after)]), 1, "its own network");
    assert_eq!(known(&[("90.1.1.1:1", after)]), 0);
    // Whoever answered last does not hide the others
    assert_eq!(known(&[("90.1.1.1:1", after), ("80.1.2.1:1", after)]), 0);
    assert_eq!(known(&[("90.1.1.1:1", before), ("80.1.2.1:1", after)]), 1);
}

/// SPEC 6.5: a minute, then twice as long each time, up to an hour.
#[test]
fn the_pause_between_two_bootstraps_grows_and_no_single_network_shortens_it() {
    let mut b = Bench::new();
    let mut now = SEC;
    let mut pauses = vec![];
    let mut lost = |b: &mut Bench| {
        assert!(matches!(b.next(now), Next::Lost));
        b.d.bootstrap([]);
        let Next::Wait(until) = b.next(now) else {
            panic!("twice at once");
        };
        assert!(matches!(b.next(until - SEC / 1000), Next::Wait(u) if u == until));
        let pause = (until - now).as_secs();
        now = until;
        pause
    };
    for _ in 0..8 {
        pauses.push(lost(&mut b));
    }
    assert_eq!(pauses, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
    for n in 1..200 {
        b.d.heard(at(&format!("80.1.{n}.1:1")), SEC);
    }
    for n in 1..BACK {
        b.d.heard(at(&format!("90.{n}.1.1:1")), SEC);
    }
    b.d.unanswered = 0;
    assert_eq!(b.d.back.len(), BACK);
    // Not when it was asked for a short while ago: a way out can come and go
    b.d.heard(at("91.1.1.1:1"), b.d.lost + AGAIN - SEC);
    assert_eq!(b.d.lost_pause, LOST_MOST);
    let mut fewer = Bench::new();
    fewer.d.lost_pause = LOST_MOST;
    for n in 1..BACK {
        for _ in 0..50 {
            fewer.d.heard(at(&format!("90.{n}.1.1:1")), 9999 * SEC);
        }
    }
    assert_eq!(fewer.d.lost_pause, LOST_MOST, "too few networks");
    b.d.heard(at("91.1.1.1:1"), b.d.lost + AGAIN);
    assert_eq!(b.d.lost_pause, LOST);
    b.d.unanswered = 0;
    assert_eq!(lost(&mut b), 60);
    // The last of so many networks is enough, without one more answer
    let mut eight = Bench::new();
    eight.d.lost_pause = LOST_MOST;
    for n in 1..=BACK {
        assert_eq!(eight.d.lost_pause, LOST_MOST);
        eight.d.heard(at(&format!("90.{n}.1.1:1")), AGAIN);
    }
    assert_eq!(eight.d.lost_pause, LOST);
    // Those that answered before do not count the next time
    b.d.heard(at("91.1.1.1:1"), SEC);
    b.d.heard(at("91.1.1.1:1"), SEC);
    assert_eq!(lost(&mut b), 120);
}

/// Names that were being looked up when the way out was lost were not asked for in vain. So the list is asked for at once when
/// it is back, and the pause does not grow, but between two times there are at least 30 s.
#[test]
fn a_list_lost_with_the_way_out_is_asked_for_again_at_once() {
    assert_eq!(APART_NAMES, 30 * SEC);
    let mut b = Bench::new();
    let until = |b: &mut Bench, now| match b.next(now) {
        Next::Wait(until) => until,
        _ => panic!("a question, or the list at {now:?}"),
    };
    // The way out comes and goes every other second
    let (mut now, mut times) = (SEC, vec![]);
    while now < 601 * SEC {
        if matches!(b.next(now), Next::Lost) {
            times.push(now.as_secs());
            b.d.names_lost(now);
        }
        b.d.way_back();
        now += 2 * SEC;
    }
    let every: Vec<_> = (0..20).map(|n| 1 + 30 * n).collect();
    assert_eq!(times, every);
    // Away for longer than that
    assert!(matches!(b.next(700 * SEC), Next::Lost));
    b.d.names_lost(701 * SEC);
    assert!(matches!(b.next(800 * SEC), Next::Lost));
    // This time they were looked up, and led nowhere. The pauses are those of a line that was never lost
    b.d.bootstrap([]);
    assert_eq!(until(&mut b, 801 * SEC), 860 * SEC);
    assert!(matches!(b.next(860 * SEC), Next::Lost));
    // A look-up that takes longer than the pause of 2 minutes. The time counts from its last question, and the pause from its start
    assert!(matches!(b.next(980 * SEC), Next::Lost));
    b.d.names_lost(990 * SEC);
    assert_eq!(until(&mut b, 991 * SEC), 1020 * SEC);
    assert!(matches!(b.next(1020 * SEC), Next::Lost));
    b.d.bootstrap([]);
    assert_eq!(until(&mut b, 1021 * SEC), 1140 * SEC);
    // One that takes as long and ends by itself is one attempt too: the next pause is the double of its own, not more
    assert!(matches!(b.next(1140 * SEC), Next::Lost));
    assert!(matches!(b.next(1380 * SEC), Next::Lost));
    b.d.bootstrap([]);
    assert!(matches!(b.next(1620 * SEC), Next::Lost));
    b.d.bootstrap([]);
    assert_eq!(until(&mut b, 1621 * SEC), (1620 + 480) * SEC);
}

/// The same with nodes that are known and may all be gone: nobody waits a second time for them to be silent. If one of them
/// answers first, the list is not needed.
#[test]
fn whoever_answers_before_the_list_makes_it_needless() {
    for answers in [false, true] {
        let mut b = Bench::new();
        b.d.start((0..100).map(other));
        let mut now = SEC;
        let mut lost = 0;
        while lost == 0 {
            match b.next(now) {
                Next::Lost => lost += 1,
                Next::Wait(until) => now = until,
                Next::Ask(..) => {}
            }
        }
        b.d.way_back();
        b.d.names_lost(now);
        now += SEC;
        let asked = b.ask(&mut now);
        if answers {
            b.d.heard(asked.to, now);
        }
        now += APART_NAMES;
        assert_eq!(matches!(b.next(now), Next::Lost), !answers);
    }
}

/// The questions of before say nothing about a way out that is new.
#[test]
fn a_way_out_that_is_back_is_used_at_once() {
    let mut b = Bench::new();
    b.d.start((0..100).map(other));
    let mut now = SEC;
    for _ in 0..UNANSWERED {
        b.ask(&mut now);
    }
    now += QUIET;
    assert!(b.d.quiet(now));
    b.d.way_back();
    assert!(!b.d.quiet(now));
    assert!(matches!(b.next(now), Next::Ask(a, _) if matches!(a.tag, Step::Sample(_))));
}

/// Neither a few questions without an answer nor a few seconds are an outage.
#[test]
fn nothing_is_sampled_while_nobody_answers() {
    let mut b = Bench::new();
    b.d.start((0..100).map(other));
    let mut now = SEC;
    for _ in 1..UNANSWERED {
        b.ask(&mut now);
    }
    assert!(!b.d.quiet(SEC + 100 * QUIET));
    let last = b.ask(&mut now);
    let first = b.d.since;
    assert!(!b.d.quiet(first + QUIET - SEC / 1000) && b.d.quiet(first + QUIET));
    let waiting = b.d.places.len();
    now = first + QUIET;
    let mut looks = vec![];
    while now < first + GONE - SEC {
        match b.next(now) {
            Next::Ask(asked, _) => {
                assert!(matches!(asked.tag, Step::Look));
                b.d.silent(&asked, now);
                looks.push(now);
            }
            Next::Wait(until) => now = until,
            Next::Lost => panic!("too early"),
        }
    }
    assert!((3..10).contains(&looks.len()), "{looks:?}");
    assert!(b.d.pause == PROBE && b.d.places.len() == waiting);
    // One answer ends it
    b.answer(&last, &[], now);
    assert!(matches!(b.next(now), Next::Ask(a, _) if matches!(a.tag, Step::Sample(_))));
}

/// One that wants to be asked every minute would have more to say than all others.
#[test]
fn a_node_is_listened_to_once_in_six_hours() {
    let mut b = Bench::new();
    let answer = |b: &mut Bench, by: &str, interval, name: u32, now| {
        let node = Node {
            id: NodeId([1; 20]),
            contact: other(name),
        };
        let r = Response {
            id: NodeId([1; 20]),
            nodes: vec![node],
            samples: Some(Samples {
                hashes: vec![InfoHash([2; 20])],
                total: None,
            }),
            peers: vec![],
            interval,
            client: None,
        };
        let asked = Asked {
            at: now,
            to: at(by),
            what: Query::SampleInfohashes {
                target: NodeId([0; 20]),
            },
            tag: Step::Sample(Named {
                to: at(by),
                prefix: 0,
                by: None,
                far: 0,
                apart: false,
            }),
        };
        let found = b.d.answered(&asked, Some(r), &mut b.q, now, &mut || 0);
        assert_eq!(found.unwrap().samples.hashes.len(), 1, "they are welcome");
        b.d.places.contains_key(&other(name))
    };
    assert!(answer(&mut b, "80.1.1.1:1", 0, 1, SEC));
    assert!(!answer(&mut b, "80.1.1.1:1", 0, 2, 100 * SEC));
    assert!(!answer(&mut b, "80.1.1.1:1", 21_599, 3, 21_600 * SEC));
    assert!(answer(&mut b, "80.1.1.1:1", 0, 4, 21_601 * SEC));
    assert!(!answer(&mut b, "80.1.1.1:1", 21_600, 10, 21_701 * SEC));
    // Who waits that long is listened to each time
    assert!(answer(&mut b, "80.2.1.1:1", 21_600, 5, SEC));
    assert!(answer(&mut b, "80.2.1.1:1", 21_600, 6, SEC));
    // An address has four places and not one for each of its ports
    assert!(answer(&mut b, "80.3.1.1:1", 0, 7, SEC));
    assert!(!answer(&mut b, "80.3.1.1:5", 0, 8, SEC));
    assert!(answer(&mut b, "80.3.1.1:2", 0, 9, SEC));
}

/// Else whoever has addresses without end is listened to without end.
#[test]
fn when_too_many_were_listened_to_nobody_new_is() {
    let mut b = Bench::new();
    let last = HEEDED as u32 - 1;
    assert!((0..last).all(|n| b.d.counts(other(n), 0, SEC)));
    assert!(b.d.counts(other(last), 0, 2 * SEC), "the last place");
    assert!(!b.d.counts(other(last + 1), 0, 3 * SEC), "none is left");
    assert_eq!(b.d.heeded.len(), HEEDED);
    assert!(b.d.counts(other(last + 1), 21_600, 3 * SEC), "it waits");
    assert!(b.d.counts(other(last + 1), 0, 21_700 * SEC));
}

#[test]
fn a_network_names_so_many_a_minute() {
    let mut b = Bench::new();
    let names: Vec<_> = (0..1000).map(other).collect();
    let all = usize::from(NAMED_BY);
    b.named_at("80.1.1.1:1", &names[..100], 60 * SEC);
    // The same ones again cost nothing, nor do those for whom there is no place
    let crowded: Vec<_> = (1..=200).map(|n| at(&format!("61.1.1.{n}:1"))).collect();
    b.named_at("80.9.1.1:1", &crowded[..4], 60 * SEC);
    b.named_at("80.1.4.1:1", &crowded[4..], 60 * SEC);
    b.named_at("80.1.2.1:1", &names[..100], 61 * SEC);
    b.named_at("80.1.3.1:1", &names, 119 * SEC);
    assert_eq!(
        b.waits(ONCE),
        [&names[..100], &crowded[..4], &names[100..all]].concat()
    );
    b.named_at("80.2.1.1:1", &names[900..], 119 * SEC);
    assert_eq!(b.waits(ONCE).len(), all + 104, "another has its own");
    b.named_at("80.1.3.1:1", &names[..all + 50], 120 * SEC);
    assert_eq!(b.waits(ONCE).len(), all + 154);
}

/// SPEC 6.2, row 2. At a slow pace the next question would come before the answer to the last look.
#[test]
fn no_more_than_one_question_in_sixteen_is_a_look() {
    let mut b = Bench::new();
    b.d.start((9000..9100).map(other));
    b.forget();
    let names: Vec<_> = (0..256).map(other).collect();
    b.named_at("80.1.1.1:1", &names, SEC);
    b.d.pause = LOOK_LEAST;
    let mut now = SEC;
    let looks: Vec<_> = (0..160)
        .filter(|_| {
            b.d.unanswered = 0;
            now += SEC / 25;
            matches!(b.ask(&mut now).tag, Step::Look)
        })
        .collect();
    // When the node that is drawn may not be asked yet, it is the next question
    assert!((8..=10).contains(&looks.len()), "{looks:?}");
    assert!(looks.windows(2).all(|w| w[1] - w[0] >= APART as i32));
}

/// Whoever fills the lists decides about all questions but these.
#[test]
fn one_question_in_sixteen_goes_past_the_lists() {
    let mut b = Bench::new();
    b.d.start([other(9000)]);
    b.forget();
    let names: Vec<_> = (0..200).map(other).collect();
    b.crowd(&names, 0, SEC);
    b.crowd(&names, 256, SEC);
    assert_eq!(b.waits(BELIEVED).len(), 200);
    let mut now = SEC;
    let kinds: Vec<_> = (0..100).map(|_| b.ask(&mut now)).collect();
    let look = kinds.iter().position(|a| matches!(a.tag, Step::Look));
    assert_eq!(look, Some(APART as usize - 1));
    // Those that it names come next in the same way, one after the other
    let apart: Vec<_> = (300..310).map(other).collect();
    b.looked_at(other(9000), &apart, now);
    let next: Vec<_> = (0..64).map(|_| b.ask(&mut now).to).collect();
    let found: Vec<_> = next.iter().filter(|to| apart.contains(to)).collect();
    assert_eq!(found, [&apart[0], &apart[1], &apart[2], &apart[3]]);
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

/// The pause of before does not hold up the next look when this one helped, and a silence is no reason to slow down.
#[test]
fn a_look_that_helps_brings_the_next_one_forward() {
    let mut b = Bench::new();
    b.d.start((0..100).map(|n| other(1000 + n)));
    b.forget();
    let mut now = SEC;
    let asked = b.ask(&mut now);
    assert_eq!(b.d.look, now + LOOK);
    let names: Vec<_> = (0..HELPED as u32).map(other).collect();
    b.answer(&asked, &names, now);
    b.forget();
    assert_eq!((b.d.pause, b.d.look), (LOOK / 2, now + LOOK / 2));
    let asked = b.ask(&mut now);
    b.d.silent(&asked, now);
    assert_eq!((b.d.pause, b.d.look), (LOOK / 4, now + LOOK / 4));
}

#[test]
fn the_list_for_the_next_start_turns_over_slowly() {
    // Each in a /16 of its own: nobody is rarer than another
    let alone = |n| other(256 * n);
    let mut b = Bench::new();
    b.d.start((0..KNOWN as u32 + 5).map(alone));
    assert_eq!(b.d.known.len(), KNOWN);
    let has = |b: &Bench, c| b.d.known.iter().any(|k| k.at == c);
    let [x, y, z] = [alone(5001), alone(5002), alone(5003)];
    b.d.keep(x, 10 * SEC);
    b.d.keep(y, 10 * SEC + TURN - SEC / 1000);
    assert!(has(&b, x) && !has(&b, y) && !has(&b, alone(0)) && has(&b, alone(1)));
    b.d.keep(z, 10 * SEC + TURN);
    assert!(has(&b, z) && !has(&b, alone(1)) && b.d.known.len() == KNOWN);
    // A second one of a /16 comes in for the first, not for the oldest of all, which is the only one of its /16
    b.d.keep(other(256 * 7 + 1), 20 * SEC);
    assert!(has(&b, other(256 * 7 + 1)) && !has(&b, alone(7)) && has(&b, alone(2)));
    assert_eq!(b.d.voices.len(), KNOWN);
    // One of each /24
    let mut b = Bench::new();
    b.d.keep(at("60.1.1.1:1"), SEC);
    b.d.keep(at("60.1.1.2:1"), SEC);
    b.d.keep(at("60.1.2.1:1"), SEC);
    assert_eq!(b.d.known.len(), 2);
}

/// Two thousand hosts of eight /16s could be all that is known.
#[test]
fn whoever_is_of_a_rare_network_pushes_out_one_of_the_most_crowded() {
    let of = |b: &Bench, net: &str| {
        let its = |k: &&Known| k.at.addr().to_string().starts_with(net);
        b.d.known.iter().filter(its).count()
    };
    let mut b = Bench::new();
    // 200 of each of ten /16s
    let start = |net: u32| (0..200).map(move |n| at(&format!("70.{net}.{n}.1:1")));
    b.d.start((0..10).flat_map(start));
    assert_eq!(b.d.known.len(), KNOWN);
    // All of them at once, though only one may come in a turn otherwise
    for n in 0..500 {
        b.d.keep(at(&format!("80.{}.{}.1:1", n / 250, n % 250)), SEC);
    }
    assert_eq!(b.d.known.len(), KNOWN);
    // 2,000 places for twelve
    assert!(
        (165..=167).contains(&of(&b, "80.0.")),
        "{}",
        of(&b, "80.0.")
    );
    assert!((165..=167).contains(&of(&b, "80.1.")));
    assert!((0..10).all(|n| (165..=168).contains(&of(&b, &format!("70.{n}.")))));
    // The crowded one comes in for the oldest of its own, once in a turn
    let mut b = Bench::new();
    b.d.start(
        (0..KNOWN as u32 - 101)
            .map(|n| other(256 * n))
            .chain((0..101).map(|n| at(&format!("70.0.{n}.1:1")))),
    );
    for n in 101..200 {
        b.d.keep(at(&format!("70.0.{n}.1:1")), SEC);
    }
    let has = |b: &Bench, c: &str| b.d.known.iter().any(|k| k.at == at(c));
    assert_eq!(of(&b, "70.0."), 101);
    assert!(has(&b, "70.0.101.1:1") && !has(&b, "70.0.102.1:1") && !has(&b, "70.0.0.1:1"));
    // A bootstrap list pushes out nobody: they have not answered. Once they have, the rare one comes in
    let before: Vec<_> = b.d.known.iter().map(|k| k.at).collect();
    let rare = at("80.5.1.1:1");
    b.d.bootstrap([at("70.0.180.1:1"), rare]);
    assert!(b.d.known.iter().map(|k| k.at).eq(before));
    b.looked_at(rare, &[], SEC);
    assert!(has(&b, "80.5.1.1:1") && of(&b, "70.0.") == 100);
}

/// 256 of one /16 have no more to say than one of another.
#[test]
fn each_network_is_asked_for_others_as_often() {
    let mut b = Bench::new();
    let of = |net: u32, n: u32| (0..n).map(move |n| other(256 * net + n));
    b.d.start(of(0, 256).chain(of(1, 8)).chain(of(2, 4)).chain(of(3, 1)));
    let drawn = |b: &Bench| {
        let mut rng = Rng::new(1);
        let mut nets = [0; 4];
        let mut nodes = HashSet::new();
        for _ in 0..21_000 {
            let at = b.d.draw(&mut || rng.number()).unwrap();
            nets[(net16(at) & 255) as usize] += 1;
            nodes.insert(at);
        }
        (nets, nodes.len())
    };
    let near = |n: i32, all: i32| (n - all).abs() < all / 10;
    let (nets, nodes) = drawn(&b);
    let fair = [5250; 4];
    assert!(nets.iter().zip(fair).all(|(n, f)| near(*n, f)), "{nets:?}");
    assert_eq!(nodes, 256 + 8 + 4 + 1, "each of them has its turn");
    // Whoever is forgotten has none
    for _ in 0..252 {
        b.d.forget(0);
    }
    let n = b.d.known.iter().position(|k| net16(k.at) & 255 == 3);
    b.d.forget(n.unwrap());
    let (nets, _) = drawn(&b);
    let fair = [7000; 3];
    assert!(nets.iter().zip(fair).all(|(n, f)| near(*n, f)), "{nets:?}");
    assert_eq!((nets[3], b.d.voices.len()), (0, 3));
    assert_eq!(Bench::new().d.draw(&mut || 0), None);
}

/// A file full of a gang: they answer, so that nobody is missed.
#[test]
fn the_bootstrap_list_is_asked_for_when_few_networks_are_known() {
    let lost = |nets: u32, after: Duration| {
        let mut b = Bench::new();
        b.d.start((0..nets * 4).map(|n| other(n % 4 + 256 * (n / 4))));
        assert_eq!(b.d.voices.len(), nets as usize);
        let mut lost = vec![];
        let (mut now, end) = (SEC, SEC + after);
        while now < end {
            b.d.unanswered = 0;
            b.elsewhere(now);
            match b.next(now) {
                Next::Ask(..) => {}
                Next::Wait(until) => now = until.min(now + SEC),
                Next::Lost => {
                    lost.push((now - SEC).as_secs());
                    // As its caller does, also with nobody in it
                    b.d.bootstrap([]);
                }
            }
        }
        lost
    };
    let few = FEW as u32 - 1;
    assert!(lost(few, NARROW).is_empty());
    assert!(lost(FEW as u32, 3 * NARROW).is_empty());
    let all = lost(few, 7200 * SEC);
    let pauses: Vec<_> = all.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(all[0], NARROW.as_secs());
    // Fast at first, and never often
    assert!(
        pauses.starts_with(&[60, 120, 240, 480, 960, 1920]),
        "{pauses:?}"
    );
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
    let known = |b: &Bench| b.d.known.iter().map(|k| k.at).collect::<Vec<_>>();
    assert_eq!(known(&b), [at("80.1.1.1:1")]);
    // In a DHT of millions hardly anybody is named twice. So also one that a known node named when it was asked for others
    b.looked_at(at("80.1.1.1:1"), &[other(2)], now);
    let asked = b.ask(&mut now);
    assert_eq!(asked.to, other(2));
    b.answer(&asked, &[other(3)], now);
    let asked = b.ask(&mut now);
    assert_eq!(asked.to, other(3));
    b.answer(&asked, &[], now);
    assert_eq!(
        known(&b),
        [at("80.1.1.1:1"), other(2)],
        "but nobody further"
    );
    // The first of a /16 only
    b.looked_at(at("80.1.1.1:1"), &[other(255), other(256)], now);
    for _ in 0..2 {
        let asked = b.ask(&mut now);
        b.answer(&asked, &[], now);
    }
    assert_eq!(known(&b), [at("80.1.1.1:1"), other(2), other(256)]);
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
    b.enough();
    let node = other(1);
    b.d.bootstrap([node]);
    let mut now = SEC;
    b.begun(&mut now);
    let first = b.ask(&mut now);
    b.elsewhere(now + SEC);
    b.d.silent(&first, now + SEC);
    assert_eq!(b.d.known[0].silent, 1);
    now += 25_000 * SEC;
    b.d.look = Duration::MAX;
    b.named_at("80.1.1.1:1", &[node], now);
    let asked = b.ask(&mut now);
    assert!(matches!(asked.tag, Step::Sample(n) if n.far == 1));
    b.answer(&asked, &[], now);
    b.elsewhere(now + SEC);
    b.d.silent(&asked, now + SEC);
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
        interval: 21_600,
        client: None,
    };
    let mut b = Bench::new();
    b.d.start([other(1)]);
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
    b.enough();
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

/// A DHT of millions, for what a small one hides: where more nodes can be asked than there is time for, whoever names
/// most decides who is asked. Nothing of it is in memory, since every node is a number. It has no packets and so no emission
/// check: the walk alone is tested, and the simulator of `sift-net` does the rest.
mod crowd {
    use super::*;
    use std::{
        cmp::Reverse,
        collections::{BinaryHeap, HashSet},
        net::SocketAddrV4,
    };

    const HONEST: u32 = 2_000_000;

    fn contact(ip: u32, port: u16) -> Contact {
        let at = SocketAddrV4::new(ip.into(), port);
        filter().allow(at).unwrap()
    }

    /// Each in a /24 of its own.
    fn honest(n: u32) -> Contact {
        contact((20 << 24) + (n << 8) + 1, 6881)
    }

    /// Where nobody is, and others may be who have nothing to do with it.
    fn invented(n: u32) -> Contact {
        contact((128 << 24) + ((n % (40 << 16)) << 8) + 9, 6881)
    }

    /// Hosts that answer at four ports, want to be asked again at once, and name two of their own and 14 that they invent.
    #[derive(Debug, Clone, Copy)]
    struct Gang {
        ips: u32,
        /// Of these they have the same share each.
        net16s: u32,
        /// Two of them in different networks name the same, so that it is believed.
        agree: bool,
        /// They ask for the usual six hours.
        patient: bool,
        /// How many of their own they name. The rest of the 16 is invented.
        own: u32,
        /// How many hosts the honest nodes know of. The others come only from their own.
        seen: u32,
        /// How many of a /24. With one each of them could be known.
        dense: u32,
    }

    const PORTS: u32 = 4;
    /// Their /8, above all honest nodes.
    const GANG: u32 = 60;

    impl Gang {
        fn member(&self, n: u32) -> Contact {
            let ip = n / PORTS;
            let (net16, rest) = (ip % self.net16s, ip / self.net16s);
            let (net, host) = (rest / self.dense, rest % self.dense);
            contact(
                (GANG << 24) + (net16 << 16) + (net << 8) + 1 + host,
                1000 + (n % PORTS) as u16,
            )
        }

        fn is_in(at: Contact) -> bool {
            u32::from(at.addr().ip().octets()[0]) == GANG
        }
    }

    #[derive(PartialEq, Clone, Copy)]
    enum Kind {
        Honest,
        Gang,
        Invented,
    }

    struct Crowd {
        w: Walk,
        honest: u32,
        gang: Option<Gang>,
        /// Nothing gets through.
        down: bool,
        now: Duration,
        /// What happens next, and the questions it is about. A silence has no answer.
        events: BinaryHeap<Reverse<(Duration, u64)>>,
        asked: HashMap<u64, (Asked<Step>, Option<Ticket>)>,
        count: u64,
        /// How many each network of the gang has invented.
        invented: HashMap<u32, u32>,
        sent: Vec<(Duration, Kind, bool)>,
        lost: Vec<Duration>,
        again: HashMap<Contact, u32>,
    }

    impl Crowd {
        fn new(honest: u32, gang: Option<Gang>, seed: u64) -> Self {
            assert!((20 << 24) + (honest << 8) < GANG << 24, "no room");
            Self {
                w: Walk::new(Arrival, 200, seed),
                honest,
                gang,
                down: false,
                now: Duration::ZERO,
                events: BinaryHeap::new(),
                asked: HashMap::new(),
                count: 0,
                invented: HashMap::new(),
                sent: vec![],
                lost: vec![],
                again: HashMap::new(),
            }
        }

        fn kind(at: Contact) -> Kind {
            match at.addr().ip().octets()[0] {
                128.. => Kind::Invented,
                _ if Gang::is_in(at) => Kind::Gang,
                _ => Kind::Honest,
            }
        }

        fn answers(&self, at: Contact) -> bool {
            match Self::kind(at) {
                _ if self.down => false,
                Kind::Honest => (at.addr().ip().to_bits() >> 8) % 10 >= 4,
                Kind::Gang => true,
                Kind::Invented => false,
            }
        }

        /// Every node knows a few of all the others, members of the gang included.
        fn names(&mut self, by: Contact) -> Vec<Contact> {
            let members = self.gang.map_or(0, |g| g.ips * PORTS);
            let seen = self.gang.map_or(0, |g| g.seen * PORTS);
            let rng = &mut self.w.rng;
            match (Self::kind(by), self.gang) {
                (Kind::Gang, Some(gang)) => {
                    let net16 = by.addr().ip().to_bits() >> 16;
                    // Those who agree count alike, so that two networks soon name the same. Alone each counts in a part
                    // of its own
                    let part = if gang.agree { 0 } else { net16 * 10_007 };
                    let count = self.invented.entry(net16).or_insert(part);
                    let own: Vec<_> = (0..gang.own)
                        .map(|i| match gang.agree {
                            true => gang
                                .member((*count / (16 - gang.own).max(1) * gang.own + i) % members),
                            false => gang.member(rng.below(members.into()) as u32),
                        })
                        .collect();
                    let new = (0..(16 - gang.own).max(1)).map(|_| {
                        *count += 1;
                        invented(*count)
                    });
                    own.into_iter().chain(new).collect()
                }
                _ => {
                    let any = (0..8).map(|_| rng.below(u64::from(self.honest + seen)) as u32);
                    let who = any.map(|n| match (n.checked_sub(self.honest), self.gang) {
                        (Some(n), Some(gang)) => gang.member(n),
                        _ => honest(n),
                    });
                    who.collect()
                }
            }
        }

        fn hear(&mut self, asked: Asked<Step>, ticket: Option<Ticket>) {
            let Some(ticket) = ticket else {
                return self.w.d.silent(&asked, self.now);
            };
            self.w.q.pace.answered(ticket);
            let id = NodeId([1; 20]);
            let names = self.names(asked.to);
            let patient = self.gang.is_none_or(|g| g.patient);
            let r = Response {
                id,
                nodes: names.iter().map(|c| Node { id, contact: *c }).collect(),
                samples: None,
                peers: vec![],
                interval: if patient || !Gang::is_in(asked.to) {
                    21_600
                } else {
                    0
                },
                client: None,
            };
            let Walk { d, q, rng, .. } = &mut self.w;
            d.answered(&asked, Some(r), q, self.now, &mut || rng.number());
        }

        fn go(&mut self, end: Duration) {
            while self.now < end {
                while let Some(Reverse((at, n))) = self.events.peek().copied()
                    && at <= self.now
                {
                    self.events.pop();
                    let (asked, ticket) = self.asked.remove(&n).unwrap();
                    self.hear(asked, ticket);
                }
                let event = self.events.peek().map(|Reverse((at, _))| *at);
                let Walk { d, q, rng, .. } = &mut self.w;
                match d.next(q, self.now, &mut || rng.number()) {
                    Next::Ask(asked, ticket) => {
                        let kind = Self::kind(asked.to);
                        self.sent
                            .push((self.now, kind, matches!(asked.tag, Step::Look)));
                        if kind == Kind::Invented {
                            *self.again.entry(asked.to).or_default() += 1;
                        }
                        let answers = self.answers(asked.to);
                        let after = if answers { SEC / 10 } else { 2 * SEC };
                        self.count += 1;
                        self.events.push(Reverse((self.now + after, self.count)));
                        self.asked
                            .insert(self.count, (asked, answers.then_some(ticket)));
                    }
                    Next::Wait(until) => {
                        assert!(until > self.now, "it would turn without end");
                        self.now = event.map_or(until, |e| e.min(until)).min(end);
                    }
                    Next::Lost => {
                        self.lost.push(self.now);
                        d.bootstrap((0..5).map(|n| honest(9 + 10 * n)));
                    }
                }
            }
        }

        /// The share of the questions since then that went to honest nodes, and to invented ones.
        fn shares(&self, from: Duration) -> [f64; 2] {
            let sent = self.sent.iter().filter(|s| s.0 >= from);
            let all = sent.clone().count() as f64;
            [Kind::Honest, Kind::Invented]
                .map(|k| sent.clone().filter(|s| s.1 == k).count() as f64 / all)
        }
    }

    fn gang(ips: u32, net16s: u32) -> Gang {
        Gang {
            ips,
            net16s,
            agree: false,
            patient: false,
            own: 2,
            seen: ips,
            dense: 15,
        }
    }

    /// `cargo test --release -p sift-crawler crowd -- --ignored --nocapture`
    #[test]
    #[ignore = "takes a minute or two; its numbers are in #21"]
    fn capture_measured() {
        let agree = |g| Gang { agree: true, ..g };
        let patient = |g| Gang { patient: true, ..g };
        let own = |own, g| Gang { own, ..g };
        let sparse = |ips, net16s| {
            Some(Gang {
                own: 15,
                agree: true,
                dense: 1,
                ..gang(ips, net16s)
            })
        };
        let gangs = [
            None,
            sparse(2000, 8),
            sparse(1980, 60),
            sparse(3600, 240),
            Some(gang(60, 1)),
            Some(gang(120, 1)),
            Some(gang(240, 1)),
            Some(gang(960, 1)),
            Some(agree(gang(240, 2))),
            Some(agree(gang(960, 2))),
            Some(gang(240, 240)),
            Some(agree(gang(240, 240))),
            Some(gang(960, 240)),
            Some(agree(gang(960, 240))),
            Some(agree(gang(3600, 240))),
            Some(patient(agree(gang(960, 240)))),
            Some(own(8, agree(gang(960, 240)))),
            Some(own(15, agree(gang(960, 240)))),
            Some(own(15, agree(gang(3600, 240)))),
            Some(patient(own(8, agree(gang(3600, 240))))),
            // Whole networks in which everybody answers
            Some(own(
                15,
                Gang {
                    seen: 960,
                    ..gang(240 * 3840, 240)
                },
            )),
            Some(own(
                15,
                Gang {
                    seen: 240,
                    ..gang(3840, 1)
                },
            )),
        ];
        std::thread::scope(|s| {
            for (all, g) in [HONEST, HONEST / 10]
                .into_iter()
                .flat_map(|all| gangs.map(|g| (all, g)))
            {
                s.spawn(move || {
                let mut c = Crowd::new(all, g, 5);
                c.go(1800 * SEC);
                let [first, invented_first] = c.shares(Duration::ZERO);
                let [honest, invented] = c.shares(600 * SEC);
                let known = c.w.d.known.iter().filter(|k| Gang::is_in(k.at)).count();
                println!(
                    "{all} {g:?}: honest {:.1}% ({}) invented {:.1}% after minute 10; {:.1}% and {:.1}% in all of {} queries, {} looks; {known} of {} known are of the gang; one invented asked {:?} times at most",
                    100.0 * honest,
                    c.sent.iter().filter(|s| s.0 >= 600 * SEC && s.1 == Kind::Honest).count(),
                    100.0 * invented,
                    100.0 * first,
                    100.0 * invented_first,
                    c.sent.len(),
                    c.sent.iter().filter(|s| s.2).count(),
                    c.w.d.known.len(),
                    c.again.values().max(),
                );
            });
            }
        });
    }

    #[test]
    #[ignore = "takes a minute; its numbers are in #21"]
    fn outage_measured() {
        std::thread::scope(|s| {
            for (warm, honest) in [
                (60, 200_000),
                (1800, 200_000),
                (1800, 20_000),
                (7200, 60_000),
            ] {
                s.spawn(move || {
                    let mut c = Crowd::new(honest, None, 5);
                    let start = warm * SEC;
                    c.go(start);
                    c.lost.clear();
                    c.down = true;
                    let known = c.w.d.known.len();
                    let mut line = format!("{honest} nodes, {warm} s before, {known} known:");
                    let sent = c.sent.len();
                    for m in [1, 5, 20, 60, 240] {
                        c.go(start + m * 60 * SEC);
                        let lost: HashSet<_> = c.lost.iter().collect();
                        line += &format!(
                            " {m} min: {} known, {} lost, {} sent;",
                            c.w.d.known.len(),
                            lost.len(),
                            c.sent.len() - sent
                        );
                    }
                    c.down = false;
                    let back = c.now;
                    c.go(back + 10 * 60 * SEC);
                    let first = c
                        .sent
                        .iter()
                        .filter(|s| s.0 > back)
                        .nth(1000)
                        .map(|s| (s.0 - back).as_secs());
                    println!(
                        "{line} back: 1,000 queries after {first:?} s, {} known",
                        c.w.d.known.len()
                    );
                });
            }
        });
    }

    /// The gangs of which the old walk was the prey, and those that found ways around one of the rules: see #21. In a world of
    /// 200,000 nodes most of it does not show.
    #[test]
    fn no_gang_takes_over_the_walk() {
        let coordinated = Gang {
            own: 15,
            agree: true,
            ..gang(960, 240)
        };
        // Whole networks in which everybody answers
        let everybody = Gang {
            own: 15,
            seen: 960,
            ..gang(240 * 3840, 240)
        };
        let counted = |g| {
            let mut c = Crowd::new(HONEST, g, 5);
            c.go(900 * SEC);
            // At the start and never again: with honest nodes enough networks are known after ten minutes
            assert_eq!(c.lost, [Duration::ZERO]);
            let sent = c.sent.iter().filter(|s| s.0 >= 600 * SEC);
            let honest = sent.filter(|s| s.1 == Kind::Honest).count();
            (honest as f64, c.shares(600 * SEC)[0])
        };
        std::thread::scope(|s| {
            // One host in each /24: all of them could be known
            let sparse = Gang {
                own: 15,
                agree: true,
                dense: 1,
                ..gang(2000, 8)
            };
            let gangs = [
                None,
                Some(sparse),
                Some(gang(240, 1)),
                Some(gang(960, 240)),
                Some(coordinated),
                Some(everybody),
            ];
            let runs = gangs.map(|g| (g, s.spawn(move || counted(g))));
            let all = runs.map(|(g, run)| (g, run.join().unwrap()));
            let alone = all[0].1.0;
            for (g, (honest, share)) in all {
                // Of 2,000 hosts with a /24 each more is felt in these minutes than later
                let (least, part) = match g {
                    Some(Gang { dense: 1, .. }) => (0.9, 0.8),
                    // Whether a million hosts are among the first that are known is luck, and lasts: SPEC 8.2
                    Some(Gang { ips: 921_600, .. }) => (0.7, 0.5),
                    _ => (0.93, 0.9),
                };
                assert!(share > least, "{g:?}: {share}");
                assert!(honest > part * alone, "{g:?}: {honest} of {alone}");
            }
        });
    }

    /// Four hours in which the tunnel is up and nothing comes through it.
    #[test]
    fn an_outage_costs_no_node_and_asks_for_the_bootstrap_list_seldom() {
        let mut c = Crowd::new(20_000, None, 5);
        c.go(120 * SEC);
        let kept = |c: &Crowd| {
            let file = c.w.d.cache(&c.w.q, c.now, WALL + c.now, &key());
            Cache::read(&file, &key()).unwrap().nodes().count()
        };
        let (known, before, sent) = (c.w.d.known.len(), kept(&c), c.sent.len());
        assert!(before > 1000, "{before}");
        c.lost.clear();
        c.down = true;
        c.go(120 * SEC + 4 * 3600 * SEC);
        assert!(c.w.d.known.len() >= known && kept(&c) >= before);
        assert!((8..=9).contains(&c.lost.len()), "{:?}", c.lost);
        let sent = c.sent.len() - sent;
        assert!(sent < 1500, "{sent}");
        let again = c.sent.len();
        c.down = false;
        c.go(c.now + 300 * SEC);
        assert!(c.sent.len() - again > 1000);
    }
}
