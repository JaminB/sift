use super::*;
use crate::{
    discover::{self, Arrival, Discover, Step},
    open::{Heard, Open},
    turn::{Turn, Turns},
};
use sift_core::{
    mark::{InstallKey, Mark},
    pipe::Budget,
};
use sift_net::{
    sim::{
        Link, Rng, Sim,
        dht::{Config, Dht, Question},
        emission::Rule,
        run,
    },
    transport::Transport,
};
use sift_store::deny::{Set, View};
use sift_wire::{
    addr::Filter,
    id::NodeId,
    krpc::{Node, Samples},
};
use std::collections::HashSet;
use tokio::time::timeout;

const SEC: Duration = Duration::from_secs(1);

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

fn filter() -> Filter {
    Filter::new(vec![])
}

fn at(s: &str) -> Contact {
    filter().allow(s.parse().unwrap()).unwrap()
}

/// The store of a test.
#[derive(Default)]
struct Shelf(HashSet<InfoHash>);

impl Stored for Shelf {
    fn holds(&self, hash: &InfoHash) -> bool {
        self.0.contains(hash)
    }

    fn add(&mut self, hash: &InfoHash) {
        self.0.insert(*hash);
    }
}

fn past() -> Past<Shelf> {
    let set: Vec<u8> = Set::new(0)
        .pieces(&key())
        .iter()
        .flatten()
        .copied()
        .collect();
    let denied = View::read(&set[..], &key()).unwrap();
    Past::new(&key(), Shelf::default(), denied)
}

fn budgets(lookups: u32) -> Budgets {
    let b = Budget {
        lookups,
        ..Budget::default()
    };
    Budgets::new(&b).unwrap()
}

/// The two stages together, as the wiring (#24) will have them.
struct Crawl {
    d: Discover,
    p: Peers<Shelf>,
    q: Queries,
    open: Open<Tag>,
    turns: Turns,
    rng: Rng,
    /// Of 256 hashes, how many are looked at. The same ones in every run.
    panel: u16,
    /// Takes torrents as fast as they come, so none is dropped.
    found: Vec<(InfoHash, Vec<Contact>, u16)>,
    walked: u64,
    stored: u64,
}

#[derive(Debug, Clone, Copy)]
enum Tag {
    Walk(Step),
    Peers(Who),
}

impl Crawl {
    fn new(p: Peers<Shelf>, seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        Self {
            d: Discover::new(Arrival),
            q: Queries::new(&Budgets::default(), &key()),
            open: Open::new(NodeId(rng.bytes())),
            turns: Turns::default(),
            p,
            rng,
            panel: 256,
            found: vec![],
            walked: 0,
            stored: 0,
        }
    }

    /// The next question, or when there may be one.
    fn next(&mut self, now: Duration) -> Result<(Asked<Tag>, Ticket), Duration> {
        let mut wait = Duration::MAX;
        for turn in self.turns.order() {
            // Without H1 lookups are all there is, and have the turns of both
            let ask = match turn {
                Turn::Sampler if !self.p.sampler_first => Turn::Lookup,
                turn => turn,
            };
            let rng = &mut self.rng;
            let random = &mut || rng.number();
            let ask = if turn == Turn::Walk {
                match self.d.next(&mut self.q, now, random) {
                    discover::Next::Ask(asked, ticket) => Ok((asked.tagged(Tag::Walk), ticket)),
                    discover::Next::Wait(until) => Err(until),
                    discover::Next::Lost => Err(Duration::MAX),
                }
            } else if self.d.quiet(now) {
                Err(Duration::MAX)
            } else {
                match self.p.next(ask, &mut self.q, now, random) {
                    Next::Ask(asked, ticket) => Ok((asked.tagged(Tag::Peers), ticket)),
                    Next::Wait(until) => Err(until),
                    Next::Nothing => Err(Duration::MAX),
                }
            };
            match ask {
                Ok(ask) => {
                    self.turns.sent(turn);
                    return Ok(ask);
                }
                Err(until) => wait = wait.min(until),
            }
        }
        Err(wait)
    }

    async fn go(&mut self, sim: &Sim, end: Duration) {
        let filter = filter();
        while sim.now() < end {
            let now = sim.now();
            while let Some(asked) = self.open.late(now) {
                match asked.tag {
                    Tag::Walk(step) => self.d.silent(&asked.tagged(|_| step), now),
                    Tag::Peers(who) => self.p.silent(&asked.tagged(|_| who), now),
                }
            }
            while let Some(t) = self.p.best(now) {
                self.found.push((t.hash, t.peers.clone(), t.seen));
                // Nobody is asked about it again
                t.claim.end(End::Kept);
            }
            let wait = match self.next(now) {
                Ok((asked, ticket)) => {
                    self.walked += u64::from(matches!(asked.tag, Tag::Walk(_)));
                    let to = asked.to;
                    let rng = &mut self.rng;
                    let packet = self.open.ask(asked, ticket, now, || rng.number());
                    sim.send(to, &packet).unwrap();
                    continue;
                }
                Err(until) => until,
            };
            assert!(wait > now, "it would turn without end");
            let until = self.open.next().map_or(wait, |n| n.min(wait)).min(end);
            let heard = timeout(until.saturating_sub(now), sim.recv()).await;
            let Ok((from, data)) = heard else { continue };
            let now = sim.now();
            match self.open.hear(from, &data, &filter, &mut self.q.pace) {
                Heard::Answer(asked, answer, _) => match asked.tag {
                    Tag::Walk(step) => {
                        self.p.heard(now);
                        let rng = &mut self.rng;
                        let asked = asked.tagged(|_| step);
                        let mut random = || rng.number();
                        let found = self
                            .d
                            .answered(&asked, answer, &mut self.q, now, &mut random);
                        if let Some(mut f) = found {
                            let panel = self.panel;
                            f.samples.hashes.retain(|h| u16::from(h.0[19]) < panel);
                            self.stored += self.p.found(&f, now).len() as u64;
                        }
                    }
                    Tag::Peers(who) => {
                        self.d.heard(asked.to, now);
                        self.p.answered(&asked.tagged(|_| who), answer, now);
                    }
                },
                Heard::Question(hash) => self.p.harvested(hash, now),
                Heard::Nothing => {}
            }
        }
    }

    /// Torrents that exist, with a peer that has them.
    fn real(&self, dht: &Dht) -> usize {
        let real = |(hash, peers, _): &&(InfoHash, Vec<Contact>, u16)| {
            let swarm = dht.swarm(hash);
            peers.iter().any(|p| swarm.contains(&p.addr()))
        };
        self.found.iter().filter(real).count()
    }
}

/// The numbers of H1 (SPEC 8.3).
#[derive(Debug)]
struct Yield {
    /// Hashes that exist and were asked about, and those of which a peer was found.
    hashes: usize,
    found: usize,
    /// Questions about them, and about hashes that somebody invented.
    asked: usize,
    invented: usize,
    /// The walk's questions.
    walked: u64,
    tally: Tally,
}

impl Yield {
    /// Questions about peers for each torrent that they were found of.
    fn cost(&self) -> f64 {
        self.asked as f64 / self.found as f64
    }
}

fn measure(c: Config, lookups: u32, h1: bool, lost: u32, panel: u16, end: Duration) -> Yield {
    let seed = c.seed;
    let dht = Dht::new(c);
    let w = run(async {
        let link = Link {
            lost_per_mille: lost,
            ..Link::default()
        };
        let sim = Sim::new(seed, link, dht.clone());
        let mut p = Peers::new(&budgets(lookups), past());
        if !h1 {
            sim.waive(&[Rule::NotTheSampler]);
            p = p.without_h1();
        }
        let mut w = Crawl::new(p, seed);
        w.panel = panel;
        let nodes = dht.bootstrap(3).into_iter();
        w.d.bootstrap(nodes.map(|a| filter().allow(a).unwrap()));
        w.go(&sim, end).await;
        w
    });
    // What was lost on the way is not here: the same share of all
    let about = dht.take_asked().into_iter().filter_map(|a| match a.what {
        Question::GetPeers(hash) => Some(hash),
        _ => None,
    });
    let (real, invented): (Vec<_>, Vec<_>) = about.partition(|h| dht.knows(h));
    Yield {
        hashes: real.iter().collect::<HashSet<_>>().len(),
        found: w.real(&dht),
        asked: real.len(),
        invented: invented.len(),
        walked: w.walked,
        tally: w.p.tally(),
    }
}

#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.3 and in #22"]
fn h1_measured() {
    for (nodes, torrents, panel) in [(4000, 8000, 256), (60_000, 120_000, 32)] {
        for lost in [0, 50] {
            for (h1, lookups) in [(true, 0), (true, 8), (false, 8)] {
                std::thread::scope(|s| {
                    for seed in [1, 2, 3] {
                        s.spawn(move || {
                            let c = Config {
                                seed,
                                nodes,
                                torrents,
                                peers: 20_000,
                                both: 500,
                                ..Config::default()
                            };
                            let y = measure(c, lookups, h1, lost, panel, 600 * SEC);
                            println!(
                                "{nodes} nodes, {lost} lost, H1 {h1}, {lookups} others, seed {seed}: {:.2} a torrent; {y:?}",
                                y.cost()
                            );
                        });
                    }
                });
            }
        }
    }
}

fn small(seed: u64) -> Config {
    Config {
        seed,
        nodes: 1000,
        torrents: 2000,
        peers: 5000,
        both: 100,
        ..Config::default()
    }
}

/// The bounds of SPEC 8.3, with a tenth of the packets lost on their way there and back.
#[test]
fn whoever_sampled_a_hash_finds_its_peers_with_fewer_questions() {
    for seed in [1, 2] {
        let [on, off] = [true, false].map(|h1| measure(small(seed), 8, h1, 50, 256, 150 * SEC));
        let text = format!("{on:?}\n{off:?}");
        // One in eight torrents has no peers, so 1.14 would be the best there is
        assert!(on.cost() < 2.4 && on.cost() < off.cost(), "{text}");
        assert!(
            on.found > off.found && on.found * 10 > on.hashes * 7,
            "{text}"
        );
        assert!(on.tally.samplers > on.tally.others, "{text}");
        assert_eq!(off.tally.samplers, 0);
        // The hostile nodes of the simulator invent most of what is heard, and the walk goes on beside it
        assert!(on.invented > 0 && on.walked > 0, "{text}");
    }
}

#[test]
fn a_run_repeats_from_its_seed() {
    let run = || format!("{:?}", measure(small(3), 8, true, 50, 256, 30 * SEC));
    assert_eq!(run(), run());
}

/// If one of these has to change, SPEC 8.2 and 13 change with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!((CANDIDATES, CANDIDATES_NET), (200_000, 128));
    assert_eq!((RANKED, PEERS, MANY), (50_000, 32, 8));
    assert_eq!((FIRST, LOOKING), (20, 4096));
    assert_eq!((NET_MINUTE, MINUTE), (256, 60 * SEC));
    assert_eq!((SILENCE, SILENT), (3600 * SEC, 131_072));
    assert_eq!((HEARD, HEARD_DAY, DAY), (256, 4096, 86_400 * SEC));
}

/// Without a network, to put answers in by hand.
struct Bench {
    p: Peers<Shelf>,
    q: Queries,
    now: Duration,
    count: u64,
}

fn hash(n: u32) -> InfoHash {
    let mut h = [0; 20];
    h[..4].copy_from_slice(&n.wrapping_mul(0x9e37_79b9).to_be_bytes());
    h[4..8].copy_from_slice(&n.to_be_bytes());
    InfoHash(h)
}

/// Each in a /24 of its own, 16 in a /16.
fn node(n: u32) -> Contact {
    let ip = (20 << 24) + ((n / 16) << 16) + ((n % 16) << 8) + 1;
    filter()
        .allow(std::net::SocketAddrV4::new(ip.into(), 6881))
        .unwrap()
}

fn answer(peers: &[Contact], names: &[Contact]) -> Response {
    let one = |c: &Contact| Node {
        id: NodeId([0x55; 20]),
        contact: *c,
    };
    Response {
        id: NodeId([1; 20]),
        nodes: names.iter().map(one).collect(),
        samples: None,
        peers: peers.to_vec(),
        interval: 21_600,
        client: None,
    }
}

impl Bench {
    fn new(lookups: u32) -> Self {
        Self {
            p: Peers::new(&budgets(lookups), past()),
            q: Queries::new(&Budgets::default(), &key()),
            now: SEC,
            count: 0,
        }
    }

    fn found(&mut self, from: Contact, hashes: impl IntoIterator<Item = u32>) -> Vec<InfoHash> {
        self.sampled(from, true, hashes)
    }

    fn sampled(
        &mut self,
        from: Contact,
        counts: bool,
        hashes: impl IntoIterator<Item = u32>,
    ) -> Vec<InfoHash> {
        let samples = Samples {
            hashes: hashes.into_iter().map(hash).collect(),
            total: None,
        };
        let id = NodeId([2; 20]);
        let f = Found {
            from,
            id,
            counts,
            samples,
        };
        self.p.found(&f, self.now)
    }

    fn next(&mut self, turn: Turn) -> Next {
        let count = &mut self.count;
        let mut random = || {
            *count += 1;
            // No pause, and no more than the least of every other time
            (*count).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32 & 1023
        };
        self.p.next(turn, &mut self.q, self.now, &mut random)
    }

    /// The next question, some time from now on. A lookup asks when no sampler can.
    fn ask(&mut self) -> Option<Asked<Who>> {
        loop {
            let mut wait = None;
            for turn in [Turn::Sampler, Turn::Lookup] {
                match self.next(turn) {
                    Next::Ask(asked, _) => return Some(asked),
                    Next::Wait(until) => {
                        wait = Some(wait.map_or(until, |w: Duration| w.min(until)))
                    }
                    Next::Nothing => {}
                }
            }
            assert!(wait? > self.now);
            self.now = wait?;
        }
    }

    /// Asks until nobody is left. Everybody answers the same.
    fn all(&mut self, peers: &[Contact], names: &[Contact]) -> Vec<(Contact, Who)> {
        let mut asked = vec![];
        while let Some(a) = self.ask() {
            asked.push((a.to, a.tag));
            self.p.answered(&a, Some(answer(peers, names)), self.now);
        }
        asked
    }

    fn silent(&mut self, asked: &Asked<Who>) {
        self.now += 2 * SEC;
        self.p.heard(self.now);
        self.p.silent(asked, self.now);
    }
}

fn about(asked: &Asked<Who>) -> InfoHash {
    match asked.what {
        Query::GetPeers { info_hash } => info_hash,
        _ => panic!("another question"),
    }
}

/// Of different networks.
fn names() -> Vec<Contact> {
    (10..26).map(|n| node(16 * n)).collect()
}

#[test]
fn whoever_sampled_a_hash_is_asked_first_and_then_eight_others_at_most() {
    for lookups in [0, 1, 8, 16] {
        let mut b = Bench::new(lookups);
        b.found(node(0), [1]);
        let mut asked = vec![];
        let mut n = 0;
        while let Some(a) = b.ask() {
            assert_eq!(about(&a), hash(1));
            asked.push((a.to, a.tag));
            // Each names others, or three of one answer are all there is
            let names: Vec<_> = (0..4).map(|i| node(16 * (30 + 4 * n + i))).collect();
            n += 1;
            b.p.answered(&a, Some(answer(&[], &names)), b.now);
        }
        assert_eq!(asked[0], (node(0), Who::Sampler));
        assert!(asked[1..].iter().all(|a| a.1 == Who::Other));
        assert_eq!(asked.len(), 1 + lookups as usize);
        assert_eq!(b.p.tally().nobody, 1);
        assert!(b.p.best(b.now).is_none() && b.p.rounds.is_empty());
    }
}

#[test]
fn a_torrent_has_two_rounds_and_then_waits_for_a_day() {
    let mut b = Bench::new(8);
    for n in 0..2 {
        b.found(node(n), [1]);
        assert!(!b.all(&[], &[]).is_empty());
    }
    b.found(node(2), [1]);
    assert_eq!(b.all(&[], &[]), []);
    b.now += 25 * 3600 * SEC;
    b.found(node(2), [1]);
    assert_eq!(b.all(&[], &[])[0], (node(2), Who::Sampler));
}

#[test]
fn one_node_is_never_asked_in_a_burst_and_others_are_asked_meanwhile() {
    let mut b = Bench::new(0);
    b.found(node(0), 0..20);
    b.found(node(16), 20..23);
    let mut times = vec![];
    while let Some(a) = b.ask() {
        times.push((b.now, a.to));
        b.p.answered(&a, None, b.now);
    }
    assert_eq!(times.len(), 23);
    let of = |c| times.iter().filter(move |t| t.1 == c).map(|t| t.0);
    let first: Vec<_> = of(node(0)).collect();
    assert!(first.windows(2).all(|w| w[1] - w[0] >= 2 * SEC));
    assert!(first[19] - first[0] >= 38 * SEC);
    assert!(of(node(16)).max() < Some(first[4]));
}

/// Else whoever gives more hashes would have more of the questions.
#[test]
fn the_first_hash_of_each_node_goes_before_the_second_of_any() {
    let mut b = Bench::new(0);
    for n in 0..30 {
        b.found(node(16 * n), 100 * n..100 * n + 100);
    }
    b.now += SEC;
    let mut first = HashSet::new();
    for _ in 0..30 {
        let a = b.ask().unwrap();
        assert!(first.insert(a.to), "one twice before all were asked");
        b.p.answered(&a, None, b.now);
    }
}

/// Else sixty nodes at the addresses of one house would be sixty times first.
#[test]
fn the_nodes_of_one_network_share_a_place_at_the_front() {
    let mut b = Bench::new(0);
    for n in 0..60 {
        b.found(at(&format!("20.0.0.{}:{}", 1 + n / 4, 1 + n % 4)), [n]);
    }
    for n in 1..4 {
        b.found(node(16 * n), [100 * n, 100 * n + 1]);
    }
    let mut asked = vec![];
    while asked.len() < 8 {
        let a = b.ask().unwrap();
        b.now += 2 * SEC;
        asked.push(about(&a));
        b.p.answered(&a, None, b.now);
    }
    let of_it = |h: &&InfoHash| (0..60).any(|n| hash(n) == **h);
    assert_eq!(asked[..4].iter().filter(of_it).count(), 1);
    assert_eq!(asked.iter().filter(of_it).count(), 2);
}

/// One that wants to be asked every minute would have more to say than all others.
#[test]
fn who_gives_samples_again_too_soon_comes_after_all_others() {
    let mut b = Bench::new(0);
    b.sampled(node(0), false, 0..3);
    b.found(node(16), 10..31);
    let mut asked = vec![];
    while let Some(a) = b.ask() {
        asked.push(about(&a));
        // Both may be asked again
        b.now += 4 * SEC;
        b.p.answered(&a, None, b.now);
    }
    let late: Vec<_> = asked[20..].to_vec();
    assert_eq!(asked[..20], (10..30).map(hash).collect::<Vec<_>>());
    // The 21st of an answer is late too
    assert_eq!(late, [0, 1, 2, 30].map(hash));
}

#[test]
fn a_turn_is_only_for_those_whose_it_is() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    b.found(node(16), [2]);
    assert!(matches!(b.next(Turn::Lookup), Next::Nothing));
    let a = b.ask().unwrap();
    b.p.answered(&a, Some(answer(&[], &names())), b.now);
    assert!(matches!(b.next(Turn::Walk), Next::Nothing));
    b.now += SEC;
    let Next::Ask(a, _) = b.next(Turn::Lookup) else {
        panic!("nobody was asked")
    };
    assert_eq!(a.tag, Who::Other);
    b.now += SEC;
    let Next::Ask(a, _) = b.next(Turn::Sampler) else {
        panic!("nobody was asked")
    };
    assert_eq!(a.tag, Who::Sampler);
}

/// It holds the hash too, and costs nothing of the lookup.
#[test]
fn another_sampler_of_another_network_is_asked_before_strangers() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    // Of the same /16, and then of another
    b.found(node(1), [1]);
    b.found(node(16), [1]);
    let asked = b.all(&[], &names()[..1]);
    let expected = [
        (node(0), Who::Sampler),
        (node(16), Who::Sampler),
        (names()[0], Who::Other),
    ];
    assert_eq!(asked, expected);
}

#[test]
fn a_hash_goes_to_the_sampler_who_had_less() {
    let mut b = Bench::new(8);
    b.found(node(0), 0..10);
    b.found(node(16), [9]);
    let a = b.ask().unwrap();
    assert_eq!((about(&a), a.to), (hash(9), node(16)));
    assert_eq!(b.p.nets[&net(node(0))], 9);
    let r = &b.p.rounds[&hash(9)];
    assert_eq!((r.sampler, r.sampled), (Some(node(0)), 2));
    // One that samples it while it is asked about is asked as well
    b.p.rounds.get_mut(&hash(9)).unwrap().sampler = None;
    b.found(node(32), [9]);
    assert_eq!(b.p.rounds[&hash(9)].sampler, Some(node(32)));
}

#[test]
fn a_network_has_128_places_among_the_hashes_that_wait() {
    let mut b = Bench::new(0);
    b.found(node(0), 0..100);
    b.found(at("20.0.0.9:1"), 100..129);
    assert_eq!(b.p.lengths()[0], 128);
    assert_eq!(b.p.tally().dropped, [1, 0, 0]);
    b.found(node(1), [200]);
    assert_eq!(b.p.lengths()[0], 129);
    b.all(&[], &[]);
    assert!(b.p.nets.is_empty() && b.p.waiting.is_empty());
    assert_eq!(b.p.line.len(), 0);
}

/// By the way of a hash that waits in the name of another node.
#[test]
fn a_network_gets_no_more_places_by_naming_what_others_named() {
    let mut b = Bench::new(0);
    b.sampled(node(16), false, 1000..1003);
    b.found(node(0), 0..100);
    b.found(at("20.0.0.9:1"), 100..127);
    // Its hashes are late, so whoever has them early takes them over: one, and then there is no place left
    for n in 1000..1003 {
        b.found(at("20.0.0.17:1"), [n]);
        assert_eq!(b.p.nets[&net(node(0))], 128);
    }
    assert_eq!(b.p.nets[&net(node(16))], 2);
    assert_eq!(b.p.lengths()[0], 130);
    b.all(&[], &[]);
    assert!(b.p.nets.is_empty());
}

/// Nothing waits: whoever is last goes, and it goes on.
#[test]
fn when_there_is_no_room_for_a_hash_the_last_one_goes() {
    let mut b = Bench::new(0);
    for n in 0..10_000 {
        b.found(node(n), 20 * n..20 * n + 20);
    }
    assert_eq!(b.p.lengths()[0], CANDIDATES);
    assert_eq!(b.p.tally().dropped, [0; 3]);
    // Late ones are no better than what is there
    b.sampled(node(10_000), false, [900_000]);
    assert!(!b.p.waiting.contains_key(&hash(900_000)));
    assert_eq!(b.p.tally().dropped, [1, 0, 0]);
    // The first one of a node is, and pushes out the last one that is there: the 20th of the first node
    b.found(node(10_001), [900_200]);
    assert!(!b.p.waiting.contains_key(&hash(19)));
    assert!(b.p.waiting.contains_key(&hash(900_200)));
    assert_eq!(b.p.lengths()[0], CANDIDATES);
    assert_eq!(b.p.line.len(), CANDIDATES);
    assert_eq!(about(&b.ask().unwrap()), hash(900_200));
}

#[test]
fn when_there_is_no_room_for_a_lookup_the_last_one_goes() {
    let mut b = Bench::new(8);
    let at = b.now;
    for n in 0..=LOOKING as u32 {
        let round = Rank::new(n == 7, 0, n.into());
        b.p.enter(hash(n), round, false, at);
        // Nobody is known to begin with
        assert!(b.p.rounds.is_empty());
    }
    assert_eq!(b.p.tally().nobody, LOOKING as u64 + 1);
    b.p.near.note(NodeId([0; 20]), node(0));
    for n in 0..=LOOKING as u32 {
        let n = 100_000 + n;
        b.p.enter(hash(n), Rank::new(n == 100_007, 0, n.into()), false, at);
    }
    assert_eq!((b.p.lengths()[1], b.p.rounds.len()), (LOOKING, LOOKING));
    assert_eq!(b.p.tally().dropped, [0, 1, 0]);
    assert!(!b.p.rounds.contains_key(&hash(100_007)));
    // Nobody was asked, so it was no round
    assert_eq!(b.p.past.look(&hash(100_007), at), Look::New);
}

/// A torrent with these peers.
fn give(b: &mut Bench, n: u32, late: bool, peers: u32) {
    let from = node(n % 4096);
    let peers: Vec<_> = (0..peers).map(|p| node(3000 + p)).collect();
    let round = Round {
        rank: Rank::new(late, 0, 0),
        until: 0,
        open: true,
        sampler: Some(from),
        sampled: 1,
        left: Lookup::none(),
        names: Names::default(),
        others: n == 0,
        heard: false,
    };
    let now = b.now;
    b.p.rank(hash(n), round, &peers, now);
}

#[test]
fn more_peers_go_first_but_no_more_than_eight_count() {
    let mut b = Bench::new(0);
    for (n, peers) in [(1, 3), (2, 50), (3, 1), (4, 9), (5, 7), (6, 8)] {
        give(&mut b, n, false, peers);
    }
    give(&mut b, 7, true, 50);
    let order: Vec<_> = std::iter::from_fn(|| b.p.best(b.now))
        .map(|t| t.hash)
        .collect();
    // Of those with enough the newest
    assert_eq!(order, [6, 4, 2, 5, 1, 3, 7].map(hash));
}

#[test]
fn when_there_is_no_room_for_a_torrent_the_last_one_goes() {
    let mut b = Bench::new(0);
    for n in 0..RANKED as u32 {
        give(&mut b, n, false, 1 + u32::from(n > 0));
    }
    assert_eq!(b.p.tally().dropped, [0; 3]);
    give(&mut b, 900_000, false, 2);
    assert_eq!((b.p.lengths()[2], b.p.known.len()), (RANKED, RANKED));
    assert_eq!(b.p.tally().dropped, [0, 0, 1]);
    assert!(!b.p.known.contains_key(&hash(0)));
    // Strangers were asked about it, so that round counts
    give(&mut b, 0, false, 1);
    assert_eq!(b.p.past.look(&hash(0), b.now), Look::Never);
}

#[test]
fn of_an_address_at_most_four_ports_are_kept_and_of_a_torrent_32_peers() {
    let mut b = Bench::new(0);
    b.found(node(0), [1]);
    let a = b.ask().unwrap();
    let same = (0..200).map(|port| at(&format!("80.1.1.1:{}", 1000 + port)));
    let others = (0..40).map(|n| node(900 + n));
    let peers: Vec<_> = same.chain(others).collect();
    b.p.answered(&a, Some(answer(&peers, &[])), b.now);
    let t = b.p.best(b.now).unwrap();
    assert_eq!((t.peers.len(), t.seen, t.sampled), (32, 41, 1));
    let one = |c: &&Contact| ip(**c) == ip(peers[0]);
    assert_eq!(t.peers.iter().filter(one).count(), 4);
    assert_eq!(t.peers[4], node(900));
}

#[test]
fn a_network_is_asked_256_times_a_minute() {
    let mut b = Bench::new(0);
    for n in 0..256 {
        b.found(at(&format!("20.7.{n}.1:1")), [2 * n, 2 * n + 1]);
    }
    let from = b.now;
    for _ in 0..256 {
        let a = b.ask().unwrap();
        b.p.answered(&a, None, b.now);
    }
    assert!(b.now < from + 40 * SEC, "{:?}", b.now);
    // Another one has its own
    b.found(node(0), [10_000]);
    assert_eq!(b.ask().unwrap().to, node(0));
    assert!(b.now < 60 * SEC);
    b.ask().unwrap();
    assert!(b.now >= 60 * SEC);
}

/// It may be somebody who is no node at all.
#[test]
fn whoever_was_named_and_is_silent_is_left_alone_for_an_hour() {
    let mut b = Bench::new(8);
    let nobody = names()[0];
    let round = |b: &mut Bench, n: u32| {
        b.found(node(n), [n]);
        let a = b.ask().unwrap();
        assert_eq!(a.tag, Who::Sampler);
        b.p.answered(&a, Some(answer(&[], &[nobody])), b.now);
        b.ask()
    };
    let a = round(&mut b, 1).unwrap();
    assert_eq!((a.to, a.tag), (nobody, Who::Other));
    b.silent(&a);
    assert!(round(&mut b, 2).is_none());
    b.now += 3600 * SEC;
    assert_eq!(round(&mut b, 3).unwrap().to, nobody);
}

#[test]
fn when_too_many_are_silent_only_samplers_are_asked() {
    let mut b = Bench::new(8);
    for n in 0..SILENT as u32 {
        b.p.silent.keep((n, 0), 3000 * SEC, ());
    }
    b.found(node(0), [1]);
    let asked = b.all(&[], &names());
    assert_eq!(asked, [(node(0), Who::Sampler)]);
    b.now = 3000 * SEC;
    b.found(node(1), [2]);
    assert!(b.all(&[], &names()).len() > 1);
}

/// A tunnel that carries nothing.
#[test]
fn a_silence_of_all_says_nothing_about_a_torrent_or_a_node() {
    let mut b = Bench::new(8);
    for n in 0..5 {
        b.found(node(n), [1]);
        let a = b.ask().unwrap();
        b.now += 2 * SEC;
        b.p.silent(&a, b.now);
        assert!(b.p.rounds.is_empty());
    }
    assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
    assert_eq!(b.p.silent.len(), 0);
}

#[test]
fn what_was_asked_when_the_way_out_was_lost_is_let_go() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    b.found(node(16), [2]);
    b.found(node(32), [3]);
    let a = b.ask().unwrap();
    let c = b.ask().unwrap();
    b.p.lost(b.now);
    assert!(b.p.rounds.is_empty());
    assert_eq!(b.p.lengths(), [1, 0, 0]);
    // An answer from before finds nothing
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    b.p.silent(&c, b.now);
    assert!(b.p.best(b.now).is_none());
    assert_eq!(b.p.past.look(&about(&a), b.now), Look::New);
}

fn taken(b: &mut Bench, from: u32) -> Torrent {
    b.found(node(from), [1]);
    let a = b.ask().unwrap();
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    b.p.best(b.now).unwrap()
}

#[test]
fn a_torrent_that_is_fetched_is_left_alone_until_it_is_decided() {
    let mut b = Bench::new(8);
    let t = taken(&mut b, 0);
    b.found(node(1), [1]);
    assert_eq!(b.all(&[], &[]), []);
    t.claim.end(End::Kept);
    // Now it is in the store, and was met again
    assert_eq!(b.found(node(1), [1, 2]), [hash(1)]);
    assert_eq!(b.p.lengths()[0], 1);
}

#[test]
fn a_task_that_only_ends_leaves_a_failed_round() {
    let mut b = Bench::new(8);
    for n in 0..2 {
        drop(taken(&mut b, n));
    }
    assert_eq!(b.found(node(3), [1]), []);
    assert_eq!(b.all(&[], &[]), []);
    let mut b = Bench::new(8);
    for n in 0..5 {
        taken(&mut b, n).claim.end(End::GivenUp);
    }
    let marks = [1, 2].map(|n| Mark::of(&key(), &hash(n)));
    taken(&mut b, 5).claim.end(End::Refused(marks));
    assert_eq!(b.found(node(6), [1, 2]), []);
    assert_eq!(b.p.lengths(), [0; 3]);
}

/// SPEC 4.4: a hybrid has two hashes, and when it is refused under one of them the other may wait anywhere.
#[test]
fn what_is_refused_while_it_waits_is_neither_asked_about_nor_fetched() {
    let mut b = Bench::new(8);
    let marks = |a, c| End::Refused([a, c].map(|n| Mark::of(&key(), &hash(n))));
    // One to fetch, one in the line of lookups, and one that waits for its node
    let t = taken(&mut b, 0);
    for (n, answer) in [(2, answer(&names(), &[])), (3, answer(&[], &names()))] {
        b.found(node(16 * n), [n]);
        let a = b.ask().unwrap();
        b.p.answered(&a, Some(answer), b.now);
    }
    b.found(node(64), [4]);
    assert_eq!(b.p.lengths(), [1, 1, 1]);
    t.claim.end(marks(1, 2));
    assert!(b.p.best(b.now).is_none());
    b.p.past.learn(&Mark::of(&key(), &hash(3)));
    b.p.past.learn(&Mark::of(&key(), &hash(4)));
    assert!(b.ask().is_none());
    assert_eq!(b.p.lengths(), [0; 3]);
    assert!(b.p.rounds.is_empty() && b.p.known.is_empty() && b.p.nets.is_empty());
}

/// SPEC 6.8. Anybody can send one, under any address.
#[test]
fn what_strangers_ask_for_is_looked_up_last_and_once_a_day() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.found(node(16), [2]);
    b.found(node(32), [2]);
    // Of equals the newest goes first, and this one is newer
    b.p.harvested(hash(1), b.now);
    let a = b.ask().unwrap();
    assert_eq!((about(&a), a.tag), (hash(2), Who::Sampler));
    b.p.answered(&a, Some(answer(&[], &names())), b.now);
    // It has a lookup of its own, which comes before
    let mut order = vec![];
    while let Some(a) = b.ask() {
        order.push(about(&a));
        b.p.answered(&a, Some(answer(&[], &[])), b.now);
    }
    let first = order.iter().filter(|h| **h == hash(2)).count();
    assert!(first > 1 && order.len() > first);
    assert!(order[first..].iter().all(|h| *h == hash(1)));
    assert_eq!(b.p.heard, 0);
    // With two packets a stranger could keep Sift from any torrent for a day
    assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
    b.p.harvested(hash(1), b.now);
    assert!(b.p.rounds.is_empty());
    // It may still be sampled, but no more strangers hear of it today
    b.found(node(48), [1]);
    assert_eq!(b.all(&[], &names()), [(node(48), Who::Sampler)]);
    b.now += DAY + SEC;
    b.p.harvested(hash(1), b.now);
    assert_eq!(b.p.rounds.len(), 1);
}

/// SPEC 8.4: two rounds of eight in a day, however a hash was heard of. The harvested one waited for 20 hours here.
#[test]
fn a_day_of_a_hash_begins_when_strangers_are_asked_about_it() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.harvested(hash(1), b.now);
    b.now += 20 * 3600 * SEC;
    let first = b.all(&[], &names());
    assert!(first.len() > 1 && first.iter().all(|a| a.1 == Who::Other));
    for (hours, others) in [(5, false), (20, true)] {
        b.now += hours * 3600 * SEC;
        b.found(node(16 * hours), [1]);
        let asked = b.all(&[], &names());
        assert_eq!(asked.iter().any(|a| a.1 == Who::Other), others, "{hours}");
    }
}

#[test]
fn a_node_that_samples_what_a_stranger_asked_for_is_asked_first() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.harvested(hash(1), b.now);
    b.found(node(16), [1]);
    let a = b.ask().unwrap();
    assert_eq!((a.to, a.tag), (node(16), Who::Sampler));
}

#[test]
fn strangers_have_few_places() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    for n in 0..=HEARD as u32 {
        b.p.harvested(hash(n), b.now);
    }
    assert_eq!((b.p.rounds.len(), b.p.heard), (HEARD, HEARD));
    while let Some(a) = b.ask() {
        b.p.answered(&a, None, b.now);
    }
    assert_eq!(b.p.heard, 0);
    for n in 1000..1000 + (HEARD_DAY - HEARD) as u32 {
        b.p.heard_day.keep(hash(n), DAY, ());
    }
    b.p.harvested(hash(9999), b.now);
    assert!(b.p.rounds.is_empty());
    b.now = 2 * DAY;
    b.p.harvested(hash(9999), b.now);
    assert_eq!(b.p.heard, 1);
}

#[test]
fn a_node_that_samples_a_hash_twice_counts_once() {
    let mut b = Bench::new(8);
    for n in [0, 0, 16, 16, 0] {
        b.found(node(n), [1]);
    }
    let a = b.ask().unwrap();
    assert_eq!(b.p.rounds[&hash(1)].sampled, 2);
    // Nor is another node of a network asked that was asked
    b.p.rounds.get_mut(&hash(1)).unwrap().sampler = None;
    b.found(node(1), [1]);
    assert_eq!((a.to, b.p.rounds[&hash(1)].sampler), (node(0), None));
}

/// Whoever wants to know what Sift refuses, or wants it asked about, learns and gets nothing.
#[test]
fn what_is_refused_or_stored_is_not_looked_up_for_a_stranger() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.past.learn(&Mark::of(&key(), &hash(1)));
    b.p.past.ended(&hash(2), End::Kept, false, b.now);
    for n in 1..4 {
        b.p.harvested(hash(n), b.now);
    }
    assert!(b.p.rounds.contains_key(&hash(3)) && b.p.rounds.len() == 1);
}

#[test]
fn a_silent_one_is_passed_over_when_others_are_named() {
    let mut b = Bench::new(8);
    let (silent, other) = (names()[0], names()[1]);
    let until = b.now + 3600 * SEC;
    b.p.silent.keep(place(silent), until, ());
    b.found(node(0), [1]);
    let asked = b.all(&[], &[silent, other]);
    assert_eq!(asked, [(node(0), Who::Sampler), (other, Who::Other)]);
}

#[test]
fn a_node_that_fell_silent_begins_no_lookup() {
    let mut b = Bench::new(8);
    for silent in [false, true] {
        let hashes = if silent { [2, 3] } else { [0, 1] };
        b.found(node(0), hashes);
        let a = b.ask().unwrap();
        match silent {
            true => b.silent(&a),
            false => b.p.answered(&a, None, b.now),
        }
        let known = b.p.near.to(&hash(9));
        assert_eq!(known.is_empty(), silent);
        b.all(&[], &[]);
    }
}

/// Nobody but a mistake in the wiring makes this happen.
#[test]
fn a_question_has_one_answer() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    let a = b.ask().unwrap();
    b.p.answered(&a, Some(answer(&[], &names())), b.now);
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    assert!(b.p.best(b.now).is_none());
    assert_eq!(b.p.lengths(), [0, 1, 0]);
}

#[test]
fn a_lookup_that_waits_goes_on_after_the_way_out_was_lost() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    let a = b.ask().unwrap();
    b.p.answered(&a, Some(answer(&[], &names())), b.now);
    b.p.lost(b.now);
    assert_eq!(b.p.lengths(), [0, 1, 0]);
    assert_eq!(b.ask().unwrap().tag, Who::Other);
}

#[test]
fn whoever_answers_can_begin_a_lookup() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    assert_eq!(b.p.near.to(&hash(9)).len(), 1);
    let a = b.ask().unwrap();
    // With another id, which makes it two
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    assert_eq!(b.p.near.to(&hash(9)).len(), 2);
}

/// SPEC 10.1: nobody learns from a log who has which torrent.
#[test]
fn nothing_is_shown_of_a_torrent_and_its_peers() {
    let mut b = Bench::new(8);
    let t = taken(&mut b, 0);
    assert_eq!(format!("{t:?}"), "Torrent");
    b.found(node(1), [2]);
    let a = b.ask().unwrap();
    let text = format!("{:?}", (&a, answer(&names(), &names())));
    for leak in ["6881", "20.", "0x", "158", "9e"] {
        assert!(!text.contains(leak), "{leak}: {text}");
    }
    t.claim.end(End::GivenUp);
}

/// A DHT of millions, where far more hashes are heard of than there is time for, and whoever says most would decide what
/// Sift asks and fetches. Every node, hash and peer is a number. There are no packets and so no emission check: what the
/// two stages decide is tested, and the simulator of `sift-net` does the rest.
mod crowd {
    use super::*;
    use std::{cmp::Reverse, collections::BinaryHeap, net::SocketAddrV4};

    const HONEST: u64 = 2_000_000;
    /// Ten for each honest node, and eight nodes hold each.
    const HASHES: u64 = 10 * HONEST;
    /// The first byte of the addresses of the gang, of those whom it aims at, and of peers it invents.
    const GANG: u32 = 60;
    const AIM: u32 = 130;
    const NOBODY: u32 = 150;

    fn contact(ip: u32, port: u16) -> Contact {
        let at = SocketAddrV4::new(ip.into(), port);
        filter().allow(at).unwrap()
    }

    /// Each in a /24 of its own.
    fn honest(n: u64) -> Contact {
        contact((20 << 24) + ((n as u32) << 8) + 1, 6881)
    }

    fn first(c: Contact) -> u32 {
        ip(c) >> 24
    }

    /// Ids and hashes that lie as their numbers do. The last byte says who made them.
    fn key(n: u64, of: u64, last: u8) -> [u8; 20] {
        let mut key = [last; 20];
        let front = (u128::from(n) << 64) / u128::from(of);
        key[..8].copy_from_slice(&(front as u64).to_be_bytes());
        key[8..16].copy_from_slice(&n.to_be_bytes());
        key
    }

    fn number(h: &InfoHash) -> u64 {
        u64::from_be_bytes(h.0[8..16].try_into().unwrap())
    }

    fn is_real(h: &InfoHash) -> bool {
        h.0[19] == 1
    }

    /// What the gang says when it is asked for the peers of a hash that it invented.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Says {
        /// No peers, but 16 nodes next to the hash: those of one /24 that it wants to be bothered.
        Aims,
        /// No peers, but its own nodes, which say the same.
        Own,
        /// 50 peers that do not exist.
        Peers,
    }

    /// Hosts that answer at four ports, give 100 hashes, want to be asked again at once, and name 15 of their own.
    #[derive(Debug, Clone, Copy)]
    struct Gang {
        ips: u32,
        net16s: u32,
        /// Of the hosts, how many honest nodes know, and name.
        seen: u32,
        says: Says,
    }

    impl Gang {
        fn member(&self, n: u32) -> Contact {
            let ip = n / 4 % self.ips;
            let (net16, rest) = (ip % self.net16s, ip / self.net16s);
            contact(
                (GANG << 24) + (net16 << 16) + ((rest / 15) << 8) + 1 + rest % 15,
                1000 + (n % 4) as u16,
            )
        }
    }

    /// When, to whom, and in stage C also as what, and whether about a hash that exists.
    type Sent = (Duration, Contact, Option<(Who, bool)>);

    struct Crowd {
        w: Crawl,
        gang: Option<Gang>,
        now: Duration,
        events: BinaryHeap<Reverse<(Duration, u64)>>,
        asked: HashMap<u64, (Asked<Tag>, Option<Ticket>)>,
        count: u64,
        invented: u64,
        sent: Vec<Sent>,
        /// Torrents to fetch, and whether they exist.
        fetched: Vec<(Duration, bool)>,
    }

    impl Crowd {
        fn new(gang: Option<Gang>, seed: u64) -> Self {
            let mut w = Crawl::new(Peers::new(&budgets(8), past()), seed);
            w.d.bootstrap((0..5).map(|n| honest(9 + 10 * n)));
            Self {
                w,
                gang,
                now: Duration::ZERO,
                events: BinaryHeap::new(),
                asked: HashMap::new(),
                count: 0,
                invented: 0,
                sent: vec![],
                fetched: vec![],
            }
        }

        fn answers(at: Contact) -> bool {
            match first(at) {
                GANG => true,
                AIM.. => false,
                _ => (ip(at) >> 8) % 10 >= 4,
            }
        }

        /// Any node of all that are known to honest ones.
        fn any(&mut self) -> Contact {
            let members = self.gang.map_or(0, |g| u64::from(g.seen) * 4);
            let n = self.w.rng.below(HONEST + members);
            match (n.checked_sub(HONEST), self.gang) {
                (Some(n), Some(g)) => g.member(n as u32),
                _ => honest(n),
            }
        }

        fn reply(&mut self, asked: &Asked<Tag>) -> Response {
            let by = asked.to;
            let gang = self.gang.filter(|_| first(by) == GANG);
            let mut r = answer(&[], &[]);
            let own = (u64::from(ip(by)) - (20 << 24)) >> 8;
            r.id = NodeId(match gang {
                None => key(own, HONEST, 0),
                Some(_) => key(self.w.rng.below(HONEST), HONEST, 0),
            });
            if let Query::GetPeers { info_hash } = &asked.what {
                self.peers(&mut r, own, info_hash, gang);
                return r;
            }
            for i in 0..if gang.is_some() { 16 } else { 8 } {
                let to = match gang {
                    Some(g) if i < 15 => g.member(self.w.rng.number() as u32 >> 1),
                    _ => self.any(),
                };
                let id = NodeId(self.w.rng.bytes());
                r.nodes.push(Node { id, contact: to });
            }
            if matches!(asked.what, Query::SampleInfohashes { .. }) {
                let hashes = match gang {
                    Some(_) => {
                        r.interval = 0;
                        self.invented += 100;
                        let new = self.invented - 100..self.invented;
                        new.map(|n| InfoHash(key(n * 7919 % HASHES, HASHES, 2)))
                            .collect()
                    }
                    None => {
                        let rng = &mut self.w.rng;
                        let near = (0..20).map(|_| (own * 10 + rng.below(80)) % HASHES);
                        near.map(|n| InfoHash(key(n, HASHES, 1))).collect()
                    }
                };
                r.samples = Some(Samples {
                    hashes,
                    total: None,
                });
            }
            r
        }

        fn peers(&mut self, r: &mut Response, own: u64, hash: &InfoHash, gang: Option<Gang>) {
            let rng = &mut self.w.rng;
            let n = number(hash);
            let mut near = |to, k: u64| {
                let mut id = hash.0;
                id[7 + k as usize / 8] ^= 1 + (k % 8) as u8;
                r.nodes.push(Node {
                    id: NodeId(id),
                    contact: to,
                });
            };
            match gang {
                None => {
                    // The nodes that hold it. One in eight knows no peers
                    let holder = |k| (n / 10 + HONEST - k) % HONEST;
                    if is_real(hash) && (0..8).any(|k| holder(k) == own) && !n.is_multiple_of(8) {
                        let count = 1 + rng.below(50) as u32;
                        r.peers = (0..count)
                            .map(|p| contact((90 << 24) + n as u32 + p, 1))
                            .collect();
                    }
                    (0..8).for_each(|k| near(honest(holder(k)), k));
                }
                Some(g) => match g.says {
                    Says::Aims => (0..16).for_each(|k| {
                        let last = rng.below(256) as u32;
                        near(contact((AIM << 24) + last, 1 + rng.below(60_000) as u16), k);
                    }),
                    Says::Own => {
                        (0..16).for_each(|k| near(g.member(rng.number() as u32 >> 1), k));
                    }
                    Says::Peers => {
                        r.peers = (0..50)
                            .map(|_| contact((NOBODY << 24) + rng.below(1 << 24) as u32, 1))
                            .collect();
                    }
                },
            }
        }

        fn hear(&mut self, asked: Asked<Tag>, ticket: Option<Ticket>) {
            let now = self.now;
            let Some(ticket) = ticket else {
                return match asked.tag {
                    Tag::Walk(step) => self.w.d.silent(&asked.tagged(|_| step), now),
                    Tag::Peers(who) => self.w.p.silent(&asked.tagged(|_| who), now),
                };
            };
            self.w.q.pace.answered(ticket);
            let r = self.reply(&asked);
            let Crawl { d, p, q, rng, .. } = &mut self.w;
            match asked.tag {
                Tag::Walk(step) => {
                    p.heard(now);
                    let asked = asked.tagged(|_| step);
                    if let Some(f) = d.answered(&asked, Some(r), q, now, &mut || rng.number()) {
                        p.found(&f, now);
                    }
                }
                Tag::Peers(who) => {
                    d.heard(asked.to, now);
                    p.answered(&asked.tagged(|_| who), Some(r), now);
                }
            }
        }

        /// `fetches` torrents a second are taken, whatever becomes of them.
        fn go(&mut self, end: Duration, fetches: u32) {
            let mut fetch = self.now;
            while self.now < end {
                while let Some(Reverse((at, n))) = self.events.peek().copied()
                    && at <= self.now
                {
                    self.events.pop();
                    let (asked, ticket) = self.asked.remove(&n).unwrap();
                    self.hear(asked, ticket);
                }
                while fetch <= self.now {
                    fetch += SEC / fetches;
                    if let Some(t) = self.w.p.best(self.now) {
                        self.fetched.push((self.now, is_real(&t.hash)));
                    }
                }
                let now = self.now;
                match self.w.next(now) {
                    Ok((asked, ticket)) => {
                        let about = match (&asked.tag, &asked.what) {
                            (Tag::Peers(who), Query::GetPeers { info_hash }) => {
                                Some((*who, is_real(info_hash)))
                            }
                            _ => None,
                        };
                        self.sent.push((now, asked.to, about));
                        let answers = Self::answers(asked.to);
                        let after = if answers { SEC / 10 } else { 2 * SEC };
                        self.count += 1;
                        self.events.push(Reverse((now + after, self.count)));
                        let ticket = answers.then_some(ticket);
                        self.asked.insert(self.count, (asked, ticket));
                    }
                    Err(until) => {
                        assert!(until > now, "it would turn without end");
                        let event = self.events.peek().map(|Reverse((at, _))| *at);
                        self.now = event.map_or(until, |e| e.min(until)).min(fetch).min(end);
                    }
                }
            }
        }

        /// From this time on.
        fn shares(&self, from: Duration) -> Shares {
            let minutes = (self.now - from).as_secs_f64() / 60.0;
            let sent = || self.sent.iter().filter(|s| s.0 >= from);
            let about = |real| {
                let all = sent().filter_map(|s| s.2);
                all.filter(|(_, r)| *r == real).count() as f64
            };
            let others = sent().filter(|s| s.2.is_some_and(|w| w.0 == Who::Other));
            let aimed = sent().filter(|s| first(s.1) == AIM).count() as f64;
            let fetched = self.fetched.iter().filter(|f| f.0 >= from);
            let good = fetched.clone().filter(|f| f.1).count() as f64;
            Shares {
                real: about(true) / minutes,
                asked: about(true) / (about(true) + about(false)),
                others: others.count() as f64 / sent().count() as f64,
                fetched: good / fetched.count() as f64,
                aimed: aimed / minutes,
            }
        }
    }

    #[derive(Debug)]
    struct Shares {
        /// Questions a minute about torrents that exist, and their share of all about peers.
        real: f64,
        asked: f64,
        /// Questions of lookups among all.
        others: f64,
        /// Of the torrents that were taken to fetch, how many exist.
        fetched: f64,
        /// Questions a minute to the network that the gang aims at.
        aimed: f64,
    }

    fn counted(gang: Option<Gang>, seed: u64, minutes: u32) -> (Shares, [usize; 3], Tally) {
        let mut c = Crowd::new(gang, seed);
        c.go(minutes * 60 * SEC, 20);
        (c.shares(minutes * 30 * SEC), c.w.p.lengths(), c.w.p.tally())
    }

    const fn gang(ips: u32, net16s: u32, seen: u32, says: Says) -> Option<Gang> {
        Some(Gang {
            ips,
            net16s,
            seen,
            says,
        })
    }

    /// Bounds with room, for one seed each: SPEC 8.2 has the numbers.
    #[test]
    fn who_invents_hashes_and_peers_gets_no_more_than_his_addresses_are_worth() {
        let gangs = [Says::Aims, Says::Peers].map(|says| gang(3600, 240, 3600, says));
        let run = |g| move || (counted(g, 1, 8), g);
        let (none, gangs) = std::thread::scope(|s| {
            let runs = gangs.map(|g| s.spawn(run(g)));
            (run(None)().0.0, runs.map(|r| r.join().unwrap()))
        });
        assert!(none.others < 0.07 && none.fetched == 1.0, "{none:?}");
        for ((s, full, _), g) in gangs {
            let text = format!("{g:?}: {s:?} {full:?}, without: {none:?}");
            assert!(s.asked > 0.95 && s.real > 0.9 * none.real, "{text}");
            assert!(s.fetched > 0.95 && s.others < 0.07, "{text}");
            // Those it aims at are 256 addresses of one /24, which gets 120 at most (SPEC 8.4)
            assert!(s.aimed < 100.0, "{text}");
            assert!(full[0] <= CANDIDATES && full[1] <= LOOKING && full[2] <= RANKED);
        }
    }

    /// `cargo test --release -p sift-crawler peers::tests::crowd -- --ignored --nocapture`
    #[test]
    #[ignore = "takes minutes; its numbers are in SPEC 8.2 and in #22"]
    fn capture_measured() {
        let mut gangs = vec![None];
        for says in [Says::Aims, Says::Own, Says::Peers] {
            let all = 240 * 3840;
            for (ips, net16s, seen) in [
                (240, 1, 240),
                (240, 240, 240),
                (3600, 240, 3600),
                (all, 240, 960),
                (all, 240, all),
            ] {
                gangs.push(gang(ips, net16s, seen, says));
            }
        }
        for g in gangs {
            std::thread::scope(|s| {
                for seed in 1..=4 {
                    s.spawn(move || {
                        let (shares, lengths, tally) = counted(g, seed, 20);
                        println!("{g:?} seed {seed}: {shares:.3?} {lengths:?}; {tally:?}");
                    });
                }
            });
        }
    }
}
