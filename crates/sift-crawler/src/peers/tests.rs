use super::*;
use crate::{
    discover::{self, Arrival, Discover, Step},
    open::{Heard, Open},
    panel::Panel,
    turn::{Need, Turn, Turns},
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
    Past::new(&key(), Shelf::default(), denied, Panel::new([1; 32]))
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
    /// All nodes of the simulator are of a few /16, so the rule for the first minutes would never end in it.
    small: bool,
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
            small: false,
            found: vec![],
            walked: 0,
            stored: 0,
        }
    }

    /// The next question, or when there may be one.
    fn next(&mut self, now: Duration) -> Result<(Asked<Tag>, Ticket), Duration> {
        let mut wait = Duration::MAX;
        for turn in self.turns.order(self.need(now)) {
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

    fn need(&self, now: Duration) -> Need {
        match self.small {
            true => Need::Plain,
            false => self.p.need(now),
        }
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
                t.claim.end(End::Kept([t.hash; 2]));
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
        w.small = true;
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
                for seed in [1, 2, 3] {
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
                }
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
    assert_eq!((CANDIDATES, CANDIDATES_NET), (50_000, 128));
    assert_eq!(RANKED, 5000);
    assert_eq!((PEERS, PEERS_NET, MANY), (32, 4, 3));
    assert_eq!((YOUNG, YOUNG_FOR), (2048, 3600 * SEC));
    assert_eq!((FIRST, SAMPLERS, WHO, LOOKING), (20, 4, 16, 4096));
    assert_eq!((NET_MINUTE, MINUTE), (256, 60 * SEC));
    assert_eq!((SILENCE, SILENT), (3600 * SEC, 131_072));
    assert_eq!((HEARD, STRANGERS, LOOKED), (256, 4, 4096));
    assert_eq!((DAY, MOVES), (86_400 * SEC, 64));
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
    assert_eq!((r.samplers[0].0, r.who.len()), (node(0), 2));
    // One that samples it while it is asked about is asked as well, and before the other, who has more waiting
    b.found(node(32), [9]);
    let r = &b.p.rounds[&hash(9)];
    let left: Vec<_> = r.samplers.iter().map(|s| s.0).collect();
    assert_eq!(left, [node(32), node(0)]);
}

#[test]
fn a_network_has_128_places_among_the_hashes_that_wait() {
    let mut b = Bench::new(0);
    b.found(node(0), 0..100);
    b.found(at("20.0.0.9:1"), 100..129);
    assert_eq!(b.p.lengths()[0], 128);
    assert_eq!(b.p.tally().dropped, [1, 0]);
    b.found(node(1), [200]);
    assert_eq!(b.p.lengths()[0], 129);
    b.all(&[], &[]);
    assert!(b.p.nets.is_empty() && b.p.rounds.is_empty());
    assert_eq!(b.p.waiting.len(), 0);
}

/// By the way of hashes that others sampled as well, when these have nothing.
#[test]
fn a_network_gets_no_more_places_when_the_first_sampler_had_nothing() {
    let mut b = Bench::new(8);
    // Asked, but no answer yet
    let asked: Vec<_> = (0..300)
        .map(|n| {
            b.found(node(16 * (n + 1)), [n]);
            b.ask().unwrap()
        })
        .collect();
    b.found(node(0), 1000..1127);
    for n in 0..300 {
        b.found(at("20.0.0.9:1"), [n]);
    }
    // One more has another sampler, who has room
    b.found(node(0), [299]);
    b.found(node(1600 * 16), [299]);
    for a in &asked {
        b.p.answered(a, Some(answer(&[], &[])), b.now);
        assert!(b.p.nets[&net(node(0))] <= 128);
    }
    assert_eq!(b.p.nets[&net(node(0))], 128);
    let last = &b.p.rounds[&hash(299)];
    assert_eq!(last.samplers[0].0, node(1600 * 16));
    // The others are let go, and that was no failed round
    assert_eq!(b.p.tally().dropped, [298, 0]);
    assert!(!b.p.rounds.contains_key(&hash(5)));
    // The second one would bar it
    b.p.past.ended(&hash(5), End::Failed, false, b.now);
    assert_eq!(b.p.past.look(&hash(5), b.now), Look::New);
}

/// It was sooner when it came, and is full when its turn comes.
#[test]
fn a_sampler_whose_network_is_full_is_passed_over_for_the_next() {
    let mut b = Bench::new(8);
    b.found(node(160), [1]);
    let a = b.ask().unwrap();
    b.found(node(16), 100..110);
    b.found(node(0), [1]);
    b.found(node(16), [1]);
    let samplers = |b: &Bench| -> Vec<_> {
        let r = &b.p.rounds[&hash(1)];
        r.samplers.iter().map(|s| s.0).collect()
    };
    assert_eq!(samplers(&b), [node(0), node(16)]);
    b.found(node(0), 1000..1128);
    b.p.answered(&a, Some(answer(&[], &[])), b.now);
    assert_eq!(samplers(&b), [node(16), node(0)]);
    assert_eq!(b.p.nets[&net(node(0))], 128);
    assert!(b.p.tally().dropped == [0; 2]);
}

/// Else a dead torrent would be fetched anew with every sighting, as long as a sampler of a full /24 has it too.
#[test]
fn a_round_in_which_a_fetch_failed_counts_however_it_ends() {
    let full_net = |b: &mut Bench, from: u32| {
        b.found(node(16), from..from + 200);
        assert_eq!(b.p.nets[&net(node(16))], 128);
    };
    // Another way: the line is full, and its network has the most
    let full_line = |b: &mut Bench, from: u32| {
        for n in 0..CANDIDATES as u32 - 1500 {
            let by = node(16 * (2 + n / 200) + n % 16);
            b.found(by, [from * 100_000 + n]);
        }
        for n in 0..1600 {
            b.found(node(16 + n % 16), [from * 100_000 + 50_000 + n]);
        }
        assert_eq!(b.p.lengths()[0], CANDIDATES);
        // Its worst is the hash itself
        b.sampled(at("20.1.0.9:1"), false, [1]);
    };
    for way in 0..2 {
        let mut b = Bench::new(8);
        for (from, look) in [(1000, Look::New), (2000, Look::Never)] {
            b.found(node(160_000), [1]);
            let a = loop {
                let a = b.ask().unwrap();
                if about(&a) == hash(1) {
                    break a;
                }
                b.p.answered(&a, None, b.now);
            };
            if way == 0 {
                full_net(&mut b, from);
                b.found(at("20.1.0.9:1"), [1]);
            } else {
                full_line(&mut b, from);
            }
            assert!(!b.p.rounds[&hash(1)].samplers.is_empty());
            b.p.answered(&a, Some(answer(&names(), &[])), b.now);
            b.p.best(b.now).unwrap().claim.end(End::Failed);
            b.p.settle(b.now);
            assert!(!b.p.rounds.contains_key(&hash(1)), "{way}");
            assert_eq!(b.p.past.look(&hash(1), b.now), look, "{way}");
        }
    }
}

/// Who has no place left cannot take a lookup from a hash either.
#[test]
fn a_full_network_does_not_end_a_lookup() {
    let mut b = Bench::new(8);
    b.found(node(0), 1000..1128);
    look(&mut b, 1, false, 5);
    if !b.p.rounds.contains_key(&hash(1)) {
        b.p.near.note(NodeId([0; 20]), node(160));
        look(&mut b, 1, false, 5);
    }
    assert_eq!(b.p.lengths(), [128, 1, 0]);
    b.found(at("20.0.0.9:1"), [1]);
    assert_eq!(b.p.lengths(), [128, 1, 0]);
    b.found(node(16), [1]);
    assert_eq!(b.p.lengths(), [129, 0, 0]);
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

/// A hash that waits for a question of a lookup.
fn look(b: &mut Bench, n: u32, late: bool, net: u16) {
    let r =
        b.p.round(&hash(n), Rank::new(late, 0, n.into()), net, b.now);
    b.p.rounds.insert(hash(n), r);
    b.p.go_on(hash(n), b.now);
}

/// Nothing waits: whoever has the most goes, and it goes on.
#[test]
fn when_there_is_no_room_the_network_with_the_most_loses_its_worst() {
    let mut b = Bench::new(0);
    // One /16 has 5,000 of them, 45 others have 1,000 each
    for n in 0..250 {
        b.found(at(&format!("60.1.{n}.1:1")), 20 * n..20 * n + 20);
    }
    for n in 0..45 * 50 {
        let from = node(16 * (n / 50) + n % 16);
        b.found(from, 10_000 + 20 * n..10_020 + 20 * n);
    }
    assert_eq!(b.p.lengths()[0], CANDIDATES);
    assert_eq!(b.p.tally().dropped, [0; 2]);
    // Nobody else loses anything, whoever comes and whoever rests
    for n in 0..30 {
        let a = b.ask().unwrap();
        b.p.answered(&a, None, b.now);
        b.found(node(16 * (100 + n)), 900_000 + 20 * n..900_020 + 20 * n);
    }
    assert_eq!(b.p.lengths()[0], CANDIDATES);
    let here = |of: std::ops::Range<u32>| of.filter(|n| b.p.rounds.contains_key(&hash(*n))).count();
    assert!(here(900_000..900_600) >= 600 - 30);
    let gang = here(0..5000);
    assert!(
        here(10_000..55_000) >= 45_000 - 30 && gang <= 5000 - 570,
        "{gang}"
    );
    // The worst is the 20th of an answer, not the first
    assert!((0..250).filter(|n| here(20 * n..20 * n + 1) == 1).count() >= 249);
    let dropped = b.p.tally().dropped;
    b.sampled(at("60.1.255.1:1"), false, [800_000]);
    assert!(!b.p.rounds.contains_key(&hash(800_000)));
    assert_eq!(b.p.tally().dropped, [dropped[0] + 1, 0]);
    // It was no round of theirs
    assert_eq!(b.p.past.look(&hash(800_000), b.now), Look::New);
}

#[test]
fn when_there_is_no_room_for_a_lookup_the_last_one_goes() {
    let mut b = Bench::new(8);
    for n in 0..=LOOKING as u32 {
        look(&mut b, n, false, 1);
        // Nobody is known to begin with
        assert!(b.p.rounds.is_empty());
    }
    assert_eq!(b.p.tally().nobody, LOOKING as u64 + 1);
    b.p.near.note(NodeId([0; 20]), node(0));
    for n in 0..=LOOKING as u32 {
        // One network has more than the other
        look(&mut b, 100_000 + n, n == 6, (n % 3).min(1) as u16);
    }
    assert_eq!((b.p.lengths()[1], b.p.rounds.len()), (LOOKING, LOOKING));
    assert_eq!(b.p.tally().dropped, [0, 1]);
    assert!(b.p.rounds.contains_key(&hash(100_006)));
    // The oldest of that one. Nobody was asked, so it was no round
    assert!(!b.p.rounds.contains_key(&hash(100_001)));
    assert_eq!(b.p.past.look(&hash(100_001), b.now), Look::New);
}

/// A torrent with peers that this node named.
fn give(b: &mut Bench, n: u32, late: bool, peers: u32, by: Contact) {
    let peers: Vec<_> = (0..peers).map(|p| node(3000 + p)).collect();
    let mut r = b.p.round(&hash(n), Rank::new(late, 0, 0), 0, b.now);
    r.others = n == 0;
    b.p.rounds.insert(hash(n), r);
    b.p.rank(hash(n), by, &peers);
}

fn order(b: &mut Bench) -> Vec<InfoHash> {
    let mut order = vec![];
    while let Some(t) = b.p.best(b.now) {
        order.push(t.hash);
        t.claim.end(End::Kept([t.hash; 2]));
    }
    order
}

#[test]
fn more_peers_go_first_but_no_more_than_three_count() {
    let mut b = Bench::new(0);
    for (n, peers) in [(1, 2), (2, 50), (3, 1), (4, 4), (5, 2), (6, 3)] {
        give(&mut b, n, false, peers, node(0));
    }
    give(&mut b, 7, true, 50, node(0));
    // Of those with enough the newest
    assert_eq!(order(&mut b), [6, 4, 2, 5, 1, 3, 7].map(hash));
}

/// Else invented peers, which cost nothing, go before every torrent that has only one or two.
#[test]
fn the_networks_of_those_who_named_peers_take_turns() {
    let mut b = Bench::new(0);
    for n in 0..100 {
        give(&mut b, 100 + n, false, 50, node(n % 16));
    }
    for n in 1..4 {
        give(&mut b, n, false, 1, node(16 * n));
    }
    let order = order(&mut b);
    assert_eq!(order.len(), 103);
    assert!((1..4).all(|n| order[..4].contains(&hash(n))));
}

/// Else a network that is new after weeks would have every turn until it had as many as the others.
#[test]
fn what_a_network_had_fetched_counts_half_after_ten_minutes() {
    for (wait, first) in [(599, 2), (600, 3)] {
        let mut b = Bench::new(0);
        b.now = Duration::ZERO;
        give(&mut b, 1, false, 3, node(0));
        let t = b.p.best(b.now).unwrap();
        t.claim.end(End::Kept([t.hash; 2]));
        b.now = wait * SEC;
        give(&mut b, 2, false, 3, node(16));
        give(&mut b, 3, false, 3, node(0));
        assert_eq!(b.p.best(b.now).unwrap().hash, hash(first));
    }
}

/// SPEC 8.2: nothing that was found is dropped, whatever the answers to the questions under way are. More questions would only
/// reach people for torrents that nobody has time for.
#[test]
fn while_enough_wait_to_be_fetched_nobody_is_asked() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(9000));
    look(&mut b, 1, false, 5);
    for n in 0..100 {
        b.found(node(16 * n), [100 + n]);
    }
    for n in 0..RANKED as u32 - 3 {
        give(&mut b, 10_000 + n, false, 1, node(n % 4096));
    }
    let mut open = vec![];
    for left in [3, 2, 1] {
        assert_eq!((b.p.filled(), b.p.open), (false, 3 - left));
        let turn = if left == 2 {
            Turn::Lookup
        } else {
            Turn::Sampler
        };
        let Next::Ask(a, _) = b.next(turn) else {
            panic!("there was room for {left}")
        };
        open.push(a);
        b.now += SEC;
    }
    let full = |b: &mut Bench| {
        for turn in [Turn::Sampler, Turn::Lookup] {
            let Next::Wait(until) = b.next(turn) else {
                panic!("asked for nothing")
            };
            assert!(until > b.now && until <= b.now + SEC);
        }
    };
    full(&mut b);
    // All three bring one
    for a in &open {
        b.p.answered(a, Some(answer(&names(), &[])), b.now);
    }
    assert_eq!((b.p.lengths()[2], b.p.open), (RANKED, 0));
    full(&mut b);
    assert!(b.p.tally().dropped == [0; 2]);
    // One is fetched, so one is asked about
    let t = b.p.best(b.now).unwrap();
    t.claim.end(End::Kept([t.hash; 2]));
    let Next::Ask(a, _) = b.next(Turn::Sampler) else {
        panic!("one was fetched")
    };
    full(&mut b);
    // Whoever is silent leaves the room to another, and so does a lost way out
    b.p.silent(&a, b.now);
    assert!(matches!(b.next(Turn::Sampler), Next::Ask(..)));
    full(&mut b);
    b.p.lost(b.now);
    assert!(matches!(b.next(Turn::Sampler), Next::Ask(..)));
}

/// SPEC 8.4: it was no failed round, but no more strangers hear of it today.
#[test]
fn a_torrent_that_was_dropped_may_be_asked_about_again_but_not_by_a_lookup() {
    let mut b = Bench::new(8);
    for n in 0..3 {
        b.found(node(16 * n), [1]);
        let a = b.ask().unwrap();
        assert_eq!((a.to, a.tag), (node(16 * n), Who::Sampler));
        b.p.answered(&a, Some(answer(&names()[..1], &[])), b.now);
        // Only the last time were strangers asked
        b.p.rounds.get_mut(&hash(1)).unwrap().others = n == 2;
        b.p.over(&hash(1), End::GivenUp, b.now);
        assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
    }
    b.found(node(100), [1]);
    assert_eq!(b.all(&[], &names()), [(node(100), Who::Sampler)]);
    b.now += DAY;
    b.found(node(100), [1]);
    assert!(b.all(&[], &names()).len() > 1);
    // With no room to remember it, it counts as a round
    let mut b = Bench::new(8);
    for n in 0..LOOKED as u32 {
        b.p.looked.keep(hash(5000 + n), DAY, ());
    }
    for _ in 0..2 {
        give(&mut b, 0, false, 1, node(0));
        b.p.over(&hash(0), End::GivenUp, b.now);
    }
    assert_eq!(b.p.past.look(&hash(0), b.now), Look::Never);
}

#[test]
fn of_an_address_four_ports_are_kept_of_a_network_four_addresses_and_of_a_torrent_32_peers() {
    let mut b = Bench::new(0);
    b.found(node(0), [1]);
    let a = b.ask().unwrap();
    let same = (0..200).map(|port| at(&format!("80.1.1.1:{}", 1000 + port)));
    let near = (2..60).map(|n| at(&format!("80.1.1.{n}:1000")));
    let others = (0..40).map(|n| node(900 + n));
    let peers: Vec<_> = same.chain(near).chain(others).collect();
    b.p.answered(&a, Some(answer(&peers, &[])), b.now);
    let t = b.p.best(b.now).unwrap();
    assert_eq!((t.peers.len(), t.seen, t.sampled), (32, 99, 1));
    let one = |c: &&Contact| ip(**c) == ip(peers[0]);
    assert_eq!(t.peers.iter().filter(one).count(), 4);
    let near = |c: &&Contact| net(**c) == net(peers[0]);
    assert_eq!(t.peers.iter().filter(near).count(), 7);
    assert_eq!(t.peers[7], node(900));
}

/// Fifty addresses of one network say no more than four.
#[test]
fn peers_of_one_network_do_not_make_a_torrent_large() {
    let named: Vec<_> = (1..60).map(|n| at(&format!("80.1.1.{n}:1"))).collect();
    let (peers, count) = choose(&named);
    assert_eq!((peers, count), (named[..4].to_vec(), 4));
    let same: Vec<_> = (1..60).map(|n| at(&format!("80.1.1.1:{n}"))).collect();
    assert_eq!(choose(&same).1, 1);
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

/// SPEC 8.2: one call does a bounded amount of work, whatever waits.
#[test]
fn one_call_puts_64_to_rest_at_most() {
    let mut b = Bench::new(0);
    for n in 0..200 {
        b.found(node(16 * n), [n]);
    }
    b.p.asked.fill(NET_MINUTE);
    let soon = b.now + Duration::from_millis(1);
    for _ in 0..3 {
        assert!(matches!(b.next(Turn::Sampler), Next::Wait(until) if until == soon));
    }
    assert!(matches!(b.next(Turn::Sampler), Next::Wait(until) if until == 60 * SEC));
    b.now = 60 * SEC;
    assert!(matches!(b.next(Turn::Sampler), Next::Ask(..)));
}

#[test]
fn the_walk_has_more_until_enough_networks_are_known_or_an_hour_is_over() {
    let mut b = Bench::new(0);
    for n in 0..YOUNG as u32 {
        assert_eq!(b.p.need(SEC + YOUNG_FOR - SEC), Need::More);
        b.found(node(16 * n), [n]);
        assert_eq!(b.p.need(SEC + YOUNG_FOR), Need::Plain);
    }
    assert_eq!(b.p.need(SEC), Need::Plain);
}

/// A way out that comes up late, or comes back, has an hour of its own: who answers first is as much a matter of luck as
/// after a start.
#[test]
fn the_hour_begins_with_the_first_answer_and_anew_after_a_loss() {
    for how in 0..3 {
        let mut b = Bench::new(0);
        assert_eq!(b.p.need(9 * YOUNG_FOR), Need::More);
        let mut began = 9 * YOUNG_FOR;
        for _ in 0..2 {
            b.now = began;
            match how {
                0 => b.p.heard(b.now),
                1 => drop(b.found(node(0), [1])),
                _ => {
                    let info_hash = hash(9);
                    let what = Query::GetPeers { info_hash };
                    let (at, to, tag) = (b.now, node(0), Who::Sampler);
                    b.p.answered(&Asked { at, to, what, tag }, None, b.now);
                }
            }
            // Later answers change nothing
            b.p.heard(began + 60 * SEC);
            assert_eq!(b.p.need(began + YOUNG_FOR - SEC), Need::More);
            assert_eq!(b.p.need(began + YOUNG_FOR), Need::Plain);
            began += 2 * YOUNG_FOR;
            b.p.lost(began);
            assert_eq!(b.p.need(began + 5 * YOUNG_FOR), Need::More);
            began += 5 * YOUNG_FOR;
        }
    }
}

/// A gang alone can fill the queue. Then the walk is what finds others, so in the first hour it is never slowed.
#[test]
fn the_walk_is_slowed_only_after_the_hour() {
    let mut b = Bench::new(0);
    b.p.heard(SEC);
    for n in 0..RANKED as u32 {
        assert_eq!(b.p.need(SEC + YOUNG_FOR), Need::Plain);
        give(&mut b, 10_000 + n, false, 1, node(0));
    }
    assert_eq!(b.p.need(SEC), Need::More);
    assert_eq!(b.p.need(SEC + YOUNG_FOR), Need::Less);
    for n in 0..YOUNG as u32 {
        b.found(node(16 * n), [n]);
    }
    assert_eq!(b.p.need(YOUNG_FOR), Need::Plain);
    assert_eq!(b.p.need(SEC + YOUNG_FOR), Need::Less);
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
    assert_eq!(b.p.rounds.len(), 1);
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
    t.claim.end(End::Kept([t.hash; 2]));
    // Now it is in the store, and was met again
    assert_eq!(b.found(node(1), [1, 2]), [hash(1)]);
    assert_eq!(b.p.lengths()[0], 1);
}

/// The wiring (#24) has nothing to call for it but `found` and the claims.
#[test]
fn the_panel_hears_of_every_sample_and_every_end() {
    for (end, decided) in [
        (End::Kept([hash(1); 2]), 1),
        (End::Refused([Mark::of(&key(), &hash(1)); 2]), 1),
        (End::Failed, 0),
        (End::GivenUp, 0),
    ] {
        let mut b = Bench::new(8);
        *b.p.past.panel() = Panel::of_every_hash();
        let t = taken(&mut b, 0);
        assert_eq!(b.p.past.panel().counts(), (1, 0));
        t.claim.end(end);
        // Stored or not to be fetched, it is a sample all the same
        b.found(node(64), [1, 2]);
        assert_eq!(b.p.past.panel().counts(), (2, decided), "{end:?}");
        let told = b.p.figures(b.now + 3600 * SEC).unwrap();
        assert_eq!(told.seen, 2);
    }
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
    assert!(b.p.rounds.is_empty() && b.p.nets.is_empty());
}

/// SPEC 6.8. Anybody can send one, under any address.
#[test]
fn what_strangers_ask_for_is_looked_up_once_a_day() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.harvested(hash(1), b.now);
    assert!(b.all(&[], &names()).len() > 1);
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

/// Peers of nobody named by whoever was asked are no failed round either.
#[test]
fn what_strangers_ask_for_never_counts_as_failed() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    for _ in 0..3 {
        b.p.harvested(hash(1), b.now);
        let a = b.ask().unwrap();
        b.p.answered(&a, Some(answer(&names(), &[])), b.now);
        drop(b.p.best(b.now).unwrap());
        b.p.settle(b.now);
        assert_eq!((b.p.heard, b.p.past.look(&hash(1), b.now)), (0, Look::New));
        b.now += DAY;
    }
}

/// Then nobody heard of it, and it may be asked for again.
#[test]
fn a_strangers_question_that_nobody_could_be_asked_about_uses_up_no_day() {
    let mut b = Bench::new(8);
    b.p.harvested(hash(1), b.now);
    assert!(b.p.rounds.is_empty());
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.harvested(hash(1), b.now);
    assert_eq!(b.p.heard, 1);
}

/// In a busy run there are always other lookups.
#[test]
fn one_lookup_question_in_four_is_a_strangers() {
    let mut b = Bench::new(8);
    for n in 0..=255 {
        b.p.near.note(NodeId([n; 20]), node(16 * u32::from(n)));
    }
    for n in 0..1000 {
        look(&mut b, 1000 + n, false, n as u16);
    }
    for n in 0..100 {
        b.p.harvested(hash(n), b.now);
    }
    assert_eq!((b.p.heard, b.p.tally().dropped), (100, [0; 2]));
    let mut theirs = 0;
    for n in 0..40u32 {
        let a = b.ask().unwrap();
        theirs += u32::from((0..100).any(|n| hash(n) == about(&a)));
        b.p.answered(&a, Some(answer(&[], &[node(16 * (100 + n))])), b.now);
    }
    assert_eq!(theirs, 10);
}

/// One forged packet must not take the lookup from a hash that nodes sample.
#[test]
fn a_strangers_question_takes_nothing_from_a_hash_that_is_sampled() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.harvested(hash(1), b.now);
    b.found(node(16), [1]);
    assert_eq!((b.p.heard, b.p.lengths()), (0, [1, 0, 0]));
    let asked = b.all(&[], &names());
    assert_eq!(asked[0], (node(16), Who::Sampler));
    assert!(asked[1..].iter().all(|a| a.1 == Who::Other) && asked.len() > 1);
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

/// Also when more of them wait than are left of the day, and when peers are found.
#[test]
fn about_4096_hashes_of_strangers_others_are_asked_in_a_day() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    for n in 1000..1000 + LOOKED as u32 - 2 {
        b.p.looked.keep(hash(n), DAY, ());
    }
    for n in 0..10 {
        b.p.harvested(hash(n), b.now);
    }
    assert_eq!(b.p.heard, 10);
    let mut about_them = BTreeSet::new();
    while let Some(a) = b.ask() {
        about_them.insert(about(&a));
        b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    }
    assert_eq!((about_them.len(), b.p.heard), (2, 2));
    assert_eq!(b.p.looked.len(), LOOKED);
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
    for n in 1000..1000 + (LOOKED - HEARD) as u32 {
        b.p.looked.keep(hash(n), DAY, ());
    }
    b.p.harvested(hash(9999), b.now);
    assert!(b.p.rounds.is_empty());
    b.now = 2 * DAY;
    b.p.harvested(hash(9999), b.now);
    assert_eq!(b.p.heard, 1);
}

#[test]
fn whoever_samples_a_hash_twice_counts_once() {
    let mut b = Bench::new(8);
    for from in [
        "20.0.0.1:1",
        "20.0.0.1:2",
        "20.1.0.1:1",
        "20.1.0.1:1",
        "20.0.0.1:1",
    ] {
        b.found(at(from), [1]);
    }
    let a = b.ask().unwrap();
    assert_eq!(b.p.rounds[&hash(1)].who.len(), 2);
    b.p.answered(&a, None, b.now);
    let a = b.ask().unwrap();
    // Nor is another node of a network asked that was asked
    b.found(node(1), [1]);
    assert!(b.p.rounds[&hash(1)].samplers.is_empty());
    for n in 0..40 {
        b.found(node(100 + n), [1]);
    }
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    assert_eq!(b.p.best(b.now).unwrap().sampled, WHO as u8);
}

/// An honest node had it first, and nodes with nothing else in line give it as well, to name peers that do not exist.
#[test]
fn who_lies_about_a_torrent_does_not_bar_it_while_somebody_else_has_it() {
    let mut b = Bench::new(8);
    let honest = node(0);
    let gang: Vec<_> = (0..2).map(|n| at(&format!("60.{n}.1.1:1"))).collect();
    let peers = |n: u32| -> Vec<_> { (0..50).map(|i| node(3000 + n + i)).collect() };
    let mut lies = 0;
    // Every day for a year
    for day in 0..365 {
        // It is the eighth of its answer
        let others = 100_000 + 100 * day;
        b.found(honest, (0..8).map(|n| if n == 7 { 1 } else { others + n }));
        for g in &gang {
            b.found(*g, [1]);
        }
        let mut failed = 0;
        loop {
            let a = b.ask().expect("the honest one was not asked");
            let true_one = a.to == honest;
            if about(&a) != hash(1) {
                b.p.answered(&a, None, b.now);
                continue;
            }
            let named = peers(if true_one { 0 } else { 100 });
            b.p.answered(&a, Some(answer(&named, &[])), b.now);
            let t = b.p.best(b.now).unwrap();
            assert_eq!(t.hash, hash(1));
            if true_one {
                // Only so that it can be looked for again tomorrow
                b.p.rounds.get_mut(&hash(1)).unwrap().failed = false;
                t.claim.end(End::GivenUp);
                break;
            }
            failed += 1;
            t.claim.end(End::Failed);
        }
        lies += failed;
        b.all(&[], &[]);
        assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
        b.now += DAY;
    }
    // Two of them in most rounds, and two rounds without anybody else would have been enough
    assert!(lies > 365, "{lies}");
}

/// Also when it is given while the peers of the first are being tried.
#[test]
fn a_round_fails_only_when_every_sampler_was_asked() {
    let mut b = Bench::new(8);
    let t = taken(&mut b, 0);
    for n in 1..6 {
        b.found(node(16 * n), [1]);
    }
    t.claim.end(End::Failed);
    // Four are asked in a round, whoever gives it
    for _ in 0..3 {
        let a = b.ask().unwrap();
        assert_eq!(a.tag, Who::Sampler);
        b.found(node(16 * 50), [1]);
        b.p.answered(&a, Some(answer(&names(), &[])), b.now);
        assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
        b.p.best(b.now).unwrap().claim.end(End::Failed);
    }
    assert!(b.ask().is_none() && b.p.rounds.is_empty());
    // That was one round. The second brings the pause
    assert_eq!(b.p.past.look(&hash(1), b.now), Look::New);
    drop(taken(&mut b, 200));
    b.p.settle(b.now);
    assert_eq!(b.p.past.look(&hash(1), b.now), Look::Never);
}

/// Who gives many hashes of others does not push out one who gives few.
#[test]
fn of_too_many_samplers_the_one_whose_network_waits_with_the_most_is_left_out() {
    let mut b = Bench::new(8);
    for n in 0..5 {
        b.found(node(16 * n), 100 * n + 10..100 * n + 20);
    }
    b.found(node(16 * 3), 900..910);
    b.found(node(5 * 16), [1]);
    for n in 0..5 {
        b.found(node(16 * n), [1]);
    }
    let r = &b.p.rounds[&hash(1)];
    let left: Vec<_> = r.samplers.iter().map(|s| s.0).collect();
    assert_eq!(left, [5, 0, 1, 2].map(|n| node(16 * n)));
    let r = b.p.rounds.get_mut(&hash(1)).unwrap();
    r.samplers.truncate(1);
    r.asked = 3;
    r.names.asked(node(16 * 100));
    // Four were asked: that is all, however many come while it waits for a lookup
    while b.p.rounds[&hash(1)].asked < SAMPLERS as u8 {
        let a = b.ask().unwrap();
        b.p.answered(&a, Some(answer(&[], &names())), b.now);
    }
    b.found(node(16 * 9), [1]);
    let r = &b.p.rounds[&hash(1)];
    assert!(r.samplers.is_empty() && matches!(r.at, At::Looking));
}

/// Its place in the line is in that one's name.
#[test]
fn the_sampler_that_a_hash_waits_for_is_never_left_out() {
    let mut b = Bench::new(8);
    b.found(node(0), [1]);
    // It gets by far the most, and those who come later have no place left, so none of them is first
    for n in 0..4 {
        b.found(node(n), 1000 * n + 100..1000 * n + 220);
    }
    for net in 1..6 {
        b.found(node(16 * net), 10_000 * net..10_000 * net + 128);
        b.found(node(16 * net), [1]);
    }
    let r = &b.p.rounds[&hash(1)];
    assert_eq!((r.samplers.len(), r.samplers[0].0), (SAMPLERS, node(0)));
    assert_eq!(b.p.nets[&net(node(0))], 121);
    b.all(&[], &[]);
    assert!(b.p.nets.is_empty() && b.p.waiting.len() == 0);
}

#[test]
fn networks_take_turns_in_lookups_too() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(9000));
    // The newest first, but for what a network had
    for (n, net) in [(1, 6), (2, 5), (3, 5)] {
        look(&mut b, n, false, net);
    }
    let turn = |b: &mut Bench| {
        b.now += 10 * SEC;
        let Next::Ask(a, _) = b.next(Turn::Lookup) else {
            panic!("nobody was asked")
        };
        about(&a)
    };
    assert_eq!([(); 3].map(|()| turn(&mut b)), [3, 1, 2].map(hash));
}

/// One packet with one hash a hundred times.
#[test]
fn an_answer_is_one_sighting_of_a_torrent() {
    let mut b = Bench::new(8);
    b.p.past
        .ended(&hash(1), End::Kept([hash(1); 2]), false, b.now);
    let met = b.found(node(0), [1, 1, 2, 1, 2].into_iter().chain([1; 95]));
    assert_eq!(met, [hash(1)]);
    assert_eq!(b.p.lengths(), [1, 0, 0]);
    assert_eq!(b.found(node(16), [1]), [hash(1)]);
}

/// A house with sixty nodes, among others of its /16.
#[test]
fn in_a_network_the_first_hash_of_each_24_goes_before_the_second_of_any() {
    let mut b = Bench::new(0);
    for n in 1..5 {
        b.found(node(n), [100 * n, 100 * n + 1]);
    }
    for n in 0..60 {
        b.found(at(&format!("20.0.0.{}:1", 1 + n)), [n]);
    }
    let mut theirs = 0;
    for _ in 0..8 {
        let a = b.ask().unwrap();
        theirs += u32::from(net(a.to) == net(node(0)));
        b.now += 2 * SEC;
        b.p.answered(&a, None, b.now);
    }
    assert!((1..=2).contains(&theirs), "{theirs}");
}

/// Then the way out is there, and one that is silent is itself silent.
#[test]
fn an_answer_to_either_stage_shows_that_the_way_out_is_there() {
    for walk in [false, true] {
        let mut b = Bench::new(0);
        b.found(node(0), [1]);
        b.found(node(16), [2]);
        let [a, c] = [b.ask().unwrap(), b.ask().unwrap()];
        b.now += SEC;
        match walk {
            true => drop(b.found(node(32), [3])),
            false => b.p.answered(&c, Some(answer(&names(), &[])), b.now),
        }
        b.now += SEC;
        b.p.silent(&a, b.now);
        // Its round failed, and was not given up
        assert_eq!(b.p.tally().nobody, 1, "{walk}");
    }
}

/// Whoever wants to know what Sift refuses, or wants it asked about, learns and gets nothing.
#[test]
fn what_is_refused_or_stored_is_not_looked_up_for_a_stranger() {
    let mut b = Bench::new(8);
    b.p.near.note(NodeId([0; 20]), node(0));
    b.p.past.learn(&Mark::of(&key(), &hash(1)));
    b.p.past
        .ended(&hash(2), End::Kept([hash(2); 2]), false, b.now);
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
        let known = b.p.near.to(&hash(9), |_| true);
        assert_eq!(known.is_empty(), silent);
        b.all(&[], &[]);
    }
}

/// The send rate goes by how many of those answer that answered before (SPEC 8.4).
#[test]
fn a_sampler_counts_as_known_when_it_answered_a_request_for_samples() {
    let mut b = Bench::new(0);
    b.q.sampled(node(16), 3600, b.now, 0);
    b.found(node(0), [1]);
    b.found(node(16), [2]);
    for _ in 0..2 {
        b.now += SEC;
        let Next::Ask(a, ticket) = b.next(Turn::Sampler) else {
            panic!("nobody was asked")
        };
        assert_eq!(ticket.is_known(), a.to == node(16));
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
    assert_eq!(b.p.near.to(&hash(9), |_| true).len(), 1);
    let a = b.ask().unwrap();
    // With another id, which makes it two
    b.p.answered(&a, Some(answer(&names(), &[])), b.now);
    assert_eq!(b.p.near.to(&hash(9), |_| true).len(), 2);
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

#[path = "tests/crowd/tests.rs"]
mod crowd;
