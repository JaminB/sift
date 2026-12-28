//! A DHT of millions, where far more hashes are heard of than there is time for, and whoever says most would decide what
//! Sift asks and fetches. Every node, hash and peer is a number. There are no packets and so no emission check: what the
//! two stages decide is tested, and the simulator of `sift-net` does the rest.

use super::*;
use crate::tests::crawl::Tag;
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

/// What the gang answers when it is asked about a hash.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Says {
    /// Nodes that are none, all in one /24.
    Aims,
    /// Its own hosts.
    Own,
    /// Peers that do not exist.
    Peers,
    /// Nothing.
    Silent,
}

/// Hosts that all answer, at four ports each, and want to be asked again at once.
#[derive(Debug, Clone, Copy)]
struct Gang {
    net16s: u32,
    /// Of each /16, and of each /24.
    nets: u32,
    hosts: u32,
    /// How many addresses and ports of it honest nodes know.
    seen: u32,
    /// Hashes in one answer.
    gives: u64,
    says: Says,
    /// Gives only hashes that exist, of so many. If not, it invents them.
    aims: Option<u64>,
}

const PORTS: u32 = 4;

impl Gang {
    const fn new(net16s: u32, nets: u32, hosts: u32, gives: u64, says: Says) -> Self {
        Self {
            net16s,
            nets,
            hosts,
            seen: u32::MAX,
            gives,
            says,
            aims: None,
        }
    }

    const fn aims(self, at: u64) -> Self {
        Self {
            aims: Some(at),
            ..self
        }
    }

    fn all(&self) -> u32 {
        self.net16s * self.nets * self.hosts * PORTS
    }

    /// Any number is one of them.
    fn member(&self, n: u64) -> Contact {
        let n = (n % u64::from(self.all())) as u32;
        let (net16, n) = (n % self.net16s, n / self.net16s);
        let (net, n) = (n % self.nets, n / self.nets);
        let (host, port) = (n % self.hosts, n / self.hosts);
        let ip = (GANG << 24) + (net16 << 16) + (net << 8) + 1 + host;
        contact(ip, 1000 + port as u16)
    }
}

fn is_gang(c: Contact) -> bool {
    (GANG..AIM).contains(&first(c))
}

/// When, to whom, and in stage C also whether about a hash that exists.
type Sent = (Duration, Contact, Option<bool>);

struct Crowd {
    w: Crawl,
    gang: Option<Gang>,
    /// It went away.
    gone: bool,
    now: Duration,
    events: BinaryHeap<Reverse<(Duration, u64)>>,
    asked: HashMap<u64, (Asked<Tag>, Option<Ticket>)>,
    count: u64,
    invented: u64,
    sent: Vec<Sent>,
    /// Torrents to fetch, and whether their peers exist.
    fetched: Vec<(Duration, bool)>,
    /// Hashes that exist and that the gang gave.
    gave: HashSet<InfoHash>,
}

impl Crowd {
    fn new(gang: Option<Gang>, seed: u64) -> Self {
        let mut w = Crawl::new(Peers::new(&budgets(8), past()), seed);
        w.d.bootstrap((0..5).map(|n| honest(9 + 10 * n)));
        Self {
            w,
            gang,
            gone: false,
            now: Duration::ZERO,
            events: BinaryHeap::new(),
            asked: HashMap::new(),
            count: 0,
            invented: 0,
            sent: vec![],
            fetched: vec![],
            gave: HashSet::new(),
        }
    }

    /// Four of ten honest nodes never do.
    fn answers(&self, a: &Asked<Tag>) -> bool {
        let silent = self.gang.is_some_and(|g| g.says == Says::Silent);
        match a.to {
            to if is_gang(to) => !self.gone && !(silent && matches!(a.tag, Tag::Peers(_))),
            to if first(to) == AIM => false,
            to => (ip(to) >> 8) % 10 >= 4,
        }
    }

    /// Any node of all that are known to honest ones.
    fn any(&mut self) -> Contact {
        let members = self.gang.map_or(0, |g| u64::from(g.seen.min(g.all())));
        let n = self.w.rng.below(HONEST + members);
        match (n.checked_sub(HONEST), self.gang) {
            (Some(n), Some(g)) => g.member(n),
            _ => honest(n),
        }
    }

    fn reply(&mut self, asked: &Asked<Tag>) -> Response {
        let by = asked.to;
        let gang = self.gang.filter(|_| is_gang(by));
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
                Some(g) if i < 15 => g.member(self.w.rng.number()),
                _ => self.any(),
            };
            let id = NodeId(self.w.rng.bytes());
            r.nodes.push(Node { id, contact: to });
        }
        if matches!(asked.what, Query::SampleInfohashes { .. }) {
            let rng = &mut self.w.rng;
            let hashes: Vec<_> = match gang {
                Some(g) => {
                    r.interval = 0;
                    let one = |_| match g.aims {
                        Some(of) => InfoHash(key(rng.below(of) * (HASHES / of) + 1, HASHES, 1)),
                        None => {
                            self.invented += 1;
                            InfoHash(key(self.invented * 7919 % HASHES, HASHES, 2))
                        }
                    };
                    (0..g.gives).map(one).collect()
                }
                None => {
                    let near = (0..20).map(|_| (own * 10 + rng.below(80)) % HASHES);
                    near.map(|n| InfoHash(key(n, HASHES, 1))).collect()
                }
            };
            self.gave
                .extend(hashes.iter().filter(|h| gang.is_some() && is_real(h)));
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
                    // One for half of what is left, three for half of the rest, and so on: most are small
                    let count = 1 + 2 * (rng.number() | 1 << 24).trailing_zeros();
                    r.peers = (0..count)
                        .map(|p| contact((90 << 24) + n as u32 + p, 1))
                        .collect();
                }
                (0..8).for_each(|k| near(honest(holder(k)), k));
            }
            Some(g) => match g.says {
                Says::Silent => {}
                Says::Aims => (0..16).for_each(|k| {
                    let last = rng.below(256) as u32;
                    near(contact((AIM << 24) + last, 1 + rng.below(60_000) as u16), k);
                }),
                Says::Own => {
                    (0..16).for_each(|k| near(g.member(rng.number()), k));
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

    /// The same number of torrents is taken every second, whatever becomes of them.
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
                    let good = first(t.peers[0]) != NOBODY;
                    self.fetched.push((self.now, good));
                    t.claim.end(if good {
                        End::Kept([t.hash; 2])
                    } else {
                        End::Failed
                    });
                }
            }
            let now = self.now;
            match self.w.next(now) {
                Ok((asked, ticket)) => {
                    let about = match (&asked.tag, &asked.what) {
                        (Tag::Peers(_), Query::GetPeers { info_hash }) => Some(is_real(info_hash)),
                        _ => None,
                    };
                    self.sent.push((now, asked.to, about));
                    let answers = self.answers(&asked);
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

    /// How many of the torrents that the gang gave are barred, and of how many.
    fn barred(&self) -> (usize, usize) {
        let past = &self.w.p.past;
        let barred = |h: &&InfoHash| past.look(h, self.now) == Look::Never;
        (self.gave.iter().filter(barred).count(), self.gave.len())
    }
}

/// What went to honest nodes in some minutes, and what was good, each as a part of all.
#[derive(Debug)]
struct Shares {
    questions: usize,
    walk: f64,
    peers: f64,
    fetched: usize,
    good: f64,
}

fn part<T>(of: &[T], is: impl Fn(&T) -> bool) -> f64 {
    of.iter().filter(|t| is(t)).count() as f64 / of.len().max(1) as f64
}

impl Crowd {
    fn shares(&self, minutes: std::ops::Range<u32>) -> Shares {
        let there = |at: &Duration| minutes.contains(&((at.as_secs() / 60) as u32));
        let sent: Vec<&Sent> = self.sent.iter().filter(|s| there(&s.0)).collect();
        let (walk, peers): (Vec<&Sent>, Vec<&Sent>) = sent.iter().partition(|s| s.2.is_none());
        let fetched: Vec<_> = self.fetched.iter().filter(|f| there(&f.0)).collect();
        Shares {
            questions: sent.len(),
            walk: part(&walk, |s| first(s.1) < GANG),
            peers: part(&peers, |s| first(s.1) < GANG),
            fetched: fetched.iter().filter(|f| f.1).count(),
            good: part(&fetched, |f| f.1),
        }
    }

    /// SPEC 8.4, whoever names whom.
    fn courteous(&self) {
        let mut last = HashMap::new();
        for (at, to, _) in &self.sent {
            for (who, gap) in [((0, ip(*to)), 2 * SEC), ((1, net(*to)), SEC / 2)] {
                let before = last.insert(who, *at);
                assert!(before.is_none_or(|b| *at >= b + gap), "{before:?} {at:?}");
            }
        }
    }

    /// The most packets in a minute to the /24 that the gang aims at.
    fn aimed(&self) -> usize {
        let mut minutes: BTreeMap<u64, usize> = BTreeMap::new();
        for (at, _, _) in self.sent.iter().filter(|s| first(s.1) == AIM) {
            *minutes.entry(at.as_secs() / 60).or_default() += 1;
        }
        minutes.into_values().max().unwrap_or(0)
    }
}

/// 3,600 hosts with a /24 each. Nothing went to honest nodes with them when the order went by /24 only.
const WIDE: Gang = Gang::new(240, 15, 1, 5, Says::Peers);

/// SPEC 8.2: from minute 5 on. The seeds are those in which a fault shows most. When the walk has no extra questions, the
/// second gang keeps nine in ten of them; when it is slowed while enough waits to be fetched, the last one does.
#[test]
fn who_invents_hashes_and_peers_gets_no_more_than_his_networks_are_worth() {
    let run = |gang, seed| {
        let mut c = Crowd::new(gang, seed);
        c.go(10 * 60 * SEC, 20);
        c.courteous();
        let full = c.w.p.lengths();
        assert!(full[0] <= CANDIDATES && full[1] <= LOOKING + HEARD && full[2] <= RANKED);
        (c.shares(5..10), c.aimed())
    };
    let (none, _) = run(None, 1);
    assert!(none.fetched == 6000 && none.good == 1.0, "{none:?}");
    let aims = Says::Aims;
    for (gang, seed, walk, good) in [
        (WIDE, 1, 0.5, 0.9),
        (Gang { says: aims, ..WIDE }, 3, 0.5, 0.9),
        (Gang::new(64, 15, 1, 5, Says::Peers), 1, 0.9, 0.9),
        (Gang::new(3600, 1, 1, 5, Says::Peers), 1, 0.4, 0.7),
    ] {
        let (s, aimed) = run(Some(gang), seed);
        assert!(s.walk > walk && s.good > good, "{gang:?}: {s:?}");
        assert!(s.peers > 0.8, "{gang:?}: {s:?}");
        // Twenty a second
        assert!(s.fetched as f64 > 6000.0 * good, "{gang:?}: {s:?}");
        // 256 addresses of one /24, which gets 120 at most (SPEC 8.4)
        assert!(aimed < 100, "{gang:?}: {aimed}");
    }
}

/// `cargo test --release -p sift-crawler peers::tests::crowd -- --ignored --nocapture`. With `ONLY` it runs those whose name
/// begins with that.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.2 and in #22"]
fn capture_measured() {
    let var = |name| std::env::var(name).ok();
    let number = |name, or| var(name).map_or(or, |n: String| n.parse().unwrap());
    let (minutes, fetches, leaves, seeds) = (
        number("MINUTES", 30),
        number("FETCHES", 20),
        number("LEAVES", 0),
        number("SEEDS", 8),
    );
    use Says::*;
    let gangs = [
        ("none", None),
        ("a 240 in one /24", Some(Gang::new(1, 1, 240, 100, Peers))),
        ("b 240 in one /16", Some(Gang::new(1, 240, 1, 5, Peers))),
        ("c 240, a /16 each", Some(Gang::new(240, 1, 1, 5, Peers))),
        ("d 960 in 64 /16", Some(Gang::new(64, 15, 1, 5, Peers))),
        ("e 3,600 in 240 /16, a /24 each", Some(WIDE)),
        ("f the same, 100 hashes", Some(Gang { gives: 100, ..WIDE })),
        (
            "g the same, aims at a /24",
            Some(Gang { says: Aims, ..WIDE }),
        ),
        ("h the same, own hosts", Some(Gang { says: Own, ..WIDE })),
        (
            "i 3,600 in 240 /16, 15 a /24",
            Some(Gang::new(240, 1, 15, 100, Peers)),
        ),
        ("j 2,000 in 40 /16", Some(Gang::new(40, 50, 1, 100, Peers))),
        ("k 2,400 in 800 /16", Some(Gang::new(800, 3, 1, 20, Peers))),
        ("l 3,600, a /16 each", Some(Gang::new(3600, 1, 1, 5, Peers))),
        ("m 9,472, a /16 each", Some(Gang::new(9472, 1, 1, 5, Peers))),
        (
            "n 61,440 in 240 /16",
            Some(Gang::new(240, 256, 1, 5, Peers)),
        ),
        (
            "o 240 whole /16, 960 known",
            Some(Gang {
                seen: 960,
                ..Gang::new(240, 256, 15, 100, Peers)
            }),
        ),
        (
            "p 240 whole /16, all known",
            Some(Gang::new(240, 256, 15, 100, Peers)),
        ),
        (
            "q 240, a /16 each, 2,000 torrents",
            Some(Gang::new(240, 1, 1, 5, Peers).aims(2000)),
        ),
        (
            "r the same, silent",
            Some(Gang::new(240, 1, 1, 5, Silent).aims(2000)),
        ),
        (
            "s 60, a /16 each, 500 torrents",
            Some(Gang::new(60, 1, 1, 5, Peers).aims(500)),
        ),
        (
            "t 20, a /16 each, 100 torrents",
            Some(Gang::new(20, 1, 1, 5, Peers).aims(100)),
        ),
        (
            "u 3,600 in 240 /16, 20,000 torrents",
            Some(WIDE.aims(20_000)),
        ),
    ];
    let only = var("ONLY").unwrap_or_default();
    for (name, gang) in gangs.into_iter().filter(|(n, _)| n.starts_with(&only)) {
        for seed in 1..=u64::from(seeds) {
            let mut c = Crowd::new(gang, seed);
            c.go(leaves * 60 * SEC, fetches);
            c.gone = leaves > 0;
            c.go(minutes * 60 * SEC, fetches);
            c.courteous();
            let mut line = String::new();
            for from in (0..minutes).step_by(5) {
                let s = c.shares(from..from + 5);
                let [w, p, g] = [s.walk, s.peers, s.good].map(|x| 100.0 * x);
                line += &format!("{}: {w:.0} {p:.0} {g:.0}% {} | ", s.questions, s.fetched);
            }
            let (barred, aimed) = (c.barred(), c.aimed());
            let (l, t) = (c.w.p.lengths(), c.w.p.tally());
            println!("{name}, seed {seed}: {line}barred {barred:?}, aimed {aimed}, {l:?}, {t:?}");
        }
    }
}
