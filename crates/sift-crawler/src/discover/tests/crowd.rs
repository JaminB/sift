//! A DHT of millions, for what a small one hides: where more nodes can be asked than there is time for, whoever names
//! most decides who is asked. Nothing of it is in memory, since every node is a number. It has no packets and so no emission
//! check: the walk alone is tested, and the simulator of `sift-net` does the rest.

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
}

const PORTS: u32 = 4;
/// Their /8, above all honest nodes.
const GANG: u32 = 60;

impl Gang {
    fn member(&self, n: u32) -> Contact {
        let ip = n / PORTS;
        let (net16, rest) = (ip % self.net16s, ip / self.net16s);
        let (net, host) = (rest / 15, rest % 15);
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
    fn new(honest: u32, gang: Option<Gang>) -> Self {
        assert!((20 << 24) + (honest << 8) < GANG << 24, "no room");
        Self {
            w: Walk::new(Arrival, 200, 5),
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
                        true => {
                            gang.member((*count / (16 - gang.own).max(1) * gang.own + i) % members)
                        }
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
            seeds: None,
            downloaders: None,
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
    }
}

/// `cargo test --release -p sift-crawler crowd -- --ignored --nocapture`
#[test]
#[ignore = "takes a minute or two; its numbers are in #21"]
fn capture_measured() {
    let agree = |g| Gang { agree: true, ..g };
    let patient = |g| Gang { patient: true, ..g };
    let own = |own, g| Gang { own, ..g };
    let gangs = [
        None,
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
                let mut c = Crowd::new(all, g);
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
                let mut c = Crowd::new(honest, None);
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
        let mut c = Crowd::new(HONEST, g);
        c.go(900 * SEC);
        let sent = c.sent.iter().filter(|s| s.0 >= 600 * SEC);
        let honest = sent.filter(|s| s.1 == Kind::Honest).count();
        (honest as f64, c.shares(600 * SEC)[0])
    };
    std::thread::scope(|s| {
        let gangs = [
            None,
            Some(gang(240, 1)),
            Some(gang(960, 240)),
            Some(coordinated),
            Some(everybody),
        ];
        let runs = gangs.map(|g| (g, s.spawn(move || counted(g))));
        let all = runs.map(|(g, run)| (g, run.join().unwrap()));
        let alone = all[0].1.0;
        for (g, (honest, share)) in all {
            assert!(share > 0.93, "{g:?}: {share}");
            assert!(honest > 0.9 * alone, "{g:?}: {honest} of {alone}");
        }
    });
}

/// Four hours in which the tunnel is up and nothing comes through it.
#[test]
fn an_outage_costs_no_node_and_asks_for_the_bootstrap_list_seldom() {
    let mut c = Crowd::new(20_000, None);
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
