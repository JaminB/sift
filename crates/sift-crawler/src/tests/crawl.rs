//! The stages A to E together in the simulator, with what the tests and measurements of each stage turn off or look at. How
//! they run in the program is in [`crate::crawl`].

use crate::{
    budget::Budgets,
    dicts::{Crew, Fetched, Worker},
    discover::{self, Arrival, Discover, Step},
    open::{Asked, Heard, Open},
    pace::Ticket,
    panel::Panel,
    past::{End, Past, Stored},
    peers::{Next, Peers, Who},
    queries::Queries,
    turn::{Need, Turn, Turns},
};
use sift_core::mark::InstallKey;
use sift_net::{
    sim::{Rng, Sim, dht::Dht},
    transport::Transport,
};
use sift_store::deny::{Set, View};
use sift_wire::{
    addr::{Contact, Filter},
    id::{InfoHash, NodeId},
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    future::{Future, pending, poll_fn},
    net::SocketAddrV4,
    pin::pin,
    task::Poll,
    time::Duration,
};
use tokio::{sync::mpsc, time::sleep};

pub fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

pub fn filter() -> Filter {
    Filter::new(vec![])
}

pub fn at(s: &str) -> Contact {
    filter().allow(s.parse().unwrap()).unwrap()
}

/// The store of a test.
#[derive(Default)]
pub struct Shelf(pub HashSet<InfoHash>);

impl Stored for Shelf {
    fn holds(&self, hash: &InfoHash) -> bool {
        self.0.contains(hash)
    }

    fn add(&mut self, hash: &InfoHash) {
        self.0.insert(*hash);
    }
}

pub fn past() -> Past<Shelf> {
    let set: Vec<u8> = Set::new(0)
        .pieces(&key())
        .iter()
        .flatten()
        .copied()
        .collect();
    let denied = View::read(&set[..], &key()).unwrap();
    Past::new(&key(), Shelf::default(), denied, Panel::small())
}

/// The two stages together.
pub struct Crawl {
    pub d: Discover,
    pub p: Peers<Shelf>,
    pub q: Queries,
    pub open: Open<Tag>,
    pub turns: Turns,
    pub rng: Rng,
    /// Of 256 hashes, how many are looked at. The same ones in every run.
    pub panel: u16,
    /// All nodes of the simulator are of a few /16, so the rule for the first minutes would never end in it.
    pub small: bool,
    /// Takes torrents as fast as they come, so none is dropped.
    pub found: Vec<(InfoHash, Vec<Contact>, u16)>,
    pub walked: u64,
    pub stored: u64,
    /// Every hash a node gave, once.
    pub sampled: BTreeSet<InfoHash>,
    /// Off, it asks nobody about a hash he sampled.
    pub h1: bool,
    /// Fetches what is found. Without it nothing is, and `found` has it.
    pub fetching: Option<Fetching>,
}

/// Stages D and E, and in place of the filter one that lets all of it through.
pub struct Fetching {
    pub crew: Crew<Sim>,
    pub queue: mpsc::Receiver<Fetched>,
    pub worker: Option<Worker<Sim>>,
    /// Torrents under way at most. More than there are workers says nothing.
    pub most: u64,
    /// None is taken before then.
    pub from: Duration,
    /// When each was taken, and of those that came, how long it took and what came.
    pub taken: HashMap<InfoHash, Duration>,
    pub got: Vec<(InfoHash, Duration, Vec<u8>)>,
    /// Nobody reads the queue.
    pub deaf: bool,
}

impl Fetching {
    pub fn new((crew, queue): (Crew<Sim>, mpsc::Receiver<Fetched>)) -> Self {
        Self {
            crew,
            queue,
            worker: None,
            most: u64::MAX,
            from: Duration::ZERO,
            taken: HashMap::new(),
            got: vec![],
            deaf: false,
        }
    }

    /// Torrents that a worker has.
    pub fn busy(&self) -> u64 {
        let t = self.crew.tally();
        t.torrents - t.failed - t.given_up - self.got.len() as u64
    }

    /// Gives workers what there is, as long as both are there.
    fn feed(&mut self, p: &mut Peers<Shelf>, now: Duration) {
        while self.worker.is_some()
            && now >= self.from
            && self.busy() < self.most
            && let Some(t) = p.best(now)
        {
            self.taken.insert(t.hash, now);
            let worker = self.worker.take();
            worker.unwrap().fetch(t);
        }
    }

    fn take(&mut self, f: Fetched, now: Duration) {
        let hash = f.claim.hash();
        let took = now - self.taken[&hash];
        self.got.push((hash, took, f.dict.bytes().to_vec()));
        f.claim.end(End::kept(&f.dict));
    }

    async fn next(&mut self) -> Event {
        let (idle, deaf) = (self.worker.is_none(), self.deaf);
        let (crew, queue) = (&self.crew, &mut self.queue);
        let mut fetched = pin!(async {
            match deaf {
                true => pending().await,
                false => queue.recv().await,
            }
        });
        let mut worker = pin!(async {
            match idle {
                true => crew.idle().await,
                false => pending().await,
            }
        });
        poll_fn(|cx| {
            if let Poll::Ready(Some(f)) = fetched.as_mut().poll(cx) {
                return Poll::Ready(Event::Fetched(f));
            }
            match worker.as_mut().poll(cx) {
                Poll::Ready(Some(w)) => Poll::Ready(Event::Idle(w)),
                _ => Poll::Pending,
            }
        })
        .await
    }
}

enum Event {
    Packet(SocketAddrV4, Vec<u8>),
    Fetched(Fetched),
    Idle(Worker<Sim>),
    Time,
}

/// The first of them.
async fn event(sim: &Sim, f: &mut Option<Fetching>, wait: Duration) -> Event {
    let mut packet = pin!(sim.recv());
    let mut other = pin!(async {
        match f {
            Some(f) => f.next().await,
            None => pending().await,
        }
    });
    let mut time = pin!(sleep(wait));
    poll_fn(|cx| {
        if let Poll::Ready((from, data)) = packet.as_mut().poll(cx) {
            return Poll::Ready(Event::Packet(from, data));
        }
        if let Poll::Ready(e) = other.as_mut().poll(cx) {
            return Poll::Ready(e);
        }
        time.as_mut().poll(cx).map(|()| Event::Time)
    })
    .await
}

#[derive(Debug, Clone, Copy)]
pub enum Tag {
    Walk(Step),
    Peers(Who),
}

impl Crawl {
    pub fn new(p: Peers<Shelf>, seed: u64) -> Self {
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
            sampled: BTreeSet::new(),
            h1: true,
            fetching: None,
        }
    }

    /// The next question, or when there may be one.
    pub fn next(&mut self, now: Duration) -> Result<(Asked<Tag>, Ticket), Duration> {
        let mut wait = Duration::MAX;
        for turn in self.turns.order(self.need(now)) {
            // Without H1 lookups are all there is, and have the turns of both
            let ask = match turn {
                Turn::Sampler if !self.h1 => Turn::Lookup,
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

    pub async fn go(&mut self, sim: &Sim, end: Duration) {
        let filter = filter();
        while sim.now() < end {
            let now = sim.now();
            while let Some(asked) = self.open.late(now) {
                match asked.tag {
                    Tag::Walk(step) => self.d.silent(&asked.tagged(|_| step), now),
                    Tag::Peers(who) => self.p.silent(&asked.tagged(|_| who), now),
                }
            }
            if let Some(f) = &mut self.fetching {
                f.feed(&mut self.p, now);
            }
            while self.fetching.is_none()
                && let Some(t) = self.p.best(now)
            {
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
            let event = event(sim, &mut self.fetching, until.saturating_sub(now)).await;
            let now = sim.now();
            let (from, data) = match (event, &mut self.fetching) {
                (Event::Packet(from, data), _) => (from, data),
                (Event::Fetched(got), Some(f)) => {
                    f.take(got, now);
                    continue;
                }
                (Event::Idle(worker), Some(f)) => {
                    f.worker = Some(worker);
                    continue;
                }
                _ => continue,
            };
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
                            self.sampled.extend(&f.samples.hashes);
                            self.stored += self.p.found(&f, now).len() as u64;
                        }
                    }
                    Tag::Peers(who) => {
                        self.d.heard(asked.to, now);
                        self.p.answered(&asked.tagged(|_| who), answer, now);
                    }
                },
                Heard::Question(hash) => self.p.harvested(hash, now),
                Heard::Named(_) | Heard::Nothing => {}
            }
        }
    }

    /// Torrents that exist, with a peer that has them.
    pub fn real(&self, dht: &Dht) -> usize {
        let real = |(hash, peers, _): &&(InfoHash, Vec<Contact>, u16)| {
            let swarm = dht.swarm(hash);
            peers.iter().any(|p| swarm.contains(&p.addr()))
        };
        self.found.iter().filter(real).count()
    }
}
