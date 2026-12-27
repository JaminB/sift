//! Stage A (SPEC 8.2): a walk through the DHT in which every `sample_infohashes` brings hashes and also the next nodes to
//! ask. `find_node` is for when nobody is left to ask for samples: at the start after a restart, or when the way
//! ends at nodes without BEP 51.
//!
//! Nothing here sends or waits. [`Discover::next`] says what to send, [`Open`](crate::open::Open) finds the question an
//! answer belongs to, and [`Discover::answered`] takes it.
//!
//! **Whom to believe.** An answer names nodes, and to name one costs nothing. So a node that two others named, from
//! different /16 networks, is asked before one that only one did. A chain of nodes that each only the one before named
//! ends after [`FAR`] steps: a host that invents nodes, or has a whole network of them, leads the walk that far and no
//! further. Then it goes on from a node that is known to answer.
//!
//! **What is kept** is bounded: [`NAMED`] nodes to ask, [`KNOWN`] that answered, and never more than a few of one /24.
//! None of it is a hash: those go to whoever called.

use crate::{
    courtesy::net,
    open::Asked,
    pace::Ticket,
    queries::{Queries, Wait},
};
use sift_core::{
    mark::InstallKey,
    nodes::{self, Cache},
};
use sift_wire::{
    addr::{Contact, Filter},
    id::{InfoHash, NodeId},
    krpc::{Node, Query, Response, Samples},
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    time::Duration,
};

/// Nodes named and not asked yet. At the default budget that is 5 minutes of work, in about 10 MB.
const NAMED: usize = 1 << 16;
/// Of one /24. Those who hold a whole one get no more of the walk than others.
const NAMED_NET: u8 = 4;
/// Steps from a node that is believed to one that nobody else named. A step brings 8 nodes, so two make 72 for one
/// `find_node`. A host that invents nodes, all of which answer, can name 16 and so waste 272 queries. With three steps
/// it would be 4,368, and little gained: 1% more hashes in a simulated DHT of 200,000 nodes.
const FAR: u8 = 2;
/// No chain is ended before so many nodes are known, or so many were asked: in the first minute nearly everybody was named
/// once. Without the second number a few hostile nodes to start from could keep it so for ever.
const GROWN: usize = 500;
const EARLY: u32 = 5000;

/// Nodes that answered, to go on from and for `nodes.bin`. One of each /24.
const KNOWN: usize = nodes::MAX_NODES;
/// When there are that many, the oldest makes room for a new one, but not more often than this: in a few minutes
/// nobody can fill the list for the next start.
const TURN: Duration = Duration::from_secs(5);
/// A known node that is silent so often in a row is none any more. Once can be a lost packet.
const SILENT: u8 = 2;

/// A node that has to wait longer than this is dropped. It will be named again.
const SOON: Duration = Duration::from_secs(10);
/// Between two `find_node`, at most and at least. The pause is halved when the last one helped, and doubled when not.
const LOOK: Duration = Duration::from_secs(1);
const LOOK_LEAST: Duration = Duration::from_millis(16);
/// It helped when it named so many new nodes.
const HELPED: usize = 4;

/// Which of the nodes that may be asked is next: the seam for H10 (SPEC 8.3).
pub trait Order {
    /// One of `waiting`, which is not empty. The keys count up in the order of arrival.
    fn choose(&mut self, waiting: &BTreeMap<u64, Named>, random: &mut dyn FnMut() -> u64) -> u64;

    /// A node that was chosen gave these samples.
    fn sampled(&mut self, _from: &Named, _hashes: &[InfoHash]) {}
}

/// Whoever was named first.
pub struct Arrival;

impl Order for Arrival {
    fn choose(&mut self, waiting: &BTreeMap<u64, Named>, _: &mut dyn FnMut() -> u64) -> u64 {
        waiting.first_key_value().map_or(0, |(n, _)| *n)
    }
}

/// A node to ask for samples.
#[derive(Debug, Clone, Copy)]
pub struct Named {
    pub to: Contact,
    /// The first 12 bits of its id, as others say.
    pub prefix: u16,
    /// The /16 of the only one who named it. None when it is believed.
    by: Option<u16>,
    /// Steps from the last node that was believed.
    far: u8,
}

/// What was asked, to come back with the answer.
#[derive(Debug, Clone, Copy)]
pub enum Step {
    Sample(Named),
    Look,
}

/// What to do now.
#[derive(Debug)]
pub enum Next {
    /// Give it to [`Open::ask`](crate::open::Open::ask) and send the packet at once.
    Ask(Asked<Step>, Ticket),
    /// Nothing before this time, unless an answer comes.
    Wait(Duration),
    /// Nobody is known, unless an answer that is still to come names someone. Only now is it time for the
    /// bootstrap list of the config, and only for its names may DNS be asked (SPEC 6.5).
    Lost,
}

/// The samples of one node.
#[derive(Debug)]
pub struct Found {
    /// Who has them, and so is the first to ask for peers (H1).
    pub from: Contact,
    /// As it says itself.
    pub id: NodeId,
    pub samples: Samples,
}

pub struct Discover<O = Arrival> {
    order: O,
    /// Those to ask, by when they came: the ones that are believed, and the others.
    waiting: [BTreeMap<u64, Named>; 2],
    /// Those whose address or network was asked a moment ago, by when they may be.
    resting: BTreeMap<(Duration, u64), Named>,
    /// Where each of them is.
    places: HashMap<Contact, Place>,
    /// How many of them a /24 has.
    nets: HashMap<u32, u8>,
    known: VecDeque<Known>,
    count: u64,
    /// Requests for samples so far.
    asked: u32,
    /// When the oldest known one may make room again.
    turn: Duration,
    /// When the next `find_node` may leave, and the pause after it.
    look: Duration,
    pause: Duration,
}

#[derive(Clone, Copy)]
enum Place {
    Waiting(usize, u64),
    Resting(Duration, u64),
}

struct Known {
    at: Contact,
    /// Whether it did, in this run or before. The bootstrap list only says so, and it is not for `nodes.bin`.
    answered: bool,
    /// Questions in a row that it left unanswered.
    silent: u8,
}

const BELIEVED: usize = 0;
const ONCE: usize = 1;

impl Named {
    fn list(&self) -> usize {
        match self.by {
            None => BELIEVED,
            Some(_) => ONCE,
        }
    }
}

impl<O: Order> Discover<O> {
    pub fn new(order: O) -> Self {
        Self {
            order,
            waiting: Default::default(),
            resting: BTreeMap::new(),
            places: HashMap::new(),
            nets: HashMap::new(),
            known: VecDeque::new(),
            count: 0,
            asked: 0,
            turn: Duration::ZERO,
            look: Duration::ZERO,
            pause: LOOK,
        }
    }

    /// The nodes of [`cached`], to start from.
    pub fn start(&mut self, nodes: impl IntoIterator<Item = Contact>) {
        for at in nodes {
            if self.known.iter().all(|k| net(k.at) != net(at)) {
                self.begin(at, true);
            }
        }
    }

    /// The bootstrap list, after [`Next::Lost`].
    pub fn bootstrap(&mut self, nodes: impl IntoIterator<Item = Contact>) {
        for at in nodes {
            if self.known.iter().all(|k| k.at != at) {
                self.begin(at, false);
            }
        }
    }

    fn begin(&mut self, at: Contact, answered: bool) {
        if self.known.len() < KNOWN {
            let silent = 0;
            self.known.push_back(Known {
                at,
                answered,
                silent,
            });
            self.add(Named {
                to: at,
                prefix: 0,
                by: None,
                far: 0,
            });
        }
    }

    /// The next `nodes.bin`. `wall` is what the day's clock says now, since 1970.
    pub fn cache(&self, q: &Queries, now: Duration, wall: Duration, key: &InstallKey) -> Vec<u8> {
        let compact = |k: &Known| {
            let [a, b, c, d] = k.at.addr().ip().octets();
            let [e, f] = k.at.addr().port().to_be_bytes();
            [a, b, c, d, e, f]
        };
        let known = self.known.iter().filter(|k| k.answered);
        let nodes: Vec<_> = known.map(compact).collect();
        nodes::write(&nodes, q.intervals(now, wall), key)
    }

    /// Whom to ask now, if anybody. The question is counted as sent. `random` is the system's generator.
    pub fn next(
        &mut self,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Next {
        self.wake(now);
        // Every round takes one out of the waiting ones, or is the last
        while let Some((list, n)) = self.choose(random) {
            let named = self.waiting[list][&n];
            if self.too_far(&named) {
                self.take(list, n);
                continue;
            }
            let what = Query::SampleInfohashes {
                target: target(random),
            };
            match q.ask(named.to, &what, q.knows(named.to), now, random()) {
                Ok(ticket) => {
                    self.take(list, n);
                    self.asked = self.asked.saturating_add(1);
                    let tag = Step::Sample(named);
                    let to = named.to;
                    return Next::Ask(Asked { to, what, tag }, ticket);
                }
                Err(Wait::Pace(until) | Wait::Full(until)) => return Next::Wait(until),
                Err(Wait::Node(until)) => {
                    self.take(list, n);
                    if until <= now.saturating_add(SOON) {
                        self.enter(named, Place::Resting(until, n));
                        self.resting.insert((until, n), named);
                    }
                }
            }
        }
        // Also while some rest, or a network that always names more of itself would be all there is
        let resting = self.resting.first_key_value().map(|((until, _), _)| *until);
        match self.look(q, now, random) {
            Next::Wait(until) => Next::Wait(resting.map_or(until, |r| r.min(until))),
            Next::Lost => resting.map_or(Next::Lost, Next::Wait),
            ask => ask,
        }
    }

    /// Asks a known node for others.
    fn look(&mut self, q: &mut Queries, now: Duration, random: &mut dyn FnMut() -> u64) -> Next {
        if self.known.is_empty() {
            return Next::Lost;
        }
        if now < self.look {
            return Next::Wait(self.look);
        }
        let to = self.known[(random() % self.known.len() as u64) as usize].at;
        let what = Query::FindNode {
            target: target(random),
        };
        match q.ask(to, &what, q.knows(to), now, random()) {
            Ok(ticket) => {
                self.look = now.saturating_add(self.pause);
                let tag = Step::Look;
                Next::Ask(Asked { to, what, tag }, ticket)
            }
            // Another one may be free, and is drawn next time
            Err(Wait::Node(until)) => Next::Wait(until.min(now.saturating_add(LOOK_LEAST))),
            Err(Wait::Pace(until) | Wait::Full(until)) => Next::Wait(until),
        }
    }

    /// Takes the answer to a question of [`next`](Self::next). `None` is an error in place of an answer: the node is there, and
    /// has nothing for us.
    pub fn answered(
        &mut self,
        asked: &Asked<Step>,
        answer: Option<Response>,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Option<Found> {
        let by = asked.to;
        let far = match asked.tag {
            Step::Look => 0,
            Step::Sample(named) => {
                // Without a time it is the longest: a node that does not know the question will not learn it soon
                let interval = answer.as_ref().map_or(u32::MAX, |r| r.interval);
                q.sampled(by, interval, now, random() as u32);
                named.far
            }
        };
        self.heard(by);
        if far == 0 {
            self.keep(by, now);
        }
        let new = answer.as_ref().map_or(0, |r| {
            let named = |n: &&Node| self.named(by, n, far, q, now);
            r.nodes.iter().filter(named).count()
        });
        if matches!(asked.tag, Step::Look) {
            self.helped(new >= HELPED, now);
        }
        // Samples that come with the answer to `find_node` were not asked for, and no interval was noted for them
        let Step::Sample(named) = &asked.tag else {
            return None;
        };
        let r = answer?;
        let samples = r.samples?;
        self.order.sampled(named, &samples.hashes);
        Some(Found {
            from: by,
            id: r.id,
            samples,
        })
    }

    /// No answer came in time.
    pub fn silent(&mut self, asked: &Asked<Step>, now: Duration) {
        if let Some(n) = self.known.iter().position(|k| k.at == asked.to) {
            self.known[n].silent += 1;
            if self.known[n].silent >= SILENT {
                self.known.remove(n);
            }
        }
        if matches!(asked.tag, Step::Look) {
            // It says nothing about the others: on to the next one
            self.helped(true, now);
        }
    }

    fn helped(&mut self, yes: bool, now: Duration) {
        self.pause = if yes { self.pause / 2 } else { self.pause * 2 };
        self.pause = self.pause.clamp(LOOK_LEAST, LOOK);
        self.look = self.look.min(now.saturating_add(self.pause));
    }

    /// `by` named this node. Says whether it is a new one to ask.
    fn named(&mut self, by: Contact, n: &Node, far: u8, q: &Queries, now: Duration) -> bool {
        let to = n.contact;
        let by = (net(by) >> 8) as u16;
        let prefix = u16::from_be_bytes([n.id.0[0], n.id.0[1]]) >> 4;
        let believed = Named {
            to,
            prefix,
            by: None,
            far: 0,
        };
        match self.places.get(&to).copied() {
            Some(Place::Waiting(ONCE, n)) => {
                if self.waiting[ONCE][&n].by != Some(by) {
                    self.take(ONCE, n);
                    self.add(believed);
                }
                false
            }
            Some(Place::Resting(until, n)) => {
                // It is believed from now on, and waits as long as before
                if let Some(n) = self.resting.get_mut(&(until, n)) {
                    n.by = n.by.filter(|first| *first == by);
                    n.far = if n.by.is_some() { n.far } else { 0 };
                }
                false
            }
            Some(Place::Waiting(..)) => false,
            None if q.rests(to, now) => false,
            None if q.met(to) => self.add(believed),
            None => self.add(Named {
                by: Some(by),
                far: far.saturating_add(1),
                ..believed
            }),
        }
    }

    fn too_far(&self, n: &Named) -> bool {
        n.far > FAR && (self.known.len() >= GROWN || self.asked >= EARLY)
    }

    fn add(&mut self, n: Named) -> bool {
        let crowded = self.nets.get(&net(n.to)).is_some_and(|c| *c >= NAMED_NET);
        if crowded || self.too_far(&n) || self.places.contains_key(&n.to) {
            return false;
        }
        if self.places.len() >= NAMED {
            // One that is believed takes the place of the latest that is not
            let last = self.waiting[ONCE].last_key_value().map(|(n, _)| *n);
            match last {
                Some(last) if n.list() == BELIEVED => self.take(ONCE, last),
                _ => return false,
            };
        }
        self.wait(n);
        true
    }

    fn wait(&mut self, n: Named) {
        self.count += 1;
        self.enter(n, Place::Waiting(n.list(), self.count));
        self.waiting[n.list()].insert(self.count, n);
    }

    fn enter(&mut self, n: Named, place: Place) {
        self.places.insert(n.to, place);
        *self.nets.entry(net(n.to)).or_default() += 1;
    }

    fn leave(&mut self, n: &Named) {
        self.places.remove(&n.to);
        if let Some(count) = self.nets.get_mut(&net(n.to)) {
            *count -= 1;
            if *count == 0 {
                self.nets.remove(&net(n.to));
            }
        }
    }

    fn take(&mut self, list: usize, n: u64) {
        if let Some(gone) = self.waiting[list].remove(&n) {
            self.leave(&gone);
        }
    }

    fn wake(&mut self, now: Duration) {
        while let Some(first) = self.resting.first_entry().filter(|e| e.key().0 <= now) {
            let n = first.remove();
            self.leave(&n);
            self.wait(n);
        }
    }

    fn choose(&mut self, random: &mut dyn FnMut() -> u64) -> Option<(usize, u64)> {
        let list = self.waiting.iter().position(|w| !w.is_empty())?;
        Some((list, self.order.choose(&self.waiting[list], random)))
    }

    /// A known node answered, whoever named it this time.
    fn heard(&mut self, at: Contact) {
        let another = |k: &Known| k.answered && k.at != at && net(k.at) == net(at);
        // The bootstrap list can have two of one /24
        let first = !self.known.iter().any(another);
        if let Some(k) = self.known.iter_mut().find(|k| k.at == at) {
            k.silent = 0;
            k.answered |= first;
        }
    }

    /// Notes one that answered and is believed.
    fn keep(&mut self, at: Contact, now: Duration) {
        if self.known.iter().any(|k| net(k.at) == net(at)) {
            return;
        }
        if self.known.len() >= KNOWN {
            if now < self.turn {
                return;
            }
            self.turn = now.saturating_add(TURN);
            self.known.pop_front();
        }
        self.known.push_back(Known {
            at,
            answered: true,
            silent: 0,
        });
    }
}

/// The nodes of a cache that may still be contacted.
pub fn cached(cache: &Cache, filter: &Filter) -> Vec<Contact> {
    cache.nodes().filter_map(|n| filter.compact(n)).collect()
}

fn target(random: &mut dyn FnMut() -> u64) -> NodeId {
    let mut id = [0; 20];
    for part in id.chunks_mut(8) {
        part.copy_from_slice(&random().to_le_bytes()[..part.len()]);
    }
    NodeId(id)
}

#[cfg(test)]
mod tests;
