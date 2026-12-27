//! Stage C (SPEC 8.2): who has the torrents that were heard of. Nothing here sends or waits: [`Peers::next`] says what to ask,
//! as [`Discover::next`](crate::discover::Discover::next) does, [`Peers::answered`] takes the answer, and [`Peers::best`]
//! gives the next torrent to fetch.
//!
//! **H1.** Whoever sampled a hash holds it, and most likely knows peers. So that node is asked first, one question for one
//! hash. It is asked every 2 s at most, so its hashes wait, and others are asked meanwhile. Only when it does not help, at
//! most [`Budgets::lookup`] others are asked, those with the nearest ids.
//!
//! **Whom to believe.** Nobody. Hashes, nodes and peers can all be invented at no cost, and what is invented costs Sift
//! questions and connections. So nothing goes by how much somebody says, only by how many addresses he has:
//!
//! * The first hash of every /24 is asked about before the second of any, and so on: what waits from it already counts, so
//!   sixty nodes at fifteen addresses there have one place at the front. After [`FIRST`] of an answer, or when a node gives
//!   samples again within six hours, its hashes come after those of all others.
//! * Lookups, which cost most and bring least, get one question in 16 while there is anything else to ask
//!   ([`Turns`](crate::turn::Turns)).
//! * A torrent with many peers is fetched before one with few, but more than [`MANY`] count for no more.
//! * One /16 gets [`NET_MINUTE`] questions a minute, also if strangers name it.
//!
//! **Nothing waits for anything.** Every queue is bounded and drops its last when it is full. An address of a peer is held in
//! memory with its torrent until that is fetched, and is never shown (SPEC 10.1).

mod line;
mod near;

use crate::{
    budget::{Budgets, Lookup, lock},
    courtesy::{Place, Table, ip, net, place},
    discover::Found,
    open::Asked,
    pace::Ticket,
    past::{End, Look, Past, Stored},
    queries::{Queries, Wait},
    turn::Turn,
};
use line::{Line, Rank, tenths};
use near::{Names, Near, net16};
use sift_wire::{
    addr::Contact,
    id::InfoHash,
    krpc::{Query, Response},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Hashes that wait for the node that sampled them.
const CANDIDATES: usize = 200_000;
/// Of these, from one /24.
const CANDIDATES_NET: u8 = 128;
/// Torrents with peers that wait to be fetched.
const RANKED: usize = 50_000;
/// Peers kept of one torrent. More are not tried in one round.
const PEERS: usize = 32;
/// More peers than this say nothing more: to name them costs nothing.
const MANY: usize = 8;

/// Hashes of one answer that count in full: what libtorrent gives at most.
const FIRST: usize = 20;
/// Hashes that wait for a question of a lookup.
const LOOKING: usize = 4096;
/// Questions to one /16 in a minute.
const NET_MINUTE: u16 = 256;
const MINUTE: Duration = Duration::from_secs(60);

/// A node somebody named that did not answer is not asked again for so long. Nodes that are gone are named for hours, and
/// it may be somebody who is no node at all.
const SILENCE: Duration = Duration::from_secs(3600);
/// How many of those are remembered. With more, only samplers are asked.
const SILENT: usize = 1 << 17;

/// Hashes that strangers asked Sift about (SPEC 6.8): how many wait at once, and how many are looked up in a day. Anybody
/// can send such a question, under any address.
const HEARD: usize = 256;
const HEARD_DAY: usize = 4096;
const DAY: Duration = Duration::from_secs(24 * 3600);

/// Whom a question went to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// One that sampled the hash.
    Sampler,
    Other,
}

/// What to do now.
#[derive(Debug)]
pub enum Next {
    /// Give it to [`Open::ask`](crate::open::Open::ask) and send the packet at once.
    Ask(Asked<Who>, Ticket),
    /// Nothing before this time, unless something is heard.
    Wait(Duration),
    /// Nobody can be asked until something is heard.
    Nothing,
}

/// What happened so far. Numbers only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// Questions to nodes that sampled the hash, and to others.
    pub samplers: u64,
    pub others: u64,
    /// Torrents with peers that came of either.
    pub from_sampler: u64,
    pub from_others: u64,
    /// Hashes that nobody knew a peer of.
    pub nobody: u64,
    /// Dropped for want of room: hashes, lookups and torrents with peers.
    pub dropped: [u64; 3],
}

/// Waits for its sampler.
struct Waiting {
    from: Contact,
    /// Another one, of another /16.
    other: Option<Contact>,
    rank: Rank,
    until: u32,
    sampled: u8,
}

/// A hash about which somebody was asked, or that nobody sampled.
struct Round {
    rank: Rank,
    until: u32,
    /// A question is under way. If not, it waits in the line of lookups.
    open: bool,
    /// Still to be asked before all others.
    sampler: Option<Contact>,
    sampled: u8,
    left: Lookup,
    names: Names,
    /// Whether others than samplers were asked.
    others: bool,
    /// A stranger asked for it, and nobody sampled it when that was looked up.
    heard: bool,
}

struct Known {
    peers: Vec<Contact>,
    seen: u16,
    sampled: u8,
    others: bool,
}

/// A torrent to fetch, for stage D.
pub struct Torrent {
    pub hash: InfoHash,
    /// Where to try, in the order in which the node named them: at most 32, and no two of one place of an address.
    pub peers: Vec<Contact>,
    /// How many different addresses were named. A claim of one node.
    pub seen: u16,
    /// How often it was sampled since it was first heard, up to 255. A claim too: one node can be in it more than once.
    pub sampled: u8,
    pub claim: Claim,
}

impl fmt::Debug for Torrent {
    /// Without anything: who has which torrent is nobody's business (SPEC 10.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Torrent")
    }
}

type Ended = Arc<Mutex<Vec<(InfoHash, End)>>>;

/// While it exists its torrent is not looked for again. Say what came of it with [`end`](Self::end). One that is dropped, as
/// by a task that panicked, counts as failed.
#[must_use = "dropped at once it counts as a failed round"]
pub struct Claim {
    hash: InfoHash,
    end: End,
    ended: Ended,
}

impl Claim {
    pub fn end(mut self, end: End) {
        self.end = end;
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        lock(&self.ended).push((self.hash, self.end));
    }
}

/// Stages B and C. Every time is the time since the crawler started, from a clock that never goes back.
pub struct Peers<S> {
    pub past: Past<S>,
    budgets: Budgets,
    waiting: HashMap<InfoHash, Waiting>,
    line: Line,
    /// How many of them came from a /24.
    nets: HashMap<u32, u8>,
    rounds: HashMap<InfoHash, Round>,
    lookups: Line,
    /// Of the rounds, those that a stranger began.
    heard: usize,
    /// What strangers asked for today.
    heard_day: Table<InfoHash>,
    known: HashMap<InfoHash, Known>,
    ranked: BTreeMap<Rank, InfoHash>,
    /// Being fetched, and whether others than samplers were asked about it.
    taken: HashMap<InfoHash, bool>,
    ended: Ended,
    near: Near,
    silent: Table<Place>,
    /// Questions to each /16 in this minute.
    asked: Vec<u16>,
    minute: u64,
    count: u64,
    /// When somebody last answered.
    answer: Duration,
    tally: Tally,
    /// H1 (SPEC 8.3). Only its measurement turns it off.
    sampler_first: bool,
}

/// What became of the attempt to ask.
enum Go {
    Ask(Asked<Who>, Ticket),
    Wait(Duration),
    Nobody,
}

impl<S: Stored> Peers<S> {
    pub fn new(b: &Budgets, past: Past<S>) -> Self {
        Self {
            past,
            budgets: *b,
            waiting: HashMap::new(),
            line: Line::default(),
            nets: HashMap::new(),
            rounds: HashMap::new(),
            lookups: Line::default(),
            heard: 0,
            heard_day: Table::new(HEARD_DAY),
            known: HashMap::new(),
            ranked: BTreeMap::new(),
            taken: HashMap::new(),
            ended: Arc::default(),
            near: Near::new(),
            silent: Table::new(SILENT),
            asked: vec![0; 1 << 16],
            minute: 0,
            count: 0,
            answer: Duration::ZERO,
            tally: Tally::default(),
            sampler_first: true,
        }
    }

    #[cfg(test)]
    fn without_h1(mut self) -> Self {
        self.sampler_first = false;
        self
    }

    pub fn tally(&self) -> Tally {
        self.tally
    }

    /// Takes the samples of a node. Gives back those that are in the store already, each of which was met once more
    /// (SPEC 7).
    pub fn found(&mut self, f: &Found, now: Duration) -> Vec<InfoHash> {
        self.settle(now);
        self.answer = now;
        self.near.note(f.id, f.from);
        let mut stored = Vec::new();
        for (n, hash) in f.samples.hashes.iter().enumerate() {
            self.count += 1;
            let late = !f.counts || n >= FIRST;
            let waiting = usize::from(self.nets.get(&net(f.from)).copied().unwrap_or(0));
            let rank = Rank::new(late, n.max(waiting).min(127) as u8, self.count);
            if self.again(hash, f.from, rank) {
                continue;
            }
            match self.past.look(hash, now) {
                Look::Never => {}
                Look::Stored => stored.push(*hash),
                Look::New if self.sampler_first => self.add(*hash, f.from, rank),
                Look::New => self.enter(*hash, rank, false, now),
            }
        }
        stored
    }

    /// Somebody asked Sift about this torrent (SPEC 6.8). Nobody is known to hold it, so it takes a lookup, and as anybody
    /// can ask for anything it comes after all others. A failure here is no failed round of the retry filter: with two
    /// packets a stranger could keep Sift from a torrent for a day.
    pub fn harvested(&mut self, hash: InfoHash, now: Duration) {
        self.settle(now);
        let known = self.waiting.contains_key(&hash)
            || self.rounds.contains_key(&hash)
            || self.known.contains_key(&hash)
            || self.taken.contains_key(&hash);
        if known
            || self.heard >= HEARD
            || self.heard_day.wait(&hash, now).is_some()
            || self.past.look(&hash, now) != Look::New
        {
            return;
        }
        self.heard_day.keep(hash, now.saturating_add(DAY), ());
        self.count += 1;
        self.heard += 1;
        self.enter(hash, Rank::new(true, 127, self.count), true, now);
    }

    /// Whether this hash is here already. Then it was sampled once more.
    fn again(&mut self, hash: &InfoHash, by: Contact, rank: Rank) -> bool {
        if let Some(w) = self.waiting.get_mut(hash) {
            if w.from == by || w.other == Some(by) {
                return true;
            }
            w.sampled = w.sampled.saturating_add(1);
            // Two of one network can be one person
            let another = net16(w.from) != net16(by);
            // Nor may a /24 get more places this way than it has
            let crowd = self.nets.get(&net(by)).copied().unwrap_or(0);
            if rank.is_better(w.rank) && crowd < CANDIDATES_NET {
                // It is the turn of the one who has had less, and the other may be asked after it
                let (first, old) = (w.from, w.rank);
                (w.from, w.rank) = (by, rank);
                if another {
                    w.other = Some(first);
                }
                self.line.take(old, std::mem::take(&mut w.until));
                self.line.put(rank, 0, *hash);
                self.leave_net(first);
                *self.nets.entry(net(by)).or_default() += 1;
            } else if another && w.other.is_none() {
                w.other = Some(by);
            }
            return true;
        }
        if let Some(r) = self.rounds.get_mut(hash) {
            r.sampled = r.sampled.saturating_add(1);
            if self.sampler_first && r.sampler.is_none() && !r.names.knows(by) {
                r.sampler = Some(by);
            }
            return true;
        }
        if let Some(k) = self.known.get_mut(hash) {
            k.sampled = k.sampled.saturating_add(1);
            return true;
        }
        self.taken.contains_key(hash)
    }

    fn add(&mut self, hash: InfoHash, from: Contact, rank: Rank) {
        let crowd = self.nets.get(&net(from)).copied().unwrap_or(0);
        if crowd >= CANDIDATES_NET {
            self.tally.dropped[0] += 1;
            return;
        }
        if self.waiting.len() >= CANDIDATES {
            self.tally.dropped[0] += 1;
            match self.line.last() {
                Some((last, gone)) if rank < last => self.leave(&gone),
                _ => return,
            };
        }
        *self.nets.entry(net(from)).or_default() += 1;
        self.line.put(rank, 0, hash);
        self.waiting.insert(
            hash,
            Waiting {
                from,
                other: None,
                rank,
                until: 0,
                sampled: 1,
            },
        );
    }

    fn leave(&mut self, hash: &InfoHash) -> Option<Waiting> {
        let gone = self.waiting.remove(hash)?;
        self.line.take(gone.rank, gone.until);
        self.leave_net(gone.from);
        Some(gone)
    }

    fn leave_net(&mut self, from: Contact) {
        if let Some(count) = self.nets.get_mut(&net(from)) {
            *count -= 1;
            if *count == 0 {
                self.nets.remove(&net(from));
            }
        }
    }

    /// Whom to ask now, if anybody, in the turn of samplers or of lookups; the walk's is not known here. The question is
    /// counted as sent. `random` is the system's generator. Not to be called while [`Discover::quiet`](crate::discover::Discover::quiet) says that nobody answers.
    pub fn next(
        &mut self,
        turn: Turn,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Next {
        self.settle(now);
        let minute = now.as_secs() / MINUTE.as_secs();
        if minute != self.minute {
            self.minute = minute;
            self.asked.fill(0);
        }
        let (go, next) = match turn {
            Turn::Walk => return Next::Nothing,
            Turn::Sampler => {
                while let Some((_, hash)) = self.line.wakes(now) {
                    if let Some(w) = self.waiting.get_mut(&hash) {
                        w.until = 0;
                    }
                }
                (self.ask_sampler(q, now, random), self.line.next())
            }
            Turn::Lookup => {
                while let Some((_, hash)) = self.lookups.wakes(now) {
                    if let Some(r) = self.rounds.get_mut(&hash) {
                        r.until = 0;
                    }
                }
                (self.look_up(q, now, random), self.lookups.next())
            }
        };
        match (go, next) {
            (Go::Ask(asked, ticket), _) => {
                let to = usize::from(net16(asked.to));
                self.asked[to] = self.asked[to].saturating_add(1);
                match asked.tag {
                    Who::Sampler => self.tally.samplers += 1,
                    Who::Other => self.tally.others += 1,
                }
                Next::Ask(asked, ticket)
            }
            (Go::Wait(until), _) | (Go::Nobody, Some(until)) => Next::Wait(until),
            (Go::Nobody, None) => Next::Nothing,
        }
    }

    /// When this network may be asked again, if it had its share of this minute.
    fn crowded(&self, to: Contact) -> Option<Duration> {
        let full = self.asked[usize::from(net16(to))] >= NET_MINUTE;
        full.then(|| MINUTE * (self.minute as u32).saturating_add(1))
    }

    fn ask_sampler(
        &mut self,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Go {
        // Every round puts one to rest, or is the last
        while let Some((rank, hash)) = self.line.first() {
            let Some(to) = self.waiting.get(&hash).map(|w| w.from) else {
                self.line.take(rank, 0);
                continue;
            };
            if self.past.look(&hash, now) != Look::New {
                self.leave(&hash);
                continue;
            }
            let what = Query::GetPeers { info_hash: hash };
            let may = match self.crowded(to) {
                Some(until) => Err(Wait::Node(until)),
                None => q.ask(to, &what, q.knows(to), now, random()),
            };
            match may {
                Ok(ticket) => {
                    let mut names = Names::default();
                    names.asked(to);
                    if let Some(w) = self.leave(&hash) {
                        let round = Round {
                            rank,
                            until: 0,
                            open: true,
                            sampler: w.other,
                            sampled: w.sampled,
                            left: self.lookup(&hash, now),
                            names,
                            others: false,
                            heard: false,
                        };
                        self.rounds.insert(hash, round);
                    }
                    let (at, tag) = (now, Who::Sampler);
                    return Go::Ask(Asked { at, to, what, tag }, ticket);
                }
                Err(Wait::Pace(until) | Wait::Full(until)) => return Go::Wait(until),
                Err(Wait::Node(until)) => {
                    let until = tenths(until);
                    self.line.take(rank, 0);
                    self.line.put(rank, until, hash);
                    if let Some(w) = self.waiting.get_mut(&hash) {
                        w.until = until;
                    }
                }
            }
        }
        Go::Nobody
    }

    /// The questions to others that this hash may cost. None if it was looked up today because a stranger asked for it:
    /// the two rounds a day (SPEC 8.4) hold for all of them together.
    fn lookup(&self, hash: &InfoHash, now: Duration) -> Lookup {
        match self.heard_day.holds(hash, now) {
            true => Lookup::none(),
            false => self.budgets.lookup(),
        }
    }

    fn look_up(&mut self, q: &mut Queries, now: Duration, random: &mut dyn FnMut() -> u64) -> Go {
        while let Some((rank, hash)) = self.lookups.first() {
            if self.rounds.contains_key(&hash) && self.past.look(&hash, now) != Look::New {
                self.over(&hash, End::GivenUp, now);
                continue;
            }
            let Some(r) = self.rounds.get(&hash) else {
                self.lookups.take(rank, 0);
                continue;
            };
            // A node that sampled it goes before all others, and is waited for
            let tag = match r.sampler {
                Some(_) => Who::Sampler,
                None => Who::Other,
            };
            let whom: Vec<Contact> = match r.sampler {
                Some(sampler) => vec![sampler],
                None if r.left.left() => r.names.left().collect(),
                None => vec![],
            };
            let what = Query::GetPeers { info_hash: hash };
            let mut next: Option<Duration> = None;
            for to in whom {
                if tag == Who::Other && self.silent.wait(&place(to), now).is_some() {
                    continue;
                }
                let may = match self.crowded(to) {
                    Some(until) => Err(Wait::Node(until)),
                    None => q.ask(to, &what, q.knows(to), now, random()),
                };
                match may {
                    Ok(ticket) => {
                        self.lookups.take(rank, 0);
                        if let Some(r) = self.rounds.get_mut(&hash) {
                            r.open = true;
                            r.names.asked(to);
                            match tag {
                                Who::Sampler => r.sampler = None,
                                Who::Other => r.others = r.left.take(),
                            }
                        }
                        return Go::Ask(
                            Asked {
                                at: now,
                                to,
                                what,
                                tag,
                            },
                            ticket,
                        );
                    }
                    Err(Wait::Pace(until) | Wait::Full(until)) => return Go::Wait(until),
                    Err(Wait::Node(until)) => next = Some(next.map_or(until, |n| n.min(until))),
                }
            }
            self.lookups.take(rank, 0);
            match next {
                Some(until) => {
                    let until = tenths(until);
                    self.lookups.put(rank, until, hash);
                    if let Some(r) = self.rounds.get_mut(&hash) {
                        r.until = until;
                    }
                }
                None => self.go_on(hash, now),
            }
        }
        Go::Nobody
    }

    /// Begins a round without a node that sampled the hash.
    fn enter(&mut self, hash: InfoHash, rank: Rank, heard: bool, now: Duration) {
        let round = Round {
            rank,
            until: 0,
            open: false,
            sampler: None,
            sampled: u8::from(!heard),
            left: match heard {
                true => self.budgets.lookup(),
                false => self.lookup(&hash, now),
            },
            names: Names::default(),
            others: false,
            heard,
        };
        self.rounds.insert(hash, round);
        self.go_on(hash, now);
    }

    /// Nobody had peers so far. Puts the hash in line for the next question, or ends its round when nobody is left to ask.
    fn go_on(&mut self, hash: InfoHash, now: Duration) {
        let Some(r) = self.rounds.get_mut(&hash) else {
            return;
        };
        r.open = false;
        let silent = &mut self.silent;
        let mut anybody = |r: &Round| {
            r.sampler.is_some()
                || r.left.left()
                    && r.names
                        .left()
                        .any(|c| silent.wait(&place(c), now).is_none())
        };
        let more = anybody(r) || r.left.left() && r.names.begin(&hash, &self.near) && anybody(r);
        if !more {
            self.tally.nobody += 1;
            self.over(&hash, End::Failed, now);
            return;
        }
        r.until = 0;
        self.lookups.put(r.rank, 0, hash);
        if self.lookups.len() > LOOKING
            && let Some((_, last)) = self.lookups.last()
        {
            self.tally.dropped[1] += 1;
            self.over(&last, End::GivenUp, now);
        }
    }

    /// Ends a round without peers.
    fn over(&mut self, hash: &InfoHash, end: End, now: Duration) {
        let Some(r) = self.rounds.remove(hash) else {
            return;
        };
        if !r.open {
            self.lookups.take(r.rank, r.until);
        }
        match r.heard {
            true => self.looked_up(hash, &r, now),
            false => self.past.ended(hash, end, r.others, now),
        }
    }

    /// Ends the lookup of a hash that a stranger asked for. It may have waited for hours, and its day begins when others
    /// were asked.
    fn looked_up(&mut self, hash: &InfoHash, r: &Round, now: Duration) {
        self.heard -= 1;
        if r.others {
            self.heard_day.keep(*hash, now.saturating_add(DAY), ());
        }
    }

    /// Takes the answer to a question of [`next`](Self::next). `None` is an error in place of an answer.
    pub fn answered(&mut self, asked: &Asked<Who>, answer: Option<Response>, now: Duration) {
        self.answer = now;
        let Query::GetPeers { info_hash: hash } = asked.what else {
            return;
        };
        let Some(r) = self.rounds.get_mut(&hash).filter(|r| r.open) else {
            return;
        };
        let Some(answer) = answer else {
            return self.go_on(hash, now);
        };
        self.near.note(answer.id, asked.to);
        if answer.peers.is_empty() {
            r.names.add(&hash, &answer.nodes);
            return self.go_on(hash, now);
        }
        match asked.tag {
            Who::Sampler => self.tally.from_sampler += 1,
            Who::Other => self.tally.from_others += 1,
        }
        if let Some(r) = self.rounds.remove(&hash) {
            if r.heard {
                self.looked_up(&hash, &r, now);
            }
            self.rank(hash, r, &answer.peers, now);
        }
    }

    /// No answer came in time.
    pub fn silent(&mut self, asked: &Asked<Who>, now: Duration) {
        let Query::GetPeers { info_hash: hash } = asked.what else {
            return;
        };
        // Unless somebody answered since, it may be the way out that is silent
        if self.answer <= asked.at {
            return self.over(&hash, End::GivenUp, now);
        }
        self.near.forget(asked.to);
        if asked.tag == Who::Other && self.silent.wait(&place(asked.to), now).is_none() {
            let until = now.saturating_add(SILENCE);
            self.silent.keep(place(asked.to), until, ());
        }
        self.go_on(hash, now);
    }

    /// Somebody answered the walk, which shows that the way out is there.
    pub fn heard(&mut self, now: Duration) {
        self.answer = now;
    }

    /// The way out was lost, and [`Open::clear`](crate::open::Open::clear) dropped the questions. What waits stays.
    pub fn lost(&mut self, now: Duration) {
        let open = self.rounds.iter().filter(|(_, r)| r.open).map(|(h, _)| *h);
        // Sorted, so that nothing goes by the order of the map
        let open: BTreeSet<InfoHash> = open.collect();
        for hash in open {
            self.over(&hash, End::GivenUp, now);
        }
    }

    fn rank(&mut self, hash: InfoHash, r: Round, named: &[Contact], now: Duration) {
        let addresses: BTreeSet<u32> = named.iter().map(|c| ip(*c)).collect();
        let mut places = BTreeSet::new();
        let one = named.iter().copied().filter(|c| places.insert(place(*c)));
        let peers: Vec<_> = one.take(PEERS).collect();
        let seen = addresses.len();
        self.count += 1;
        let few = MANY - seen.min(MANY);
        let rank = Rank::new(r.rank.is_late(), few as u8, self.count);
        self.ranked.insert(rank, hash);
        let known = Known {
            peers,
            seen: seen.try_into().unwrap_or(u16::MAX),
            sampled: r.sampled,
            others: r.others,
        };
        self.known.insert(hash, known);
        if self.ranked.len() > RANKED
            && let Some((_, last)) = self.ranked.pop_last()
            && let Some(k) = self.known.remove(&last)
        {
            self.tally.dropped[2] += 1;
            self.past.ended(&last, End::GivenUp, k.others, now);
        }
    }

    /// The torrent to fetch next. Whoever takes it holds its claim until it is decided.
    ///
    /// A hash can be refused while it waits here or for a question: with the other hash of a hybrid, or by a report. So
    /// each is looked at again when its turn comes (SPEC 4.4).
    pub fn best(&mut self, now: Duration) -> Option<Torrent> {
        self.settle(now);
        let (hash, k) = loop {
            let (_, hash) = self.ranked.pop_first()?;
            let k = self.known.remove(&hash)?;
            if self.past.look(&hash, now) == Look::New {
                break (hash, k);
            }
        };
        self.taken.insert(hash, k.others);
        Some(Torrent {
            hash,
            peers: k.peers,
            seen: k.seen,
            sampled: k.sampled,
            claim: Claim {
                hash,
                end: End::Failed,
                ended: self.ended.clone(),
            },
        })
    }

    /// How many wait for a question, for a question of a lookup, and to be fetched.
    pub fn lengths(&self) -> [usize; 3] {
        [self.waiting.len(), self.lookups.len(), self.ranked.len()]
    }

    /// Hears what came of the torrents that were taken.
    fn settle(&mut self, now: Duration) {
        let ended = std::mem::take(&mut *lock(&self.ended));
        for (hash, end) in ended {
            if let Some(others) = self.taken.remove(&hash) {
                self.past.ended(&hash, end, others, now);
            }
        }
    }
}

#[cfg(test)]
mod tests;
