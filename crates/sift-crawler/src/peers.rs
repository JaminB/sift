//! Stage C (SPEC 8.2): who has the torrents that were heard of. Nothing here sends or waits: [`Peers::next`] says what to ask,
//! as [`Discover::next`](crate::discover::Discover::next) does, [`Peers::answered`] takes the answer, and [`Peers::best`]
//! gives the next torrent to fetch.
//!
//! **H1.** Whoever sampled a hash holds it, and most likely knows peers. So that node is asked first, one question for one
//! hash. It is asked every 2 s at most, so its hashes wait, and others are asked meanwhile. Only when it does not help, at
//! most [`Budgets::lookup`] others are asked, those with the nearest ids.
//!
//! **Whom to believe.** Nobody. Hashes, nodes and peers can all be invented at no cost, and what is invented costs Sift
//! questions and connections. So nothing goes by how much somebody says, only by how many networks he has:
//!
//! * The /16 networks take turns, for questions as for torrents to fetch, and when there is no room the one with the most loses
//!   its worst (`Line`). Of one network the first hash of every /24 is asked about before the second of any. After [`FIRST`] of
//!   an answer, or when a node gives samples again within six hours, its hashes come after those of all others.
//! * As long as hashes of few networks are known, the walk gets most of the questions ([`Peers::need`]).
//! * Lookups, which cost most and bring least, get one question in 16 while there is anything else to ask
//!   ([`Turns`](crate::turn::Turns)).
//! * Up to [`SAMPLERS`] nodes that sampled a hash are asked before a round has failed, also when a first one named peers that
//!   had nothing.
//! * One /16 gets [`NET_MINUTE`] questions a minute, also if strangers name it.
//!
//! **Nothing waits for anything.** Every queue is bounded. While 5,000 torrents wait to be fetched, no question
//! is asked until one is. An address of a peer is held in memory with its torrent until that is fetched, and
//! is never shown (SPEC 10.1).

mod line;
mod near;

use crate::{
    budget::{Budgets, Lookup, lock},
    courtesy::{Place, Table, ip, net, place},
    discover::Found,
    open::Asked,
    pace::Ticket,
    panel::Figures,
    past::{End, Look, Past, Stored},
    queries::{Queries, Wait},
    turn::{Need, Turn},
};
use line::{Line, MOVES, Rank};
use near::{Names, Near, net16};
use sift_core::pipe::Met;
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

/// Hashes that wait for a node that sampled them.
const CANDIDATES: usize = 50_000;
/// Of these, from one /24.
const CANDIDATES_NET: usize = 128;
/// Torrents with peers that wait to be fetched, together with the questions under way that may bring one more. With so many,
/// nobody is asked until one is fetched, so nothing that was found is dropped.
const RANKED: usize = 5000;
/// While hashes of fewer /16 networks wait than this, the walk gets more of the questions. Not for ever, as a DHT can be small,
/// but a gang that has whole networks is only passed after half an hour. The time begins with the first answer, and anew after
/// the way out was lost.
const YOUNG: usize = 2048;
const YOUNG_FOR: Duration = Duration::from_secs(3600);
/// Peers kept of one torrent. More are not tried in one round.
const PEERS: usize = 32;
/// Of these, addresses of one /24.
const PEERS_NET: usize = 4;
/// More peers than this say nothing more: to name them costs nothing.
const MANY: usize = 3;

/// Hashes of one answer that count in full: what libtorrent gives at most.
pub(crate) const FIRST: usize = 20;
/// Nodes that sampled a hash and are asked about it in one round, each of another /16.
const SAMPLERS: usize = 4;
/// Of all who sampled it, so many are told apart.
const WHO: usize = Met::MOST_NODES as usize;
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

/// Hashes that strangers asked Sift about (SPEC 6.8): how many wait at once. Anybody can send such a question, under any
/// address. One question in so many of the lookups is about them.
const HEARD: usize = 256;
const STRANGERS: u32 = 4;
/// Hashes about which others than samplers were asked today in a round that did not count.
const LOOKED: usize = 4096;
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Hashes of which a round ended with [`End::Unreached`] or [`End::Late`]. After the second in an hour they are let alone for one, as a peer
/// that is dead most likely stays so. In memory only.
const UNREACHED: usize = 1 << 16;
const HOUR: Duration = Duration::from_secs(3600);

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
    /// Dropped for want of room: hashes and lookups.
    pub dropped: [u64; 2],
}

/// Where a hash is on its way.
enum At {
    /// In line for a node that sampled it.
    Waiting,
    /// In line for a question of a lookup.
    Looking,
    /// A question about it is under way.
    Open,
    /// To be fetched.
    Known(Box<Known>),
    /// Being fetched.
    Taken,
}

struct Known {
    peers: Vec<Contact>,
    seen: u16,
}

/// A hash that is neither stored nor refused, until it is decided.
struct Round {
    at: At,
    /// Its place in the line where it is.
    rank: Rank,
    net: u16,
    /// Who sampled it and was not asked yet, each of another /16. The first is whose turn it waits for.
    samplers: Vec<(Contact, Rank)>,
    /// How many of them were asked.
    asked: u8,
    /// The addresses of all who sampled it, up to [`WHO`].
    who: Vec<u32>,
    left: Lookup,
    names: Names,
    /// Whether others than samplers were asked.
    others: bool,
    /// Whether a fetch failed in it. Then it counts as failed, however it ends.
    failed: bool,
    /// Known only from a stranger's question.
    heard: bool,
}

/// A torrent to fetch, for stage D.
pub struct Torrent {
    pub hash: InfoHash,
    /// Where to try, in the order in which the node named them: at most 32, and no two of one place of an address.
    pub peers: Vec<Contact>,
    /// How many different addresses were named. A claim of one node.
    pub seen: u16,
    /// How many addresses sampled it since it was first heard of, up to 16. A claim too: somebody can have many.
    pub sampled: u8,
    /// A round of it failed before, so every peer gets the longest wait.
    pub patient: bool,
    pub claim: Claim,
}

impl fmt::Debug for Torrent {
    /// Without anything: who has which torrent is nobody's business (SPEC 10.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Torrent")
    }
}

pub(crate) type Ended = Arc<Mutex<Vec<(InfoHash, End)>>>;

/// While it exists its torrent is not looked for again. Say what came of it with [`end`](Self::end). One that is dropped, as
/// by a task that panicked, counts as failed.
#[must_use = "dropped at once it counts as a failed round"]
pub struct Claim {
    hash: InfoHash,
    end: End,
    ended: Ended,
}

impl Claim {
    #[cfg(test)]
    pub(crate) fn hash(&self) -> InfoHash {
        self.hash
    }

    /// One without a round, for a test of the workers, and where its end is told.
    #[cfg(test)]
    pub(crate) fn alone(hash: InfoHash) -> (Self, Ended) {
        let ended = Ended::default();
        let claim = Self {
            hash,
            end: End::Failed,
            ended: ended.clone(),
        };
        (claim, ended)
    }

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
    rounds: HashMap<InfoHash, Round>,
    /// Those that wait for a node that sampled them, for a question of a lookup, for that because a stranger asked, and to
    /// be fetched.
    waiting: Line,
    looking: Line,
    strangers: Line,
    ranked: Line,
    /// How many of the first line came from a /24.
    nets: HashMap<u32, u8>,
    /// Of the rounds, those that only a stranger asked for.
    heard: usize,
    /// About whom others than samplers were asked today, in a round that did not count.
    looked: Table<InfoHash>,
    /// How many rounds ended so in the last hour.
    unreached: Table<InfoHash, u8>,
    /// Lookups since the last one for a stranger.
    lookups: u32,
    ended: Ended,
    near: Near,
    silent: Table<Place>,
    /// Questions to each /16 in this minute.
    asked: Vec<u16>,
    minute: u64,
    count: u64,
    /// Questions that are under way.
    open: usize,
    /// When somebody last answered, and when somebody first did, since the way out was last lost.
    answer: Duration,
    began: Option<Duration>,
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
            rounds: HashMap::new(),
            waiting: Line::default(),
            looking: Line::default(),
            strangers: Line::default(),
            ranked: Line::default(),
            nets: HashMap::new(),
            heard: 0,
            looked: Table::new(LOOKED),
            unreached: Table::new(UNREACHED),
            lookups: 0,
            ended: Arc::default(),
            near: Near::new(),
            silent: Table::new(SILENT),
            asked: vec![0; 1 << 16],
            minute: 0,
            count: 0,
            open: 0,
            answer: Duration::ZERO,
            began: None,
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

    /// How much of the questions the walk should have: see [`Turns::order`](crate::turn::Turns::order). In the first
    /// hour in which somebody answers it is never slowed, however much waits to be fetched: a gang alone can fill that queue,
    /// and then the walk is what finds others.
    pub fn need(&self, now: Duration) -> Need {
        let young = self.began.is_none_or(|b| now < b.saturating_add(YOUNG_FOR));
        if young && self.waiting.nets() < YOUNG {
            Need::More
        } else if self.filled() && !young {
            Need::Less
        } else {
            Need::Plain
        }
    }

    /// Whether there is no room for one more torrent, if every question under way brings one.
    fn filled(&self) -> bool {
        self.ranked.len() + self.open >= RANKED
    }

    /// Somebody answered, which shows that the way out is there.
    fn alive(&mut self, now: Duration) {
        self.answer = now;
        self.began.get_or_insert(now);
    }

    /// What may be told of the crawl's coverage (SPEC 8.5). The panel hears of samples and ends by itself.
    pub fn figures(&mut self, now: Duration) -> Option<Figures> {
        self.past.figures(now)
    }

    /// Takes the samples of a node. Gives back those that are in the store already: each was sampled once more (SPEC 7), by
    /// `f.from`. That stays here, since no address may go to the keeper with a torrent (SPEC 10.1).
    pub fn found(&mut self, f: &Found, now: Duration) -> Vec<InfoHash> {
        self.settle(now);
        self.alive(now);
        self.near.note(f.id, f.from);
        self.past.met(f, now);
        let mut stored = Vec::new();
        for (n, hash) in f.samples.hashes.iter().enumerate() {
            // One answer is one sighting
            if f.samples.hashes[..n].contains(hash) {
                continue;
            }
            self.count += 1;
            let late = !f.counts || n >= FIRST;
            let rank = Rank::new(late, n.max(self.crowd(f.from)).min(127) as u8, self.count);
            if self.rounds.contains_key(hash) {
                self.again(hash, f.from, rank, now);
                continue;
            }
            match self.past.look(hash, now) {
                Look::Never => {}
                Look::Stored => stored.push(*hash),
                Look::New if self.rests(hash, now) => {}
                Look::New => {
                    let mut r = self.round(hash, rank, net16(f.from), now);
                    r.who.push(ip(f.from));
                    if !self.sampler_first {
                        self.rounds.insert(*hash, r);
                        self.go_on(*hash, now);
                    } else if self.crowd(f.from) < CANDIDATES_NET {
                        r.samplers.push((f.from, rank));
                        self.rounds.insert(*hash, r);
                        self.wait(*hash, now);
                    } else {
                        self.tally.dropped[0] += 1;
                    }
                }
            }
        }
        stored
    }

    /// Whether its peers could not be reached twice in the last hour.
    fn rests(&self, hash: &InfoHash, now: Duration) -> bool {
        self.unreached.holds(hash, now) && self.unreached.get(hash).is_some_and(|n| *n > 1)
    }

    fn round(&self, hash: &InfoHash, rank: Rank, net: u16, now: Duration) -> Round {
        // The two rounds a day (SPEC 8.4) hold for all lookups of a hash together
        let left = match self.looked.holds(hash, now) {
            true => Lookup::none(),
            false => self.budgets.lookup(),
        };
        Round {
            at: At::Open,
            rank,
            net,
            samplers: Vec::new(),
            asked: 0,
            who: Vec::new(),
            left,
            names: Names::default(),
            others: false,
            failed: false,
            heard: false,
        }
    }

    /// Hashes that wait for a node of its /24.
    fn crowd(&self, c: Contact) -> usize {
        self.nets.get(&net(c)).copied().unwrap_or(0).into()
    }

    /// Somebody asked Sift about this torrent (SPEC 6.8). Nobody is known to hold it, so it takes a lookup. As anybody can
    /// ask for anything, such hashes have a short line of their own. A failure here is no failed round of the retry
    /// filter: with two packets a stranger could keep Sift from a torrent for a day.
    pub fn harvested(&mut self, hash: InfoHash, now: Duration) {
        self.settle(now);
        if self.rounds.contains_key(&hash)
            || self.heard >= HEARD
            || self.looked.wait(&hash, now).is_some()
            || self.past.look(&hash, now) != Look::New
        {
            return;
        }
        self.count += 1;
        self.heard += 1;
        let mut r = self.round(&hash, Rank::new(false, 0, self.count), 0, now);
        r.heard = true;
        self.rounds.insert(hash, r);
        self.go_on(hash, now);
    }

    /// A hash that is on its way was sampled once more. Whoever does so may be asked as well, also when it is being fetched:
    /// if that fails, it was perhaps somebody else who lied about the peers.
    fn again(&mut self, hash: &InfoHash, by: Contact, rank: Rank, now: Duration) {
        let crowd = self.crowd(by);
        let Some(r) = self.rounds.get_mut(hash) else {
            return;
        };
        if r.who.len() < WHO && !r.who.contains(&ip(by)) {
            r.who.push(ip(by));
        }
        // Two of one network can be one person
        let known = |c: &(Contact, Rank)| net16(c.0) == net16(by);
        let enough = usize::from(r.asked) >= SAMPLERS;
        if !self.sampler_first || enough || r.names.knows(by) || r.samplers.iter().any(known) {
            return;
        }
        let waits = matches!(r.at, At::Waiting);
        let looks = matches!(r.at, At::Looking);
        if looks && crowd >= CANDIDATES_NET {
            return;
        }
        let load = |(c, rank): &(Contact, Rank)| (rank.is_late(), self.waiting.load(net16(*c)));
        let new = (by, rank);
        // Whose turn comes sooner is asked first. The other is one of those who wait in its network already
        let sooner = |old| {
            let (late, others) = load(old);
            load(&new) < (late, others.saturating_sub(waits.into()))
        };
        let first = crowd < CANDIDATES_NET && r.samplers.first().is_none_or(sooner);
        if first && waits {
            let (old, rank) = r.samplers[0];
            self.waiting.take(rank, net16(old));
            leave(&mut self.nets, old);
        }
        let place = if first { 0 } else { r.samplers.len() };
        r.samplers.insert(place, new);
        if r.samplers.len() + usize::from(r.asked) > SAMPLERS {
            // Of the others, the one whose network gives the most: a gang that wants to be all of them has to have many
            let load = |c: &(Contact, Rank)| self.waiting.load(net16(c.0));
            let most = (1..r.samplers.len()).max_by_key(|n| load(&r.samplers[*n]));
            r.samplers.remove(most.unwrap_or(0));
        }
        if looks {
            let line = if r.heard {
                &mut self.strangers
            } else {
                &mut self.looking
            };
            line.take(r.rank, r.net);
        }
        if std::mem::take(&mut r.heard) {
            self.heard -= 1;
        }
        if looks || first && waits {
            self.wait(*hash, now);
        }
    }

    /// Puts a hash in line for the first of its samplers whose /24 has a place left. If there is none, it is let go. If there
    /// is no room, the network that has the most there loses its worst, which can be this one.
    fn wait(&mut self, hash: InfoHash, now: Duration) {
        let Some(r) = self.rounds.get_mut(&hash) else {
            return;
        };
        // In no line until it is known whether it can be
        r.at = At::Open;
        let has_room = |s: &(Contact, Rank)| {
            let waiting = self.nets.get(&net(s.0)).copied().unwrap_or(0);
            usize::from(waiting) < CANDIDATES_NET
        };
        let Some(n) = r.samplers.iter().position(has_room) else {
            self.tally.dropped[0] += 1;
            return self.over(&hash, End::GivenUp, now);
        };
        r.samplers[..=n].rotate_right(1);
        let (to, rank) = r.samplers[0];
        (r.at, r.rank, r.net) = (At::Waiting, rank, net16(to));
        self.waiting.put(rank, r.net, hash);
        *self.nets.entry(net(to)).or_default() += 1;
        if self.waiting.len() > CANDIDATES
            && let Some(last) = self.waiting.last()
        {
            self.tally.dropped[0] += 1;
            self.over(&last, End::GivenUp, now);
        }
    }

    /// Whom to ask now, if anybody, in the turn of samplers or of lookups; the walk's is not known here. The question is
    /// counted as sent. `random` is the system's generator. Not to be called while
    /// [`Discover::quiet`](crate::discover::Discover::quiet) says that nobody answers.
    /// While enough waits to be fetched it says to wait, but as soon as [`best`](Self::best) gave a torrent there is room again.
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
        if turn == Turn::Walk {
            return Next::Nothing;
        }
        // More questions would only reach people for torrents that are dropped again
        if self.filled() {
            return Next::Wait(Duration::from_secs(now.as_secs() + 1));
        }
        let go = match turn {
            Turn::Sampler => self.ask_sampler(q, now, random),
            _ => self.look_up(q, now, random),
        };
        match go {
            Go::Ask(asked, ticket) => {
                let to = usize::from(net16(asked.to));
                self.asked[to] = self.asked[to].saturating_add(1);
                self.open += 1;
                match asked.tag {
                    Who::Sampler => self.tally.samplers += 1,
                    Who::Other => self.tally.others += 1,
                }
                Next::Ask(asked, ticket)
            }
            // One that was to be moved and was not, as so many are moved in one call, is moved in the next
            Go::Wait(until) => Next::Wait(until.max(now + Duration::from_millis(1))),
            Go::Nobody => Next::Nothing,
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
        self.waiting.wake(now);
        // Every round puts one to rest, or a whole network, or is the last
        for _ in 0..MOVES {
            let Some((rank, net, hash)) = self.waiting.first() else {
                return self.waiting.next().map_or(Go::Nobody, Go::Wait);
            };
            if self.past.look(&hash, now) != Look::New {
                self.over(&hash, End::GivenUp, now);
                continue;
            }
            let Some(r) = self.rounds.get_mut(&hash) else {
                self.waiting.take(rank, net);
                continue;
            };
            let (to, _) = r.samplers[0];
            if let Some(until) = self.crowded(to) {
                self.waiting.rest_net(net, until);
                continue;
            }
            let what = Query::GetPeers { info_hash: hash };
            match q.ask(to, &what, q.knows(to), now, random()) {
                Ok(ticket) => {
                    self.waiting.take(rank, net);
                    self.waiting.count(net);
                    leave(&mut self.nets, to);
                    if let Some(r) = self.rounds.get_mut(&hash) {
                        r.at = At::Open;
                        r.samplers.remove(0);
                        r.asked += 1;
                        r.names.asked(to);
                    }
                    let (at, tag) = (now, Who::Sampler);
                    return Go::Ask(Asked { at, to, what, tag }, ticket);
                }
                Err(Wait::Pace(until) | Wait::Full(until)) => return Go::Wait(until),
                Err(Wait::Node(until)) => self.waiting.rest(rank, net, until),
            }
        }
        Go::Wait(now)
    }

    fn look_up(&mut self, q: &mut Queries, now: Duration, random: &mut dyn FnMut() -> u64) -> Go {
        self.looking.wake(now);
        self.strangers.wake(now);
        for _ in 0..MOVES {
            // One in so many is a stranger's, whatever else waits
            let strangers = self.lookups + 1 >= STRANGERS;
            let lines = match strangers {
                true => [&self.strangers, &self.looking],
                false => [&self.looking, &self.strangers],
            };
            let Some((rank, net, hash)) = lines.iter().find_map(|l| l.first()) else {
                let next = lines.iter().filter_map(|l| l.next()).min();
                return next.map_or(Go::Nobody, Go::Wait);
            };
            if self.past.look(&hash, now) != Look::New {
                self.over(&hash, End::GivenUp, now);
                continue;
            }
            let Some(r) = self.rounds.get(&hash) else {
                self.looking.take(rank, net);
                self.strangers.take(rank, net);
                continue;
            };
            let heard = r.heard;
            // Those that were asked about since it came may have used up the day
            if heard && !r.others && self.looked.wait(&hash, now).is_some() {
                self.over(&hash, End::GivenUp, now);
                continue;
            }
            let whom: Vec<Contact> = r.names.left().collect();
            let what = Query::GetPeers { info_hash: hash };
            let mut next: Option<Duration> = None;
            for to in whom {
                if self.silent.wait(&place(to), now).is_some() {
                    continue;
                }
                let may = match self.crowded(to) {
                    Some(until) => Err(Wait::Node(until)),
                    None => q.ask(to, &what, q.knows(to), now, random()),
                };
                match may {
                    Ok(ticket) => {
                        let line = self.line(heard);
                        line.take(rank, net);
                        line.count(net);
                        self.lookups = if heard {
                            0
                        } else {
                            self.lookups.saturating_add(1)
                        };
                        if let Some(r) = self.rounds.get_mut(&hash) {
                            r.at = At::Open;
                            r.names.asked(to);
                            r.others |= r.left.take();
                        }
                        if heard && !self.looked.holds(&hash, now) {
                            self.looked.keep(hash, now.saturating_add(DAY), ());
                        }
                        let (at, tag) = (now, Who::Other);
                        return Go::Ask(Asked { at, to, what, tag }, ticket);
                    }
                    Err(Wait::Pace(until) | Wait::Full(until)) => return Go::Wait(until),
                    Err(Wait::Node(until)) => next = Some(next.map_or(until, |n| n.min(until))),
                }
            }
            match next {
                Some(until) => self.line(heard).rest(rank, net, until),
                None => {
                    self.line(heard).take(rank, net);
                    self.go_on(hash, now);
                }
            }
        }
        Go::Wait(now)
    }

    fn line(&mut self, heard: bool) -> &mut Line {
        match heard {
            true => &mut self.strangers,
            false => &mut self.looking,
        }
    }

    /// Nobody had peers so far. Puts the hash in line for the next question, or ends its round when nobody is left to ask.
    fn go_on(&mut self, hash: InfoHash, now: Duration) {
        let Some(r) = self.rounds.get_mut(&hash) else {
            return;
        };
        // In no line until it is known in which
        r.at = At::Open;
        if !r.samplers.is_empty() {
            return self.wait(hash, now);
        }
        let silent = &mut self.silent;
        let mut anybody = |r: &Round| {
            let mut left = r.names.left();
            r.left.left() && left.any(|c| silent.wait(&place(c), now).is_none())
        };
        let more = anybody(r) || r.left.left() && r.names.begin(&hash, &self.near) && anybody(r);
        if !more {
            self.tally.nobody += 1;
            return self.over(&hash, End::Failed, now);
        }
        r.at = At::Looking;
        let (rank, net, heard) = (r.rank, r.net, r.heard);
        self.line(heard).put(rank, net, hash);
        if self.looking.len() > LOOKING
            && let Some(last) = self.looking.last()
        {
            self.tally.dropped[1] += 1;
            self.over(&last, End::GivenUp, now);
        }
    }

    /// Ends a round.
    fn over(&mut self, hash: &InfoHash, end: End, now: Duration) {
        let Some(r) = self.rounds.remove(hash) else {
            return;
        };
        match r.at {
            At::Waiting => {
                self.waiting.take(r.rank, r.net);
                leave(&mut self.nets, r.samplers[0].0);
            }
            At::Looking => self.line(r.heard).take(r.rank, r.net),
            At::Known(_) => self.ranked.take(r.rank, r.net),
            At::Open | At::Taken => {}
        }
        self.heard -= usize::from(r.heard);
        let end = match end {
            End::GivenUp | End::Unreached | End::Late if r.failed => End::Failed,
            end => end,
        };
        // What a stranger asked for, and what Sift had no room for, is no failed round. But then strangers are not asked
        // about it again today
        let counts = match end {
            End::GivenUp | End::Unreached => !r.others,
            End::Failed => !r.heard,
            // After a failed round it leaves nothing in the retry filter
            End::Late => !r.heard && !self.past.tried(hash, now),
            End::Kept(_) | End::Refused(_) => true,
        };
        // Not when a stranger asked for it, or two of his packets could bar it
        if matches!(end, End::Unreached | End::Late) && !r.heard {
            let again = self.unreached.holds(hash, now);
            if again || self.unreached.wait(hash, now).is_none() {
                self.unreached
                    .keep(*hash, now.saturating_add(HOUR), 1 + u8::from(again));
            }
        }
        if counts {
            self.past.ended(hash, end, r.others, now);
        } else if r.others && !self.looked.holds(hash, now) {
            match self.looked.wait(hash, now) {
                None => self.looked.keep(*hash, now.saturating_add(DAY), ()),
                Some(_) => self.past.ended(hash, End::Failed, true, now),
            }
        }
    }

    /// Takes the answer to a question of [`next`](Self::next). `None` is an error in place of an answer.
    pub fn answered(&mut self, asked: &Asked<Who>, answer: Option<Response>, now: Duration) {
        self.alive(now);
        let Some((hash, r)) = open(&mut self.rounds, asked) else {
            return;
        };
        self.open -= 1;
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
        self.rank(hash, asked.to, &answer.peers);
    }

    /// No answer came in time.
    pub fn silent(&mut self, asked: &Asked<Who>, now: Duration) {
        let Some((hash, _)) = open(&mut self.rounds, asked) else {
            return;
        };
        self.open -= 1;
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
        self.alive(now);
    }

    /// The way out was lost, and [`Open::clear`](crate::open::Open::clear) dropped the questions. What waits stays.
    pub fn lost(&mut self, now: Duration) {
        let open = |(h, r): (&InfoHash, &Round)| matches!(r.at, At::Open).then_some(*h);
        // Sorted, so that nothing goes by the order of the map
        let open: BTreeSet<InfoHash> = self.rounds.iter().filter_map(open).collect();
        for hash in open {
            self.over(&hash, End::GivenUp, now);
        }
        self.open = 0;
        self.began = None;
    }

    /// Puts a torrent in line to be fetched, with the peers that this node named.
    fn rank(&mut self, hash: InfoHash, by: Contact, named: &[Contact]) {
        let (peers, count) = choose(named);
        let all: BTreeSet<u32> = named.iter().map(|c| ip(*c)).collect();
        self.count += 1;
        let Some(r) = self.rounds.get_mut(&hash) else {
            return;
        };
        let few = MANY - count.min(MANY);
        (r.rank, r.net) = (
            Rank::new(r.rank.is_late(), few as u8, self.count),
            net16(by),
        );
        self.ranked.put(r.rank, r.net, hash);
        r.at = At::Known(Box::new(Known {
            peers,
            seen: all.len().try_into().unwrap_or(u16::MAX),
        }));
    }

    /// The torrent to fetch next. Whoever takes it holds its claim until it is decided. The networks of those who named the
    /// peers take turns here as well.
    ///
    /// A hash can be refused while it waits here or for a question: with the other hash of a hybrid, or by a report. So
    /// each is looked at again when its turn comes (SPEC 4.4).
    pub fn best(&mut self, now: Duration) -> Option<Torrent> {
        self.settle(now);
        self.ranked.wake(now);
        loop {
            let (rank, net, hash) = self.ranked.first()?;
            if self.past.look(&hash, now) != Look::New {
                self.over(&hash, End::GivenUp, now);
                continue;
            }
            self.ranked.take(rank, net);
            self.ranked.count(net);
            let patient = self.past.tried(&hash, now);
            let Some(r) = self.rounds.get_mut(&hash) else {
                continue;
            };
            let At::Known(k) = std::mem::replace(&mut r.at, At::Taken) else {
                continue;
            };
            return Some(Torrent {
                hash,
                peers: k.peers,
                seen: k.seen,
                sampled: r.who.len() as u8,
                patient,
                claim: Claim {
                    hash,
                    end: End::Failed,
                    ended: self.ended.clone(),
                },
            });
        }
    }

    /// How many wait for a question, for a question of a lookup, and to be fetched.
    pub fn lengths(&self) -> [usize; 3] {
        let looking = self.looking.len() + self.strangers.len();
        [self.waiting.len(), looking, self.ranked.len()]
    }

    /// Questions of lookups that are not answered yet.
    #[cfg(test)]
    pub fn asked(&self) -> usize {
        self.open
    }

    /// Hears what came of the torrents that were taken. When nobody gave one, whoever named the peers may have lied, so
    /// the others that sampled it are asked before that is a failed round. The same when none was to be had from them, but that
    /// is no failure.
    fn settle(&mut self, now: Duration) {
        let ended = std::mem::take(&mut *lock(&self.ended));
        for (hash, end) in ended {
            let others = |r: &&mut Round| {
                matches!(end, End::Failed | End::Unreached | End::Late) && !r.samplers.is_empty()
            };
            match self.rounds.get_mut(&hash).filter(others) {
                Some(r) => {
                    r.failed |= end == End::Failed;
                    self.wait(hash, now);
                }
                None => self.over(&hash, end, now),
            }
        }
    }
}

/// The round that waits for the answer to this question.
fn open<'a>(
    rounds: &'a mut HashMap<InfoHash, Round>,
    asked: &Asked<Who>,
) -> Option<(InfoHash, &'a mut Round)> {
    let Query::GetPeers { info_hash: hash } = asked.what else {
        return None;
    };
    let r = rounds.get_mut(&hash)?;
    matches!(r.at, At::Open).then_some((hash, r))
}

/// One hash less that waits for a node of its /24.
fn leave(nets: &mut HashMap<u32, u8>, from: Contact) {
    if let Some(count) = nets.get_mut(&net(from)) {
        *count -= 1;
        if *count == 0 {
            nets.remove(&net(from));
        }
    }
}

/// The peers to try, in the order in which they were named, and how many addresses these are.
fn choose(named: &[Contact]) -> (Vec<Contact>, usize) {
    let mut places = BTreeSet::new();
    let mut nets: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let one = named.iter().copied().filter(|c| {
        let its = nets.entry(net(*c)).or_default();
        (its.contains(&ip(*c)) || its.len() < PEERS_NET && its.insert(ip(*c)))
            && places.insert(place(*c))
    });
    let peers: Vec<_> = one.take(PEERS).collect();
    let addresses: BTreeSet<u32> = peers.iter().map(|c| ip(*c)).collect();
    (peers, addresses.len())
}

#[cfg(test)]
mod tests;
