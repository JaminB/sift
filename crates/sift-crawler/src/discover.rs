//! Stage A (SPEC 8.2): a walk through the DHT in which every `sample_infohashes` brings hashes and also the next nodes to
//! ask. `find_node` is for when nobody is left to ask for samples: at the start after a restart, or when the way
//! ends at nodes without BEP 51.
//!
//! Nothing here sends or waits. [`Discover::next`] says what to send, [`Open`](crate::open::Open) finds the question an
//! answer belongs to, and [`Discover::answered`] takes it.
//!
//! **Whom to believe.** An answer names nodes, and to name one costs nothing. So a node that two others named, from
//! different /16 networks, is asked before one that only one did, and so is one that has answered before. A chain of
//! nodes that each only the one before named ends after [`FAR`] steps.
//!
//! **Who may say how much.** A node that wants to be asked again every minute would name 360 times as many as one that
//! wants six hours, and could soon be the only voice. So a node is listened to once in [`HEED`], however often it gives
//! samples, and a /16 names [`NAMED_BY`] new nodes a minute at most. What a host can put into the walk goes by how many
//! addresses it has. And one question in [`APART`] goes past all that waits, to a node that a known one named when it
//! was asked for others: whoever fills the lists cannot fill that.
//!
//! **When nobody answers** it is the way out and not the nodes. Then nothing is forgotten, nothing that waits is
//! asked, and only a known node now and then ([`Discover::quiet`]).
//!
//! **What is kept** is bounded: [`NAMED`] nodes to ask, [`KNOWN`] that answered, and never more than a few of one /24.
//! None of it is a hash: those go to whoever called.

use crate::{
    courtesy::{MAX_INTERVAL, Place as Spot, Table, net, place},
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
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt,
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
const EARLY: u64 = 5000;

/// How long a node is not listened to again when it wants to be asked sooner. Its hashes are welcome.
const HEED: Duration = MAX_INTERVAL;
/// How many such nodes are remembered. With more, nobody new who wants to be asked sooner than that is listened to.
const HEEDED: usize = 1 << 16;
/// New nodes that one /16 may name in a minute.
const NAMED_BY: u16 = 256;
const MINUTE: Duration = Duration::from_secs(60);
/// One question in so many goes past the lists.
const APART: u64 = 16;

/// Nodes that answered, to go on from and for `nodes.bin`. One of each /24.
const KNOWN: usize = nodes::MAX_NODES;
/// When there are that many, the oldest makes room for a new one, but not more often than this: in a few minutes
/// nobody can fill the list for the next start.
const TURN: Duration = Duration::from_secs(5);
/// A known node that is silent so often in a row is none any more. Once can be a lost packet. It counts only when
/// somebody of another /16 answered since.
const SILENT: u8 = 2;

/// Nobody answers when this long nobody did, to so many questions at least.
const QUIET: Duration = Duration::from_secs(10);
const UNANSWERED: u32 = 10;
/// Nodes taken from one bootstrap list.
const FIRST: usize = 64;
/// The longest pause between two questions then.
const PROBE: Duration = Duration::from_secs(30);
/// After so long it may be that all the nodes are gone, and the bootstrap list is asked for.
const GONE: Duration = Duration::from_secs(60);
/// From one time to the next: the pause doubles each time, up to the longest.
const LOST: Duration = Duration::from_secs(60);
const LOST_MOST: Duration = Duration::from_secs(3600);
/// When the way out was lost before the names of the list were looked up, they are looked up again when it is back, but not
/// sooner than this after the loss. So no name is asked for twice in that time: a line that comes and goes would flood the owner's resolver.
const APART_NAMES: Duration = Duration::from_secs(30);
/// Known nodes of fewer /16 networks than this can all be of one gang. A walk among honest ones knows more by then.
const FEW: usize = 256;
const NARROW: Duration = Duration::from_secs(600);
/// It is not short again before so long: a way out that comes and goes would have it asked every other minute.
const AGAIN: Duration = Duration::from_secs(2 * 3600);
/// It is short again once so many /16 networks answered.
const BACK: usize = 8;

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
#[derive(Clone, Copy)]
pub struct Named {
    pub to: Contact,
    /// The first 12 bits of its id, as others say.
    pub prefix: u16,
    /// The /16 of the only one who named it. None when it is believed.
    by: Option<u16>,
    /// Steps from the last node that was believed.
    far: u8,
    /// Named by a known one that was asked for others.
    apart: bool,
}

impl fmt::Debug for Named {
    /// Without anything: the networks and ids say who was asked, and who named it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Named")
    }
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
    /// Nobody is known, or nobody has answered for a while. Only now is it time for the bootstrap list of the config, and
    /// only for its names may DNS be asked (SPEC 6.5). It comes once, and again after a pause that grows to an hour.
    Lost,
}

/// The samples of one node.
#[derive(Debug)]
pub struct Found {
    /// Who has them, and so is the first to ask for peers (H1).
    pub from: Contact,
    /// As it says itself.
    pub id: NodeId,
    /// Whether it is listened to: false when it gave samples, or could have, in the last six hours already. Its hashes come
    /// after those of all others then.
    pub counts: bool,
    pub samples: Samples,
}

pub struct Discover<O = Arrival> {
    order: O,
    /// Those to ask, by when they came: the ones that are believed, those that one other named, and those apart.
    waiting: [BTreeMap<u64, Named>; 3],
    /// Those whose address or network was asked a moment ago, by when they may be.
    resting: BTreeMap<(Duration, u64), Named>,
    /// Where each of them is.
    places: HashMap<Contact, Place>,
    /// How many of them a /24 has.
    nets: HashMap<u32, u8>,
    known: VecDeque<Known>,
    /// How many of them each /16 has.
    voices: BTreeMap<u32, usize>,
    count: u64,
    /// Requests for samples so far.
    asked: u64,
    /// Questions since the last one that went past the lists, with that one.
    others: u64,
    /// When the oldest known one may make room again.
    turn: Duration,
    /// When the next `find_node` may leave, and the pause after it.
    look: Duration,
    pause: Duration,
    /// How many new nodes each /16 named in this minute.
    named_by: Vec<u16>,
    minute: u64,
    /// Those that want to be asked soon again and were listened to.
    heeded: Table<Spot>,
    /// The latest answer of all, and the latest from another /16 than that.
    heard: [(Option<u32>, Duration); 2],
    /// Questions since the latest answer, and when the first of them was sent.
    unanswered: u32,
    since: Duration,
    /// The bootstrap list, to be asked before all others.
    first: VecDeque<Contact>,
    /// When the first question of the run was looked for.
    began: Option<Duration>,
    /// When it may be said again that nobody is there, and the pause after that.
    lost: Duration,
    lost_pause: Duration,
    /// The pause when the list was asked for, until it comes.
    before: Option<Duration>,
    /// It is to be said again, because nothing could come of the last time.
    owed: bool,
    /// The /16 networks that answered since it was said.
    back: BTreeSet<u32>,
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
const LOOKED: usize = 2;

impl Named {
    fn list(&self) -> usize {
        match self.by {
            None => BELIEVED,
            Some(_) if self.apart => LOOKED,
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
            voices: BTreeMap::new(),
            began: None,
            count: 0,
            asked: 0,
            others: 1,
            turn: Duration::ZERO,
            look: Duration::ZERO,
            pause: LOOK,
            named_by: vec![0; 1 << 16],
            minute: 0,
            heeded: Table::new(HEEDED),
            heard: [(None, Duration::ZERO); 2],
            unanswered: 0,
            since: Duration::ZERO,
            first: VecDeque::new(),
            lost: Duration::ZERO,
            lost_pause: LOST,
            before: None,
            owed: false,
            back: BTreeSet::new(),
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

    /// The bootstrap list, after [`Next::Lost`]. It goes before all others, also while nobody answers.
    pub fn bootstrap(&mut self, nodes: impl IntoIterator<Item = Contact>) {
        self.first.clear();
        self.before = None;
        for at in nodes.into_iter().take(FIRST) {
            if self.first.contains(&at) {
                continue;
            }
            self.first.push_back(at);
            if self.known.iter().all(|k| k.at != at) {
                self.begin(at, false);
            }
        }
    }

    fn begin(&mut self, at: Contact, answered: bool) {
        // Nobody makes room for one that has not answered: of the bootstrap list it is asked first, and comes in then
        if self.known.len() < KNOWN || (answered && self.rarer(at)) {
            self.make_room(at);
            self.note(at, answered);
        }
        self.add(Named {
            to: at,
            prefix: 0,
            by: None,
            far: 0,
            apart: false,
        });
    }

    /// The way out was lost and is back. What was not answered before says nothing about it.
    pub fn way_back(&mut self) {
        self.unanswered = 0;
    }

    /// The bootstrap list was asked for, and lost with the way out before its names were looked up. That was no attempt: it is
    /// asked for again unless somebody answers first, and the pause is as long as it was when the look-up began.
    pub fn names_lost(&mut self, now: Duration) {
        self.lost = now.saturating_add(APART_NAMES);
        if let Some(pause) = self.before.take() {
            self.lost_pause = self.lost_pause.min(pause);
        }
        self.owed = true;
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
        let next = self.pick(q, now, random);
        if matches!(next, Next::Ask(..)) {
            self.others += 1;
            if self.unanswered == 0 {
                self.since = now;
            }
            self.unanswered = self.unanswered.saturating_add(1);
        }
        next
    }

    fn pick(&mut self, q: &mut Queries, now: Duration, random: &mut dyn FnMut() -> u64) -> Next {
        if !self.owed {
            return self.pick_one(q, now, random);
        }
        let Err(until) = self.lose(now, Duration::ZERO) else {
            return Next::Lost;
        };
        match self.pick_one(q, now, random) {
            Next::Wait(next) => Next::Wait(next.min(until)),
            ask => ask,
        }
    }

    fn pick_one(
        &mut self,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Next {
        self.wake(now);
        self.began.get_or_insert(now);
        if self.quiet(now) {
            let gone = self.since.saturating_add(GONE);
            return match self.lose(now, gone) {
                Ok(()) => Next::Lost,
                Err(until) => match self.look(q, now, random) {
                    Some(Next::Wait(next)) => Next::Wait(next.min(until)),
                    Some(ask) => ask,
                    None => Next::Wait(until),
                },
            };
        }
        if self.narrow(now) && self.lose(now, Duration::ZERO).is_ok() {
            return Next::Lost;
        }
        if !self.first.is_empty()
            && let Some(ask @ Next::Ask(..)) = self.look(q, now, random)
        {
            return ask;
        }
        // Whoever fills the lists has no part in this one. If it cannot be sent now, it is the next one that can
        if self.others >= APART && !self.lists_are_empty() {
            let next = match self.waiting[LOOKED].is_empty() {
                true => self.look(q, now, random),
                false => self.sample(LOOKED, q, now, random),
            };
            if let Some(ask @ Next::Ask(..)) = next {
                self.others = 0;
                return ask;
            }
        }
        for list in [BELIEVED, ONCE, LOOKED] {
            if let Some(next) = self.sample(list, q, now, random) {
                return next;
            }
        }
        // Also while some rest, or a network that always names more of itself would be all there is
        let resting = self.resting.first_key_value().map(|((until, _), _)| *until);
        let next = match self.look(q, now, random) {
            Some(Next::Wait(until)) => until,
            Some(ask) => return ask,
            // Nobody is known. Whoever rests may still name some
            None => match resting {
                Some(_) => Duration::MAX,
                None => match self.lose(now, Duration::ZERO) {
                    Ok(()) => return Next::Lost,
                    Err(until) => until,
                },
            },
        };
        Next::Wait(resting.map_or(next, |r| r.min(next)))
    }

    fn lists_are_empty(&self) -> bool {
        self.waiting.iter().all(BTreeMap::is_empty)
    }

    /// Whether nobody answers any more. What is asked then is lost, and each node asked for samples could not be asked
    /// again for an hour or six. Nobody is asked for peers then either.
    pub fn quiet(&self, now: Duration) -> bool {
        self.unanswered >= UNANSWERED && now >= self.since.saturating_add(QUIET)
    }

    /// Whether it may be said now that nobody is there, or when. Not before `from`.
    fn lose(&mut self, now: Duration, from: Duration) -> Result<(), Duration> {
        let from = from.max(self.lost);
        if now < from {
            return Err(from);
        }
        // A look-up can take longer than the pause. What is said again while it goes on is no new attempt
        let pause = self.before.unwrap_or_else(|| {
            let pause = self.lost_pause;
            self.lost_pause = (pause * 2).min(LOST_MOST);
            pause
        });
        self.before = Some(pause);
        self.owed = false;
        self.lost = now.saturating_add(pause);
        self.back.clear();
        Ok(())
    }

    /// Asks one of this list for samples. None when nobody of it can be asked.
    fn sample(
        &mut self,
        list: usize,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Option<Next> {
        // Every round takes one out, or is the last
        while !self.waiting[list].is_empty() {
            let n = self.order.choose(&self.waiting[list], random);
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
                    self.asked += 1;
                    let tag = Step::Sample(named);
                    let (at, to) = (now, named.to);
                    return Some(Next::Ask(Asked { at, to, what, tag }, ticket));
                }
                Err(Wait::Pace(until) | Wait::Full(until)) => return Some(Next::Wait(until)),
                Err(Wait::Node(until)) => {
                    self.take(list, n);
                    if until <= now.saturating_add(SOON) {
                        self.enter(named, Place::Resting(until, n));
                        self.resting.insert((until, n), named);
                    }
                }
            }
        }
        None
    }

    /// Asks a known node for others. None when nobody is known.
    fn look(
        &mut self,
        q: &mut Queries,
        now: Duration,
        random: &mut dyn FnMut() -> u64,
    ) -> Option<Next> {
        let at = now;
        let first = self.first.front().copied();
        let to = match first {
            Some(to) => to,
            None if self.known.is_empty() => return None,
            None if now < self.look => return Some(Next::Wait(self.look)),
            None => self.draw(random)?,
        };
        let what = Query::FindNode {
            target: target(random),
        };
        Some(match q.ask(to, &what, q.knows(to), now, random()) {
            Ok(ticket) => {
                self.first.pop_front();
                self.look = now.saturating_add(self.pause);
                let tag = Step::Look;
                Next::Ask(Asked { at, to, what, tag }, ticket)
            }
            // Another one may be free, and is drawn next time
            Err(Wait::Node(until)) => Next::Wait(until.min(now.saturating_add(LOOK_LEAST))),
            Err(Wait::Pace(until) | Wait::Full(until)) => Next::Wait(until),
        })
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
        let (far, counts) = match asked.tag {
            Step::Look => (0, true),
            Step::Sample(named) => {
                // Without a time it is the longest: a node that does not know the question will not learn it soon
                let interval = answer.as_ref().map_or(u32::MAX, |r| r.interval);
                q.sampled(by, interval, now, random() as u32);
                (named.far, self.counts(by, interval, now))
            }
        };
        self.heard(by, now);
        // In a DHT of millions two seldom name the same, and whoever sees to it that they do would soon be most of those that
        // are known. So also one that a known node named when it was asked for others, but only the first of its /16: there
        // are networks in which every address answers
        let apart = matches!(asked.tag, Step::Sample(n) if n.apart && n.far <= 1)
            && !self.voices.contains_key(&net16(by));
        if far == 0 || apart {
            self.keep(by, now);
        }
        let new = answer.as_ref().filter(|_| counts).map_or(0, |r| {
            let named = |n: &&Node| self.named(asked, n, far, q, now);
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
            counts,
            samples,
        })
    }

    /// No answer came in time.
    pub fn silent(&mut self, asked: &Asked<Step>, now: Duration) {
        // Unless another network answered since it was asked, it may be the way out that is silent
        let net16 = net16(asked.to);
        let others =
            |(by, at): &(Option<u32>, Duration)| by.is_some_and(|by| by != net16) && *at > asked.at;
        let way = self.heard.iter().any(others);
        let known = self.known.iter().position(|k| k.at == asked.to);
        if let Some(n) = known.filter(|_| way) {
            self.known[n].silent += 1;
            if self.known[n].silent >= SILENT {
                self.forget(n);
            }
        }
        if !matches!(asked.tag, Step::Look) {
        } else if self.quiet(now) {
            self.pause = (self.pause * 2).clamp(LOOK, PROBE);
            self.look = now.saturating_add(self.pause);
        } else {
            // It says nothing about the others: on to the next one
            self.helped(true, now);
        }
    }

    /// Whether what this node names counts.
    fn counts(&mut self, by: Contact, interval: u32, now: Duration) -> bool {
        if Duration::from_secs(interval.into()) >= HEED {
            // Unless it wanted to be asked soon before: it may say another time in each answer
            return !self.heeded.holds(&place(by), now);
        }
        let free = self.heeded.wait(&place(by), now).is_none();
        if free {
            let until = now.saturating_add(HEED);
            self.heeded.keep(place(by), until, ());
        }
        free
    }

    /// Whether this /16 may name one more in this minute.
    fn may_name(&mut self, by: u16, now: Duration) -> bool {
        let minute = now.as_secs() / MINUTE.as_secs();
        if minute != self.minute {
            self.minute = minute;
            self.named_by.fill(0);
        }
        self.named_by[usize::from(by)] < NAMED_BY
    }

    fn helped(&mut self, yes: bool, now: Duration) {
        self.pause = if yes { self.pause / 2 } else { self.pause * 2 };
        self.pause = self.pause.clamp(LOOK_LEAST, LOOK);
        self.look = self.look.min(now.saturating_add(self.pause));
    }

    /// `by` named this node. Says whether it is a new one to ask.
    fn named(
        &mut self,
        asked: &Asked<Step>,
        n: &Node,
        far: u8,
        q: &Queries,
        now: Duration,
    ) -> bool {
        let to = n.contact;
        let by = (net(asked.to) >> 8) as u16;
        let prefix = u16::from_be_bytes([n.id.0[0], n.id.0[1]]) >> 4;
        let believed = Named {
            to,
            prefix,
            by: None,
            far: 0,
            apart: matches!(asked.tag, Step::Look),
        };
        match self.places.get(&to).copied() {
            Some(Place::Waiting(list, n)) => {
                let first = self.waiting[list][&n].by;
                if first.is_some_and(|first| first != by) {
                    self.take(list, n);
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
            None if q.rests(to, now) || !self.may_name(by, now) => false,
            None => {
                // One that answered before is there, which is why it goes first. But that is no reason to follow it
                // any further than others
                let new = self.add(Named {
                    by: (!q.met(to)).then_some(by),
                    far: far.saturating_add(1),
                    ..believed
                });
                self.named_by[usize::from(by)] += u16::from(new);
                new
            }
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
            // One that is believed takes the place of the latest that is not, and one apart has a place in any case
            let from = match n.list() {
                ONCE => return false,
                LOOKED if self.waiting[ONCE].is_empty() => BELIEVED,
                _ => ONCE,
            };
            let Some(last) = self.waiting[from].last_key_value().map(|(n, _)| *n) else {
                return false;
            };
            self.take(from, last);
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

    /// Somebody answered, whoever asked: call it for the answers to other stages too. If it is a known node, it is one
    /// whoever named it this time.
    pub fn heard(&mut self, at: Contact, now: Duration) {
        self.unanswered = 0;
        self.owed = false;
        let net16 = net16(at);
        if self.heard[0].0 != Some(net16) {
            self.heard[1] = self.heard[0];
        }
        self.heard[0] = (Some(net16), now);
        if self.back.len() < BACK {
            self.back.insert(net16);
        }
        if self.back.len() >= BACK && now >= self.lost.saturating_add(AGAIN) {
            self.lost_pause = LOST;
        }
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
            // One of a rarer /16 need not wait for its turn: the crowded ones would take them all
            if !self.rarer(at) {
                if now < self.turn {
                    return;
                }
                self.turn = now.saturating_add(TURN);
            }
            self.make_room(at);
        }
        self.note(at, true);
    }

    fn note(&mut self, at: Contact, answered: bool) {
        *self.voices.entry(net16(at)).or_default() += 1;
        let silent = 0;
        self.known.push_back(Known {
            at,
            answered,
            silent,
        });
    }

    /// How many are known of the /16 that `at` is in, and of the one that has most.
    fn crowd(&self, at: Contact) -> (usize, usize) {
        let own = self.voices.get(&net16(at)).map_or(0, |n| *n);
        (own, self.voices.values().max().map_or(0, |n| *n))
    }

    /// Whether its /16 would still have fewer than another one.
    fn rarer(&self, at: Contact) -> bool {
        let (own, most) = self.crowd(at);
        own + 1 < most
    }

    /// When there are as many as may be, the oldest one of the /16 that has most of them goes. It is of the /16 of `at`
    /// itself if that has as many: so nobody pushes out one of a rarer /16.
    fn make_room(&mut self, at: Contact) {
        if self.known.len() < KNOWN {
            return;
        }
        let (own, most) = self.crowd(at);
        let goes = |k: &Known| match own == most {
            true => net16(k.at) == net16(at),
            false => self.voices.get(&net16(k.at)) == Some(&most),
        };
        if let Some(n) = self.known.iter().position(goes) {
            self.forget(n);
        }
    }

    fn forget(&mut self, n: usize) {
        let Some(k) = self.known.remove(n) else {
            return;
        };
        if let Some(count) = self.voices.get_mut(&net16(k.at)) {
            *count -= 1;
            if *count == 0 {
                self.voices.remove(&net16(k.at));
            }
        }
    }

    /// One of the known: first a /16, each as likely, then a node of it. When a /16 counted for up to four or eight of its
    /// nodes, a gang could bring the walk through a DHT of 200,000 nodes to a halt at two thirds.
    fn draw(&self, random: &mut dyn FnMut() -> u64) -> Option<Contact> {
        let mut below = |n: usize| (random() % n.max(1) as u64) as usize;
        let (net, count) = self.voices.iter().nth(below(self.voices.len()))?;
        let mut its = self.known.iter().filter(|k| net16(k.at) == *net);
        Some(its.nth(below(*count))?.at)
    }

    /// Whether what is known is of so few networks that one gang could have it all.
    fn narrow(&self, now: Duration) -> bool {
        let began = self.began.unwrap_or(now);
        self.voices.len() < FEW && now >= began.saturating_add(NARROW)
    }
}

/// The /16 it is in.
fn net16(at: Contact) -> u32 {
    net(at) >> 8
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
