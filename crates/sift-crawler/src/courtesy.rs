//! What protects other people's machines (SPEC 8.4). The numbers are constants, and nothing in this file takes one from
//! outside: no setting, message or environment can loosen them. A scan looks that it stays so.
//!
//! The limits for nodes are here and those for peers in [`dial`](crate::dial). The limit per hash, two rounds and then a
//! day and a week of rest, is that of the retry filter (SPEC 4.4), which counts the rounds itself.
//!
//! **Who counts as one.** A limit goes by the address without its port, since a port costs nothing: a host could name
//! 65,535 of them, or somebody could name them for a host he wants to bother. But some addresses are several people
//! behind one router. So where a limit lasts long, an address has [`SLOTS`] places and a port always has the same one:
//! two nodes behind one address are mostly told apart, and one with every port is worth four, never 65,535.
//!
//! **Networks.** 250 nodes in a /24 can belong to one person, and each of them alone would be asked every 2 s: 125
//! questions a second. A /24 gets two a second in all, 1% of the default budget. An honest network of a hundred nodes
//! needs 21 questions each in six hours, a tenth of one a second.
//!
//! **Silence.** A made-up port costs its inventor nothing, and four of them would take all places of a good node's address.
//! So the silence of a port that never answered in this run lasts an hour only, and a node that is known to answer may
//! have the place. The silence of a node that is known is respected in full, by everybody.
//!
//! **Full tables** refuse. An entry leaves when its time is over and never sooner, so nobody can make Sift forget whom
//! to leave alone by naming many others.

use sift_core::{
    mark::InstallKey,
    nodes::{self, Interval},
};
use sift_wire::addr::Contact;
use std::{collections::HashMap, hash::Hash, time::Duration};

/// Between two questions to one address, of whatever kind; up to half as much again is added at random.
pub(crate) const NODE_GAP: Duration = Duration::from_secs(2);
/// The same for a /24.
pub(crate) const NET_GAP: Duration = Duration::from_millis(500);
/// Between two requests for samples to one node: what it asks for (BEP 51), but never less or more than this. Up to a
/// sixteenth is added at random.
pub(crate) const MIN_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const MAX_INTERVAL: Duration = Duration::from_secs(21_600);
/// When no answer came: a node that has answered before in this run may have done so again, and the answer been lost, so it
/// gets the longest interval. One that never did most likely is none.
const SILENCE: Duration = Duration::from_secs(3600);
/// Places of one address where a limit lasts long.
pub(crate) const SLOTS: u16 = 4;

/// Addresses and networks asked in the last seconds. At 400 questions a second there are 5,200 at most: those of 3 s, and
/// those of the [`SWEEP`] since the table was last cleared.
const RECENT: usize = 8192;
/// Nodes whose interval is running. When there are this many, no further node is asked for samples until some are over. It
/// is what a table of 2^21 places holds before it doubles.
const INTERVALS: usize = 1_835_008;
const _: () = assert!(INTERVALS == nodes::MAX_INTERVALS);

/// Going through a table to clear it takes time (some milliseconds for the largest), so it is done this seldom.
const SWEEP: Duration = Duration::from_secs(10);

/// What a node may be asked, and when. Every time is the time since the crawler started, from a clock that never goes
/// back. If it stands still while the machine sleeps, the waits only become longer.
pub struct Nodes {
    asked: Table<u32>,
    nets: Table<u32>,
    /// By a keyed hash of the place, as `nodes.bin` has it (SPEC 6.5): no address of a sampled node is written to disk.
    sampled: Table<u64, Sampled>,
    key: InstallKey,
    /// How far the day's clock is ahead of the clock of this run. It grows while the machine sleeps.
    ahead: Duration,
}

/// Whom an entry of the interval table is about. With its place and time an entry has 16 bytes.
#[derive(Clone, Copy)]
struct Sampled {
    /// 0 in an entry from `nodes.bin`, which does not say.
    port: u16,
    heard: Heard,
}

impl Sampled {
    /// Whether nothing but another port's silence holds the place, which a node that is known to answer need not mind.
    fn frees(&self, to: Contact, known: bool) -> bool {
        let own = self.port == to.addr().port();
        known
            && match self.heard.hold() {
                Hold::Own => false,
                Hold::Silence => !own,
                Hold::Other => own,
            }
    }
}

/// The day on which the node first answered, and what holds its place. Two bits for the second leave 14 for the day,
/// which is counted from 2020 and so lasts until 2064; 0 when it never answered.
#[derive(Clone, Copy)]
struct Heard(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// What the node itself asked for, or its silence after it had answered in this run.
    Own = 0,
    /// A silence of this port, which never answered in this run.
    Silence = 1,
    /// A silence of another port, which never answered. This one did.
    Other = 2,
}

impl Heard {
    const DAYS: u16 = (1 << 14) - 1;
    /// 2019-12-31, as `nodes.bin` counts.
    const BEFORE: u16 = 18_261;

    /// `day` is counted from 1970.
    fn new(day: u16, hold: Hold) -> Self {
        let day = day.saturating_sub(Self::BEFORE).min(Self::DAYS);
        Self(day | (hold as u16) << 14)
    }

    fn day(self) -> u16 {
        match self.0 & Self::DAYS {
            0 => 0,
            day => day + Self::BEFORE,
        }
    }

    fn hold(self) -> Hold {
        match self.0 >> 14 {
            0 => Hold::Own,
            1 => Hold::Silence,
            _ => Hold::Other,
        }
    }
}

impl Nodes {
    pub fn new(key: &InstallKey) -> Self {
        Self {
            asked: Table::new(RECENT),
            nets: Table::new(RECENT),
            sampled: Table::new(INTERVALS),
            key: key.clone(),
            ahead: Duration::ZERO,
        }
    }

    /// Takes over the times from before a restart. Call it once, first of all. `wall` is the time of the day's clock at
    /// the start of the crawler, since 1970. No wait gets longer than the longest interval, or a clock that was wrong
    /// once would shut a node out for years. One that was turned forward since makes waits shorter: nothing here can tell.
    pub fn resume(&mut self, before: impl Iterator<Item = Interval>, wall: Duration) {
        self.clock(Duration::ZERO, wall);
        for i in before.take(INTERVALS) {
            let left = Duration::from_secs(i.until.into()).saturating_sub(wall);
            let sampled = Sampled {
                port: 0,
                heard: Heard::new(i.heard, Hold::Own),
            };
            let until = left.min(MAX_INTERVAL + MAX_INTERVAL / 16);
            self.sampled.keep(i.place, until, sampled);
        }
    }

    /// Says what the day's clock says now, for the day on which a node is first heard. Call it every few minutes, or
    /// those days fall behind by as long as the machine slept.
    pub fn clock(&mut self, now: Duration, wall: Duration) {
        self.ahead = wall.saturating_sub(now);
    }

    /// The times to keep over a restart, also those that are over: they say when a node was first heard. `wall` is what the
    /// day's clock says now. The time of the start would not do: a machine that slept since is hours ahead of `now`, and
    /// the waits would seem over that much too early.
    pub fn intervals(
        &self,
        now: Duration,
        wall: Duration,
    ) -> impl ExactSizeIterator<Item = Interval> {
        self.sampled.until.iter().map(move |(place, (tenths, s))| {
            let until = wall.saturating_add(Duration::from_millis(100) * *tenths);
            let seconds = until.saturating_sub(now).as_nanos().div_ceil(1_000_000_000);
            Interval {
                place: *place,
                until: seconds.try_into().unwrap_or(u32::MAX),
                heard: s.heard.day(),
            }
        })
    }

    /// Whether this address has answered a request for samples from this port in this run, as far as it is still known.
    pub fn knows(&self, c: Contact) -> bool {
        let held = self.sampled.get(&self.entry(c));
        held.is_some_and(|s| s.heard.hold() != Hold::Silence && s.port == c.addr().port())
    }

    /// Whether it ever has, also before a restart, where another port of the same place may be meant.
    pub fn met(&self, c: Contact) -> bool {
        let held = self.sampled.get(&self.entry(c));
        held.is_some_and(|s| s.heard.day() > 0 && [0, c.addr().port()].contains(&s.port))
    }

    /// Whether this node may not be asked for samples yet, for its own sake or for whoever has its place.
    pub fn rests(&self, c: Contact, now: Duration) -> bool {
        let key = self.entry(c);
        let free = self
            .sampled
            .get(&key)
            .is_some_and(|s| s.frees(c, self.knows(c)));
        !free && self.sampled.holds(&key, now)
    }

    /// When this node may be asked, if it may not be asked now. `sample` is for `sample_infohashes`. `known` says that this
    /// address has answered from this port in this run.
    pub fn wait(
        &mut self,
        to: Contact,
        sample: bool,
        known: bool,
        now: Duration,
    ) -> Option<Duration> {
        let waits = [
            self.asked.wait(&ip(to), now),
            self.nets.wait(&net(to), now),
            sample.then(|| self.interval(to, known, now)).flatten(),
        ];
        waits.into_iter().flatten().max()
    }

    /// Whether nobody new may be asked for samples, since the table is full.
    pub fn full(&self, to: Contact) -> bool {
        self.sampled.until.len() >= self.sampled.most && self.sampled.get(&self.entry(to)).is_none()
    }

    fn interval(&mut self, to: Contact, known: bool, now: Duration) -> Option<Duration> {
        let key = self.entry(to);
        let held = self.sampled.get(&key);
        if held.is_some_and(|s| s.frees(to, known)) {
            return None;
        }
        self.sampled.wait(&key, now)
    }

    /// Counts a question that is about to be sent. A request for samples counts as unanswered until [`sampled`] says
    /// otherwise.
    ///
    /// [`sampled`]: Self::sampled
    pub fn asked(&mut self, to: Contact, sample: bool, known: bool, now: Duration, random: u32) {
        let gap = |of: Duration| now.saturating_add(of + share(of / 2, random));
        self.asked.keep(ip(to), gap(NODE_GAP), ());
        self.nets.keep(net(to), gap(NET_GAP), ());
        if sample {
            let (hold, wait) = match known {
                true => (Hold::Own, MAX_INTERVAL),
                false => (Hold::Silence, SILENCE),
            };
            self.keep(to, hold, wait, now, random);
        }
    }

    /// Takes the interval from an answer that was checked to be this node's. In seconds, as `krpc` gives it, which reads
    /// none, a negative one and one that is no number as the longest.
    pub fn sampled(&mut self, from: Contact, interval: u32, now: Duration, random: u32) {
        let wait = Duration::from_secs(interval.into()).clamp(MIN_INTERVAL, MAX_INTERVAL);
        self.keep(from, Hold::Own, wait, now, random);
    }

    fn keep(&mut self, c: Contact, hold: Hold, wait: Duration, now: Duration, random: u32) {
        let until = now.saturating_add(wait + share(wait / 16, random));
        let (key, port) = (self.entry(c), c.addr().port());
        let held = self.sampled.get(&key).copied();
        let sampled = match held {
            // A port that was made up takes nothing from the one that answers: only the time is the made-up one's
            Some(s)
                if hold == Hold::Silence && s.port != port && s.heard.hold() != Hold::Silence =>
            {
                // Of an entry from before the restart nobody knows the port, so nobody is free of it
                let hold = if s.port == 0 { Hold::Own } else { Hold::Other };
                let heard = Heard::new(s.heard.day(), hold);
                Sampled { heard, ..s }
            }
            _ => {
                // An entry from before the restart may be another port's. The day is for a count of ages only
                let before = held.filter(|s| [0, port].contains(&s.port));
                let day = match before.map_or(0, |s| s.heard.day()) {
                    0 if hold == Hold::Own => self.today(now),
                    day => day,
                };
                let heard = Heard::new(day, hold);
                Sampled { port, heard }
            }
        };
        self.sampled.keep(key, until, sampled);
    }

    fn today(&self, now: Duration) -> u16 {
        let days = self.ahead.saturating_add(now).as_secs() / (24 * 3600);
        let days = days.clamp(0, u16::MAX.into()) as u16;
        // Never the 0 of one that did not answer, whatever the clock says
        days.max(Heard::BEFORE + 1)
    }

    /// 64 bits, so two of the table's nodes are taken for one about once in ten million tables.
    fn entry(&self, c: Contact) -> u64 {
        let (ip, place) = place(c);
        let seal = self.key.seal(
            "sift nodes.bin: the place of a node",
            &[&ip.to_be_bytes(), &[place]],
        );
        let (first, _) = seal.split_at(8);
        u64::from_be_bytes(first.try_into().expect("eight bytes"))
    }
}

/// An address and one of its places.
pub(crate) type Place = (u32, u8);

pub(crate) fn place(c: Contact) -> Place {
    (ip(c), (c.addr().port() % SLOTS) as u8)
}

pub(crate) fn ip(c: Contact) -> u32 {
    c.addr().ip().to_bits()
}

/// The /24.
pub(crate) fn net(c: Contact) -> u32 {
    ip(c) >> 8
}

/// A part of `of`, any size from none to nearly all with the same chance.
pub(crate) fn share(of: Duration, random: u32) -> Duration {
    let nanos = of.as_nanos().saturating_mul(random.into()) >> 32;
    Duration::from_nanos(nanos.try_into().unwrap_or(u64::MAX))
}

/// Who is to be left alone, and until when.
///
/// `HashMap` keys its hash anew in every run, so nobody can choose addresses that all fall into one place and make it
/// slow. Nothing is ever decided by its order.
pub(crate) struct Table<K, V = ()> {
    /// In tenths of a second, rounded up, which is room for 13 years.
    until: HashMap<K, (u32, V)>,
    most: usize,
    swept: Duration,
}

impl<K: Hash + Eq, V> Table<K, V> {
    pub fn new(most: usize) -> Self {
        Self {
            // All of it at once: to double a large one takes some 30 ms, in which nothing else is done
            until: HashMap::with_capacity(most),
            most,
            swept: Duration::ZERO,
        }
    }

    /// When this one's time is over, or when there may be room for it. `None` when it is free and there is room.
    pub fn wait(&mut self, key: &K, now: Duration) -> Option<Duration> {
        if let Some((until, _)) = self.until.get(key) {
            let until = Duration::from_millis(100) * *until;
            return (now < until).then_some(until);
        }
        if self.until.len() < self.most {
            return None;
        }
        let next = self.swept.saturating_add(SWEEP);
        if now < next {
            return Some(next);
        }
        self.swept = now;
        self.until
            .retain(|_, (until, _)| now < Duration::from_millis(100) * *until);
        (self.until.len() >= self.most).then(|| now.saturating_add(SWEEP))
    }

    pub fn holds(&self, key: &K, now: Duration) -> bool {
        let held = self.until.get(key);
        held.is_some_and(|(until, _)| now < Duration::from_millis(100) * *until)
    }

    /// Whoever sets one asked [`wait`](Self::wait) first, so there is room.
    pub fn keep(&mut self, key: K, until: Duration, what: V) {
        let tenths = until.as_millis().div_ceil(100);
        self.until
            .insert(key, (tenths.try_into().unwrap_or(u32::MAX), what));
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.until.get(key).map(|(_, what)| what)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.until.len()
    }
}

#[cfg(test)]
mod tests;
