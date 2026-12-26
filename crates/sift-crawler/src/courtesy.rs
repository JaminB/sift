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
//! **Full tables** refuse. An entry leaves when its time is over and never sooner, so nobody can make Sift forget whom
//! to leave alone by naming many others.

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
/// Places of one address where a limit lasts long.
pub(crate) const SLOTS: u16 = 4;

/// Addresses and networks asked in the last seconds. At 400 questions a second there are 1,200 at most.
const RECENT: usize = 8192;
/// Nodes whose interval is running. When there are this many, no further node is asked for samples until some are over.
const INTERVALS: usize = 1_000_000;

/// Going through a table to clear it takes time (some milliseconds for the largest), so it is done this seldom.
const SWEEP: Duration = Duration::from_secs(10);

/// What a node may be asked, and when. Every time is the time since the crawler started, from a clock that never goes
/// back. If it stands still while the machine sleeps, the waits only become longer.
pub struct Nodes {
    asked: Table<u32>,
    nets: Table<u32>,
    sampled: Table<Place>,
}

impl Default for Nodes {
    fn default() -> Self {
        Self {
            asked: Table::new(RECENT),
            nets: Table::new(RECENT),
            sampled: Table::new(INTERVALS),
        }
    }
}

impl Nodes {
    /// When this node may be asked, if it may not be asked now. `sample` is for `sample_infohashes`.
    pub fn wait(&mut self, to: Contact, sample: bool, now: Duration) -> Option<Duration> {
        let (ip, net) = (ip(to), net(to));
        let waits = [
            self.asked.wait(&ip, now),
            self.nets.wait(&net, now),
            sample.then(|| self.sampled.wait(&place(to), now)).flatten(),
        ];
        waits.into_iter().flatten().max()
    }

    /// Counts a question that is about to be sent. Until the answer to a request for samples says otherwise, its node is
    /// not asked again for the longest interval there is: it may have answered, and the answer been lost.
    pub fn asked(&mut self, to: Contact, sample: bool, now: Duration, random: u32) {
        let gap = |of: Duration| now.saturating_add(of + share(of / 2, random));
        self.asked.keep(ip(to), gap(NODE_GAP));
        self.nets.keep(net(to), gap(NET_GAP));
        if sample {
            self.sampled
                .keep(place(to), now.saturating_add(MAX_INTERVAL));
        }
    }

    /// Takes the interval from an answer that was checked to be this node's. In seconds, as `krpc` gives it, which reads
    /// none, a negative one and one that is no number as the longest.
    pub fn sampled(&mut self, from: Contact, interval: u32, now: Duration, random: u32) {
        let wait = Duration::from_secs(interval.into()).clamp(MIN_INTERVAL, MAX_INTERVAL);
        let until = now.saturating_add(wait + share(wait / 16, random));
        self.sampled.keep(place(from), until);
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
pub(crate) struct Table<K> {
    /// In tenths of a second, rounded up, which is room for 13 years.
    until: HashMap<K, u32>,
    most: usize,
    swept: Duration,
}

impl<K: Hash + Eq> Table<K> {
    pub fn new(most: usize) -> Self {
        Self {
            until: HashMap::new(),
            most,
            swept: Duration::ZERO,
        }
    }

    /// When this one's time is over, or when there may be room for it. `None` when it is free and there is room.
    pub fn wait(&mut self, key: &K, now: Duration) -> Option<Duration> {
        if let Some(until) = self.until.get(key) {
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
            .retain(|_, until| now < Duration::from_millis(100) * *until);
        (self.until.len() >= self.most).then(|| now.saturating_add(SWEEP))
    }

    /// Whoever sets one asked [`wait`](Self::wait) first, so there is room.
    pub fn keep(&mut self, key: K, until: Duration) {
        let tenths = until.as_millis().div_ceil(100);
        self.until
            .insert(key, tenths.try_into().unwrap_or(u32::MAX));
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.until.len()
    }
}

#[cfg(test)]
mod tests;
