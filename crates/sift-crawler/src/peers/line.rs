//! Who is next, and who goes when there is no more room.

use sift_wire::id::InfoHash;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Duration,
};

/// A place among the hashes of one /16: the least is next, the greatest goes first when there is no room. No two are the same.
///
/// One number: whether it is late, what comes second (0 to 127), and when it came, the newest first. A node that answered
/// a moment ago is likely still there, and a torrent that is found soon is searchable soon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Rank(u64);

impl Rank {
    const COUNT: u64 = (1 << 56) - 1;

    /// `count` goes up by one with each that is made.
    pub fn new(late: bool, second: u8, count: u64) -> Self {
        let second = u64::from(second.min(127));
        Self(u64::from(late) << 63 | second << 56 | (Self::COUNT - (count & Self::COUNT)))
    }

    pub fn is_late(self) -> bool {
        self.0 >> 63 == 1
    }
}

/// Time as a line has it: in tenths of a second, rounded up. 0 for one that need not wait.
fn tenths(at: Duration) -> u32 {
    let tenths = at.as_nanos().div_ceil(TENTH.as_nanos());
    tenths.try_into().unwrap_or(u32::MAX)
}

const TENTH: Duration = Duration::from_millis(100);
/// What a /16 had counts half after so long.
const HALF: Duration = Duration::from_secs(600);
/// So many go from rest to ready in one call at most.
pub(super) const MOVES: usize = 64;

/// Hashes that wait, by the /16 of whoever gave them. The networks take turns: next is the one that had the least lately, and
/// its best hash. So it helps nobody to give many hashes, or to give them from many hosts of one network. When there is
/// no room the network with the most loses its worst.
#[derive(Default)]
pub(super) struct Line {
    nets: HashMap<u16, Net>,
    /// How often it was the turn of each, lately.
    had: HashMap<u16, u32>,
    halved: Duration,
    /// Those with a hash that is ready: whether that is late, what the network had, the hash's rank.
    turns: BTreeSet<(bool, u32, Rank, u16)>,
    /// All of them: how many hashes, and the worst.
    sizes: BTreeSet<(usize, Rank, u16)>,
    resting: BTreeSet<(u32, u16, Option<Rank>)>,
    len: usize,
}

#[derive(Default)]
struct Net {
    all: BTreeMap<Rank, (InfoHash, u32)>,
    ready: BTreeSet<Rank>,
    /// Until when the whole network rests.
    until: u32,
}

impl Line {
    /// Changes one network, and where it stands among the others.
    fn change<T>(&mut self, net: u16, f: impl FnOnce(&mut Net) -> T) -> T {
        let had = self.had.get(&net).copied().unwrap_or(0);
        let n = self.nets.entry(net).or_default();
        if let Some(turn) = n.turn(net, had) {
            self.turns.remove(&turn);
        }
        if let Some(size) = n.size(net) {
            self.sizes.remove(&size);
            self.len -= size.0;
        }
        let out = f(n);
        self.turns.extend(n.turn(net, had));
        match n.size(net) {
            Some(size) => {
                self.sizes.insert(size);
                self.len += size.0;
            }
            None => {
                self.resting.remove(&(n.until, net, None));
                self.nets.remove(&net);
            }
        }
        out
    }

    pub fn put(&mut self, rank: Rank, net: u16, hash: InfoHash) {
        self.change(net, |n| {
            n.all.insert(rank, (hash, 0));
            n.ready.insert(rank);
        });
    }

    pub fn take(&mut self, rank: Rank, net: u16) {
        let gone = self.change(net, |n| {
            n.ready.remove(&rank);
            n.all.remove(&rank)
        });
        if let Some((_, until)) = gone {
            self.resting.remove(&(until, net, Some(rank)));
        }
    }

    /// This one is not ready before then.
    pub fn rest(&mut self, rank: Rank, net: u16, until: Duration) {
        let until = tenths(until);
        let is_there = self.change(net, |n| {
            n.ready.remove(&rank);
            n.all.get_mut(&rank).map(|(_, u)| *u = until).is_some()
        });
        if is_there {
            self.resting.insert((until, net, Some(rank)));
        }
    }

    /// None of this network is.
    pub fn rest_net(&mut self, net: u16, until: Duration) {
        let until = tenths(until);
        if self.nets.contains_key(&net) {
            self.change(net, |n| n.until = until);
            self.resting.insert((until, net, None));
        }
    }

    /// Those that rested long enough are ready again, or as many as one call may move.
    pub fn wake(&mut self, now: Duration) {
        if now >= self.halved.saturating_add(HALF) {
            self.halve();
            self.halved = now;
        }
        for _ in 0..MOVES {
            let Some(first) = self.resting.first().copied() else {
                return;
            };
            let (until, net, rank) = first;
            if TENTH * until > now {
                return;
            }
            self.resting.remove(&first);
            self.change(net, |n| match rank {
                None => n.until = 0,
                Some(rank) => {
                    if let Some((_, until)) = n.all.get_mut(&rank) {
                        *until = 0;
                        n.ready.insert(rank);
                    }
                }
            });
        }
    }

    fn halve(&mut self) {
        self.had.retain(|_, had| {
            *had /= 2;
            *had > 0
        });
        let turn = |(net, n): (&u16, &Net)| n.turn(*net, self.had.get(net).copied().unwrap_or(0));
        self.turns = self.nets.iter().filter_map(turn).collect();
    }

    /// Whose turn it is.
    pub fn first(&self) -> Option<(Rank, u16, InfoHash)> {
        let (_, _, rank, net) = *self.turns.first()?;
        let (hash, _) = self.nets.get(&net)?.all.get(&rank)?;
        Some((rank, net, *hash))
    }

    /// It was the turn of this network.
    pub fn count(&mut self, net: u16) {
        let had = self.had.entry(net).or_default();
        let before = *had;
        *had = had.saturating_add(1);
        if let Some(n) = self.nets.get(&net)
            && let Some(turn) = n.turn(net, before)
        {
            self.turns.remove(&turn);
            self.turns.extend(n.turn(net, before.saturating_add(1)));
        }
    }

    /// How soon it is the turn of one more hash of this network: the less the sooner.
    pub fn load(&self, net: u16) -> usize {
        let waiting = self.nets.get(&net).map_or(0, |n| n.all.len());
        waiting + self.had.get(&net).copied().unwrap_or(0) as usize
    }

    /// Who goes when there is no room.
    pub fn last(&self) -> Option<InfoHash> {
        let (_, rank, net) = self.sizes.last()?;
        let (hash, _) = self.nets.get(net)?.all.get(rank)?;
        Some(*hash)
    }

    /// When the next one has rested.
    pub fn next(&self) -> Option<Duration> {
        self.resting.first().map(|(until, _, _)| TENTH * *until)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Networks that have something here.
    pub fn nets(&self) -> usize {
        self.nets.len()
    }
}

impl Net {
    fn turn(&self, net: u16, had: u32) -> Option<(bool, u32, Rank, u16)> {
        let first = *self.ready.first()?;
        (self.until == 0).then_some((first.is_late(), had, first, net))
    }

    fn size(&self, net: u16) -> Option<(usize, Rank, u16)> {
        let (last, _) = self.all.last_key_value()?;
        Some((self.all.len(), *last, net))
    }
}

#[cfg(test)]
mod tests;
