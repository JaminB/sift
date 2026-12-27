//! Who is next, and who goes when there is no more room.

use sift_wire::id::InfoHash;
use std::{collections::BTreeMap, time::Duration};

/// A place in an order: the least is next, the greatest goes first when there is no room. No two are the same.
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

    /// Whether this one goes before the other, whichever of the two came first.
    pub fn is_better(self, than: Self) -> bool {
        self.0 >> 56 < than.0 >> 56
    }
}

/// Time as a line has it: in tenths of a second, rounded up. 0 for one that need not wait.
pub(super) fn tenths(at: Duration) -> u32 {
    at.as_millis().div_ceil(100).try_into().unwrap_or(u32::MAX)
}

/// Hashes that wait for a question, and those among them whose nodes may not be asked yet.
#[derive(Default)]
pub(super) struct Line {
    ready: BTreeMap<Rank, InfoHash>,
    resting: BTreeMap<(u32, Rank), InfoHash>,
}

impl Line {
    pub fn put(&mut self, rank: Rank, until: u32, hash: InfoHash) {
        match until {
            0 => self.ready.insert(rank, hash),
            _ => self.resting.insert((until, rank), hash),
        };
    }

    pub fn take(&mut self, rank: Rank, until: u32) {
        match until {
            0 => self.ready.remove(&rank),
            _ => self.resting.remove(&(until, rank)),
        };
    }

    /// One that rested long enough.
    pub fn wakes(&mut self, now: Duration) -> Option<(Rank, InfoHash)> {
        let first = self.resting.first_entry()?;
        if Duration::from_millis(100) * first.key().0 > now {
            return None;
        }
        let ((_, rank), hash) = first.remove_entry();
        self.ready.insert(rank, hash);
        Some((rank, hash))
    }

    pub fn first(&self) -> Option<(Rank, InfoHash)> {
        self.ready.first_key_value().map(|(r, h)| (*r, *h))
    }

    /// Who goes when there is no room. Those that rest are few and among the best, so they come after all others.
    pub fn last(&self) -> Option<(Rank, InfoHash)> {
        let ready = self.ready.last_key_value().map(|(r, h)| (*r, *h));
        ready.or_else(|| {
            let resting = self.resting.iter().map(|((_, r), h)| (*r, *h));
            resting.max_by_key(|(r, _)| *r)
        })
    }

    /// When the next one has rested.
    pub fn next(&self) -> Option<Duration> {
        let ((until, _), _) = self.resting.first_key_value()?;
        Some(Duration::from_millis(100) * *until)
    }

    pub fn len(&self) -> usize {
        self.ready.len() + self.resting.len()
    }
}

#[cfg(test)]
mod tests;
