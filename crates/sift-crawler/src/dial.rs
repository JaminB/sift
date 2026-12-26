//! Which peer may be connected to, and when (SPEC 8.4). The number of connections is the owner's budget. The rest
//! protects others: it is constant, and lies behind the same scan as [`courtesy`](crate::courtesy), which says why a
//! limit goes by the address without its port and what a place is.
//!
//! DHT nodes say where the peers are, so a hostile one can aim Sift at anybody: at a web server, under a thousand hashes
//! and every port. It gets one connection at a time, four failed ones in ten minutes and four failed handshakes a minute.

use crate::{
    budget::{Budgets, lock},
    courtesy::{Place, Table, ip, net, place},
    window::Window,
};
use sift_wire::{addr::Contact, id::InfoHash};
use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    sync::{Arc, Mutex},
    time::Duration,
};

/// After a connection that did not come about.
const REST: Duration = Duration::from_secs(600);
/// After one that did and brought nothing, or that Sift gave up. Other torrents may still be had there.
const SHORT_REST: Duration = Duration::from_secs(60);
/// After every connection, for the whole address: the end of one takes a while to arrive, and a peer that sees the next
/// one first has two.
const PAUSE: Duration = Duration::from_secs(1);
/// Stands for all places of an address.
const WHOLE: u8 = u8::MAX;
/// Connections to one /24 at once.
const NET_OPEN: u8 = 8;
/// New connections a second, whatever the budget. Routers have to remember each for minutes, and with this many
/// [`RESTING`] never fills up.
const PER_SECOND: u32 = 300;
/// Addresses at rest: more than 300 a second over ten minutes.
const RESTING: usize = 200_000;

/// Failures that one of the two filters of [`Tried`] takes, and its size: 16 bits each.
const TRIED: usize = 1_000_000;
const TRIED_BITS: u64 = 1 << 24;

/// The connections of the crawler. Every time is the time since it started, from a clock that never goes back.
pub struct Dials {
    most: usize,
    recent: Window,
    open: HashSet<u32>,
    nets: HashMap<u32, u8>,
    resting: Table<Place>,
    tried: Tried,
    /// Ended, and not yet looked at.
    ended: Arc<Mutex<Vec<Ended>>>,
}

/// Why there may be no connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum No {
    /// This peer had its chance at this torrent.
    Never,
    /// This address, or its network, has to be left alone until then.
    Rest(Duration),
    /// There is one to this address, or there are enough to its network. Try again when one has ended.
    Busy,
    /// The budget is used up. Try again when one has ended.
    Full,
    /// No peer at all before then.
    Pace(Duration),
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// With the info dict.
    Dict,
    /// It came about and brought no dict: a failed handshake, or anything after it.
    NoDict,
    /// It never came about.
    NoConnection,
    /// Sift ended it before it was decided: another peer was faster (H5), the way out was lost, a shutdown.
    GivenUp,
}

struct Ended {
    to: Contact,
    hash: InfoHash,
    how: End,
}

impl Dials {
    pub fn new(b: &Budgets) -> Self {
        Self {
            most: b.connections() as usize,
            // Twice as many as the best case of H12 needs
            recent: Window::new((2 * b.connections()).min(PER_SECOND)),
            open: HashSet::new(),
            nets: HashMap::new(),
            resting: Table::new(RESTING),
            tried: Tried::new(TRIED_BITS, TRIED),
            ended: Arc::default(),
        }
    }

    /// Whether this peer may be connected to for this torrent. If so, it is counted, and the connection has to be opened
    /// at once: the slot is the permission for exactly one.
    pub fn dial(&mut self, to: Contact, hash: &InfoHash, now: Duration) -> Result<Slot, No> {
        self.settle(now);
        if self.tried.has(to, hash) {
            return Err(No::Never);
        }
        let waits = [place(to), (ip(to), WHOLE)].map(|p| self.resting.wait(&p, now));
        if let Some(until) = waits.into_iter().flatten().max() {
            return Err(No::Rest(until));
        }
        let there = self.nets.get(&net(to)).copied().unwrap_or(0);
        if self.open.contains(&ip(to)) || there >= NET_OPEN {
            return Err(No::Busy);
        }
        if self.open.len() >= self.most {
            return Err(No::Full);
        }
        if let Some(until) = self.recent.full(now) {
            return Err(No::Pace(until));
        }
        self.recent.add(now);
        self.open.insert(ip(to));
        self.nets.insert(net(to), there + 1);
        Ok(Slot {
            ended: Some(Ended {
                to,
                hash: *hash,
                // What it is when nobody says: the one with the longest rest
                how: End::NoConnection,
            }),
            back: self.ended.clone(),
        })
    }

    /// Takes in what has ended. A rest begins now, so it can only be longer than it has to be.
    fn settle(&mut self, now: Duration) {
        for Ended { to, hash, how } in std::mem::take(&mut *lock(&self.ended)) {
            self.open.remove(&ip(to));
            if let Some(n) = self.nets.get_mut(&net(to)) {
                *n -= 1;
                if *n == 0 {
                    self.nets.remove(&net(to));
                }
            }
            self.resting
                .keep((ip(to), WHOLE), now.saturating_add(PAUSE));
            let rest = match how {
                End::Dict => continue,
                End::NoConnection => REST,
                End::NoDict | End::GivenUp => SHORT_REST,
            };
            self.resting.keep(place(to), now.saturating_add(rest));
            if how == End::NoDict {
                self.tried.add(to, &hash);
            }
        }
    }
}

/// The permission for one connection, to be kept as long as it lasts. When it is dropped the connection counts as ended,
/// and as never come about if [`end`](Self::end) was not called: who forgets to say it is on the careful side.
#[must_use = "the connection counts as failed when this is dropped"]
pub struct Slot {
    ended: Option<Ended>,
    back: Arc<Mutex<Vec<Ended>>>,
}

impl Slot {
    /// Call it once the connection is closed.
    pub fn end(mut self, how: End) {
        if let Some(e) = &mut self.ended {
            e.how = how;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.back).extend(self.ended.take());
    }
}

/// The addresses that brought no dict, each with its torrent: two Bloom filters, of which the older one is emptied when
/// the newer has its million. So at least the last million failures are known, at 12 a second [EST] those of a day, and at
/// [`PER_SECOND`] those of an hour. After that a torrent is tried once a day at most (4.4), so this is how often a peer
/// that was forgotten can be bothered again.
///
/// Up to 1 in 200 others is taken for one in here and passed over. The hash has a key of its own in every run, so nobody
/// can aim at another.
struct Tried {
    keys: RandomState,
    new: Vec<u64>,
    old: Vec<u64>,
    /// How many are in the new one, and may be.
    count: usize,
    most: usize,
}

impl Tried {
    /// `bits` is a power of two.
    fn new(bits: u64, most: usize) -> Self {
        let empty = vec![0; bits as usize / 64];
        Self {
            keys: RandomState::new(),
            new: empty.clone(),
            old: empty,
            count: 0,
            most,
        }
    }

    fn has(&self, to: Contact, hash: &InfoHash) -> bool {
        let bits = self.bits(to, hash);
        let all_in = |f: &[u64]| bits.iter().all(|(n, bit)| f[*n] & bit != 0);
        all_in(&self.new) || all_in(&self.old)
    }

    fn add(&mut self, to: Contact, hash: &InfoHash) {
        if self.count == self.most {
            std::mem::swap(&mut self.new, &mut self.old);
            self.new.fill(0);
            self.count = 0;
        }
        for (n, bit) in self.bits(to, hash) {
            self.new[n] |= bit;
        }
        self.count += 1;
    }

    fn bits(&self, to: Contact, hash: &InfoHash) -> [(usize, u64); 4] {
        let h = self.keys.hash_one((ip(to), hash));
        let (start, step) = (h >> 32, h | 1);
        std::array::from_fn(|n| {
            let bit =
                start.wrapping_add(step.wrapping_mul(n as u64)) % (self.new.len() as u64 * 64);
            ((bit / 64) as usize, 1 << (bit % 64))
        })
    }
}

#[cfg(test)]
mod tests;
