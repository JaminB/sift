//! Which peer may be connected to, and when (SPEC 8.4). The number of connections is the owner's budget. The rest
//! protects others: it is constant, and lies behind the same scan as [`courtesy`](crate::courtesy), which says why a
//! limit goes by the address without its port and what a place is.
//!
//! DHT nodes say where the peers are, so a hostile one can aim Sift at anybody: at a web server, under a thousand hashes
//! and every port. An address gets one connection at a time, four failed ones in ten minutes and four that bring nothing a
//! minute. A network gets 8 at a time, and 8 a second where all are refused at once: more would look like a scan.

use crate::{
    budget::{Budgets, lock},
    courtesy::{Place, Table, ip, net, place},
    keyed::{Key, Keyed},
    window::Window,
};
use sift_wire::{addr::Contact, id::InfoHash};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

/// After a connection that did not come about, whether it was refused, took too long or was given up first.
const REST: Duration = Duration::from_secs(600);
/// After one that did come about and brought nothing, or that Sift gave up then. Other torrents may still be had there.
const SHORT_REST: Duration = Duration::from_secs(60);
/// After every connection, for the whole address and for its place among those of the network: the end of one takes a while to arrive, and a peer that sees the next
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
    /// Networks with a connection that ended, and when its place is free. The first is free first.
    leaving: VecDeque<(Duration, u32)>,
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
    /// There is one to this address, or there are enough to its network, all of them open. Try again when one has ended.
    Busy,
    /// The budget is used up. Try again when one has ended.
    Full,
    /// No peer at all before then.
    Pace(Duration),
}

/// How a connection that came about ended. One that did not has no end to choose from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// With the info dict.
    Dict,
    /// Without: a failed handshake, or anything after it.
    NoDict,
    /// Sift ended it before it was decided: the way out was lost, there was no room for the dict, a shutdown.
    GivenUp,
}

struct Ended {
    to: Contact,
    hash: InfoHash,
    /// None if it never came about, or if nobody said.
    how: Option<End>,
}

impl Dials {
    /// `key` is new in every run, and nobody else knows it.
    pub fn new(b: &Budgets, key: Key) -> Self {
        Self {
            most: b.connections() as usize,
            // Twice as many as the best case of H12 needs
            recent: Window::new((2 * b.connections()).min(PER_SECOND)),
            open: HashSet::new(),
            nets: HashMap::new(),
            leaving: VecDeque::new(),
            resting: Table::new(RESTING),
            tried: Tried::new(key, TRIED_BITS, TRIED),
            ended: Arc::default(),
        }
    }

    /// Whether this peer may be connected to for this torrent. If so, it is counted, and the connection has to be opened
    /// at once: the slot is the permission for exactly one.
    pub fn dial(&mut self, to: Contact, hash: &InfoHash, now: Duration) -> Result<Slot, No> {
        self.take_in(now);
        if self.tried.has(to, hash) {
            return Err(No::Never);
        }
        let waits = [place(to), (ip(to), WHOLE)].map(|p| self.resting.wait(&p, now));
        if let Some(until) = waits.into_iter().flatten().max() {
            return Err(No::Rest(until));
        }
        let there = self.nets.get(&net(to)).copied().unwrap_or(0);
        if self.open.contains(&ip(to)) {
            return Err(No::Busy);
        }
        if there >= NET_OPEN {
            let free = self.leaving.iter().find(|(_, n)| *n == net(to));
            return Err(free.map_or(No::Busy, |(until, _)| No::Rest(*until)));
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
        Ok(Slot(Guard {
            ended: Some(Ended {
                to,
                hash: *hash,
                how: None,
            }),
            back: self.ended.clone(),
        }))
    }

    /// Takes in what has ended. A rest begins now, so it can only be longer than it has to be. [`dial`](Self::dial) does it
    /// too, but may not be called for a while.
    pub fn take_in(&mut self, now: Duration) {
        for Ended { to, hash, how } in std::mem::take(&mut *lock(&self.ended)) {
            self.open.remove(&ip(to));
            let pause = now.saturating_add(PAUSE);
            self.leaving.push_back((pause, net(to)));
            self.resting.keep((ip(to), WHOLE), pause, ());
            let rest = match how {
                Some(End::Dict) => continue,
                Some(End::NoDict | End::GivenUp) => SHORT_REST,
                None => REST,
            };
            self.resting.keep(place(to), now.saturating_add(rest), ());
            if how == Some(End::NoDict) {
                self.tried.add(to, &hash);
            }
        }
        while let Some((_, net)) = self.leaving.pop_front_if(|(until, _)| *until <= now) {
            if let Some(n) = self.nets.get_mut(&net) {
                *n -= 1;
                if *n == 0 {
                    self.nets.remove(&net);
                }
            }
        }
    }
}

/// The permission for one connection, while it is not there yet. When it is dropped, no connection came about: it was
/// refused, took too long, or was given up because the way out was lost. All of them rest alike.
#[must_use = "the connection counts as failed when this is dropped"]
pub struct Slot(Guard);

impl Slot {
    /// Call it when TCP has connected, and not before: only from here on can a connection end with a shorter rest.
    pub fn connected(self) -> Open {
        Open(self.0)
    }
}

/// The same for a connection that came about, to be kept as long as it lasts. If it is dropped without [`end`](Self::end)
/// it rests as if it had failed: who forgets to say it is on the careful side.
#[must_use = "the connection counts as failed when this is dropped"]
pub struct Open(Guard);

impl Open {
    /// Call it once the connection is closed.
    pub fn end(mut self, how: End) {
        if let Some(e) = &mut self.0.ended {
            e.how = Some(how);
        }
    }
}

struct Guard {
    ended: Option<Ended>,
    back: Arc<Mutex<Vec<Ended>>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        lock(&self.back).extend(self.ended.take());
    }
}

/// The places (see [`courtesy`](crate::courtesy)) that brought no dict, each with its torrent: two Bloom filters, of which the older one is emptied when
/// the newer has its million. So at least the last million failures are known, at 12 a second [EST] those of a day, and at
/// [`PER_SECOND`] those of an hour. After that a torrent is tried once a day at most (4.4), so this is how often a peer
/// that was forgotten can be bothered again.
///
/// By place and not by address: a stranger who names port 22 of a good peer's address must not bar that peer. An address with
/// every port gets four connections for one torrent.
///
/// Up to 1 in 200 others is taken for one in here and passed over. The hash has a key of its own in every run, so nobody
/// can aim at another.
struct Tried {
    keys: Keyed,
    new: Vec<u64>,
    old: Vec<u64>,
    /// How many are in the new one, and may be.
    count: usize,
    most: usize,
}

impl Tried {
    /// `bits` is a power of two.
    fn new(key: Key, bits: u64, most: usize) -> Self {
        let empty = vec![0; bits as usize / 64];
        Self {
            keys: Keyed::new(key),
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
        let h = self.keys.hash((place(to), hash));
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
