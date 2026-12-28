//! What the plates are drawn from (SPEC 10.2): counts of nodes, taken from answers that the crawl gets anyway. Nothing here asks
//! a node anything or draws from the randomness of the crawl, so that the same crawl sends the same bytes with it and
//! without it.
//!
//! **No node is kept.** To count one once a day, or once an hour, its address goes with a key into a [`Sieve`] of bits, from
//! which nobody can read it back. The key is made for each run and nobody is told. A sieve takes some new nodes for old ones,
//! the more the fuller it is, so every count is "at least".
//!
//! **What a liar can do.** An address has four places, as with the courtesy limits, however many ports and ids it shows. Of
//! what a node names, only its first answer in an hour counts, 16 nodes at most, and those have sieves of their own: whoever
//! invents nodes fills the count of the named ones and no other.
//!
//! **Beside no torrent** (SPEC 10.1). The samples of an answer are looked at for one number, how far the first of them lies from
//! the node. No hash is kept, and nothing says that a node had one.

use crate::{
    courtesy::{ip, place},
    keyed::{Key, Keyed},
};
use sift_core::{
    identity::Lies,
    shape::{self, Snapshot, Table, Tally, client, load},
};
use sift_wire::{addr::Contact, id::NodeId, krpc::Response};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

/// Bits of the sieves, as powers of two. A day's nodes that answered are in 4 MiB, each twice when it gave samples too: with 2
/// million of them one new node in 22 is taken for an old one at the end of the day. Those that were named are in 8 MiB: with 10
/// million it is one in 20.
const TODAY: u32 = 25;
const NAMED_TODAY: u32 = 26;
/// 1 MiB each for an hour.
const THIS_HOUR: u32 = 23;

/// Which places were met: two bits for each.
struct Sieve {
    words: Vec<u64>,
    bits: u32,
}

impl Sieve {
    fn new(bits: u32) -> Self {
        Self {
            words: vec![0; 1 << (bits - 6)],
            bits,
        }
    }

    /// Whether it is new, as far as that can be told.
    fn add(&mut self, hash: u64) -> bool {
        let mut new = false;
        // The upper bits of either half, which are apart for every size there is
        for half in [hash, hash.rotate_left(32)] {
            let at = half >> (64 - self.bits);
            let (word, bit) = (&mut self.words[(at >> 6) as usize], 1 << (at & 63));
            new |= *word & bit == 0;
            *word |= bit;
        }
        new
    }

    fn holds(&self, hash: u64) -> bool {
        [hash, hash.rotate_left(32)].into_iter().all(|half| {
            let at = half >> (64 - self.bits);
            self.words[(at >> 6) as usize] & 1 << (at & 63) != 0
        })
    }

    fn clear(&mut self) {
        self.words.fill(0);
    }
}

/// A node as a mark on the screen: too little to find it by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Dot {
    /// The first 24 bits of the id it gave, or another node gave for it.
    pub id: [u8; 3],
    /// How many hashes it says it holds, as [`load`] has it.
    pub load: u8,
    /// Its /16.
    pub block: u16,
    /// Otherwise it was only named, and had not answered.
    pub answered: bool,
}

// No room for an address or an id
const _: () = assert!(size_of::<Dot>() <= 8);

impl fmt::Debug for Dot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dot")
    }
}

impl Dot {
    fn new(id: &NodeId, at: Contact, load: u8, answered: bool) -> Self {
        let [a, b, c, ..] = id.0;
        Self {
            id: [a, b, c],
            load,
            block: (ip(at) >> 16) as u16,
            answered,
        }
    }
}

const MINUTES: usize = 60;
/// Of a minute, and of either kind.
const DOTS: usize = 500;
/// The most there are at one time.
pub const MOST_DOTS: usize = MINUTES * 2 * DOTS;
const _: () = assert!(MOST_DOTS == 60_000);

/// A random part of the nodes of one minute.
#[derive(Clone, Default)]
struct Minute {
    /// Which minute of the run.
    at: u64,
    /// Those that answered and those that were named, and of how many they were drawn.
    dots: [(Vec<Dot>, u64); 2],
}

/// The nodes of the last hour, drawn by chance, in memory only.
struct Dots(Vec<Minute>);

impl Dots {
    /// `random` decides whether it is one of those that are kept, and in whose place.
    fn add(&mut self, dot: Dot, now: Duration, random: u64) {
        let at = now.as_secs() / 60;
        let minute = &mut self.0[(at % MINUTES as u64) as usize];
        if minute.at != at {
            *minute = Minute {
                at,
                ..Minute::default()
            };
        }
        let (dots, of) = &mut minute.dots[usize::from(!dot.answered)];
        *of += 1;
        if dots.len() < DOTS {
            dots.push(dot);
        } else if let Some(place) = dots.get_mut((random % *of) as usize) {
            *place = dot;
        }
    }

    fn all(&self, now: Duration) -> impl Iterator<Item = Dot> + '_ {
        let now = now.as_secs() / 60;
        let recent = move |m: &&Minute| m.at <= now && now - m.at < MINUTES as u64;
        let minutes = self.0.iter().filter(recent);
        minutes.flat_map(|m| m.dots.iter().flat_map(|(dots, _)| dots.iter().copied()))
    }
}

/// What a keyed hash is made for, so that the same place falls elsewhere for each.
#[derive(Hash)]
enum For {
    Node,
    Samples,
    Dot(u64),
}

pub struct Counts {
    keyed: Keyed,
    /// Of the day's clock, since 1970.
    hour: u64,
    tally: Tally,
    /// Whether anything was counted since the day began.
    any: bool,
    today: Sieve,
    named_today: Sieve,
    this_hour: Sieve,
    named_this_hour: Sieve,
    dots: Dots,
    drawn: u64,
}

impl fmt::Debug for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Counts")
    }
}

impl Counts {
    /// `wall` is what the day's clock says, since 1970.
    pub fn new(key: Key, wall: Duration) -> Self {
        Self {
            keyed: Keyed::new(key),
            hour: wall.as_secs() / HOUR,
            tally: Tally::default(),
            any: false,
            today: Sieve::new(TODAY),
            named_today: Sieve::new(NAMED_TODAY),
            this_hour: Sieve::new(THIS_HOUR),
            named_this_hour: Sieve::new(THIS_HOUR),
            dots: Dots(vec![Minute::default(); MINUTES]),
            drawn: 0,
        }
    }

    /// `from` answered a question of ours.
    pub fn heard(&mut self, from: Contact, answer: &Response, now: Duration) {
        self.any = true;
        let node = self.keyed.hash((For::Node, place(from)));
        let samples = answer.samples.as_ref();
        if self.today.add(node) {
            self.tally.add(Table::Answered, prefix(&answer.id));
            self.tally.add(Table::Blocks, (ip(from) >> 16) as usize);
            self.tally.add(Table::Clients, client(answer.client));
        }
        if let Some(samples) = samples
            && self.today.add(self.keyed.hash((For::Samples, place(from))))
        {
            let class = load(samples.total);
            self.tally.add(Table::Loads, class.into());
            if let Some(first) = samples.hashes.first() {
                self.tally.add(Table::Reach, shared(&answer.id.0, &first.0));
            }
        }
        // The rest once an hour
        if !self.this_hour.add(node) {
            return;
        }
        let block = (ip(from) >> 20) as usize;
        let hour = (self.hour % 24) as usize;
        self.tally.add(Table::Hours, block * 24 + hour);
        let class = samples.map_or(0, |s| load(s.total));
        self.dot(Dot::new(&answer.id, from, class, true), now);
        for named in &answer.nodes {
            let node = self.keyed.hash((For::Node, place(named.contact)));
            if self.today.holds(node) {
                continue;
            }
            if self.named_today.add(node) {
                self.tally.add(Table::Named, prefix(&named.id));
            }
            if self.named_this_hour.add(node) {
                self.dot(Dot::new(&named.id, named.contact, 0, false), now);
            }
        }
    }

    fn dot(&mut self, dot: Dot, now: Duration) {
        self.drawn += 1;
        let random = self.keyed.hash(For::Dot(self.drawn));
        self.dots.add(dot, now, random);
    }

    /// What the day's clock says now: before each answer is counted, and once a minute. When a day has ended, gives what was counted in it.
    pub fn clock(&mut self, wall: Duration) -> Option<Snapshot> {
        let hour = wall.as_secs() / HOUR;
        let another_day = hour / 24 != self.hour / 24;
        // Put back within the day, it counts on in the hour it was in: the nodes of an earlier one are no longer known
        if !another_day && hour <= self.hour {
            return None;
        }
        let ended = another_day.then(|| {
            let ended = self.snapshot();
            self.tally = Tally::default();
            self.any = false;
            self.today.clear();
            self.named_today.clear();
            ended
        });
        self.hour = hour;
        self.this_hour.clear();
        self.named_this_hour.clear();
        ended.flatten()
    }

    /// The day so far. None when nobody has answered in it.
    pub fn snapshot(&self) -> Option<Snapshot> {
        let day = u32::try_from(self.hour / 24).unwrap_or(u32::MAX);
        self.any.then(|| self.tally.snapshot(day))
    }

    /// The nodes of the last hour, for the marks on a screen: 60,000 at most.
    pub fn dots(&self, now: Duration) -> Vec<Dot> {
        self.dots.all(now).collect()
    }
}

const _: () = assert!(DAY / HOUR == 24);

/// The first 16 bits of an id.
fn prefix(id: &NodeId) -> usize {
    usize::from(u16::from_be_bytes([id.0[0], id.0[1]]))
}

/// How many of the first bits are the same, up to 32.
fn shared(a: &[u8; 20], b: &[u8; 20]) -> usize {
    let first = |of: &[u8; 20]| u32::from_be_bytes([of[0], of[1], of[2], of[3]]);
    (first(a) ^ first(b)).leading_zeros() as usize
}

/// How the largest files of the torrents lie that passed the filter in this run. The one who reads them adds up, the crawl
/// tells of it.
#[derive(Clone, Default)]
pub struct Kinds(Arc<[AtomicU64; 4]>);

impl Kinds {
    /// Of a torrent that went to the keeper, and of no other.
    pub fn count(&self, lies: Option<Lies>) {
        let n = match lies {
            None => return,
            Some(Lies::Own) => 0,
            Some(Lies::ButTheEnd) => 1,
            Some(Lies::Inside) => 2,
            Some(Lies::Other) => 3,
        };
        self.0[n].fetch_add(1, Ordering::Relaxed);
    }

    /// Shares, if there was any.
    pub fn shares(&self) -> Option<shape::Kinds> {
        let counts = std::array::from_fn(|n| self.0[n].load(Ordering::Relaxed));
        shape::Kinds::of(counts)
    }
}

#[cfg(test)]
mod tests;
