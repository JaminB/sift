//! The do-not-fetch set (SPEC 4.4): which torrents this install declined, as marks and without a reason.
//!
//! It is a row of Bloom filters over marks, `HMAC(install_key, info-hash)`. What can be asked is whether one hash, already
//! known, is in it. Nothing here touches a file: the keeper writes the bytes ([`Set`]), and the crawler gets a copy that
//! it can ask, and add to in its own memory ([`View`]).
//!
//! The file is read whole and not mapped into memory. A mapping needs unsafe code. Another program that shortens the
//! file, or a disk error, would then end the process at some later look-up; on Windows a mapped file cannot be replaced.
//! And look-ups go to random places, so nearly all of a mapping would end up in memory anyway.
//!
//! ```text
//! magic, 16 bytes | which key, 16 | generations, 1 | each: began, 8; slabs, 1; entries of each slab, 8
//! the slabs' bits | a seal over all of the above, 32 | 16,384 slots of 24: a shortened mark, 16; its check, 8
//! ```
//!
//! A new mark goes into the next empty slot. The slots are there from the start, so the file never changes its length: a
//! shorter one is damaged, whatever cut it. When the slots are full the file is written anew with all marks in the filters.
//!
//! Comparisons take no constant time. A stranger can neither choose a mark nor time a look-up, and whoever can change the
//! file can also delete it.

use sift_core::mark::{InstallKey, Mark, Sealing};
use std::{
    fmt,
    io::{self, Read, Seek, SeekFrom, Write},
};

const MAGIC: &[u8; 16] = b"sift deny.bin 1\n";
const WHICH_KEY: &str = "sift deny.bin: the key it was made with";
const WHOLE: &str = "sift deny.bin: all of it but the slots";
const ONE: &str = "sift deny.bin: one mark in a slot";

/// A new generation begins after this long, in seconds.
pub const PERIOD: u64 = 90 * 86_400;
/// With one more the oldest goes, so a mark stays for 270 to 360 days.
pub const GENERATIONS: usize = 4;
/// The start of 2026. A clock that says less was never set, as on a board without a battery.
const CLOCK_IS_SET: u64 = 1_767_225_600;

/// Bits looked at per entry. With 16 bits of room for each, a full slab is wrong for 0.05% of other hashes.
const PROBES: u64 = 11;
const FIRST_SLAB: usize = 2 << 20;
/// Slabs of one generation, each twice as large as the one before. That is room for 7.3 million entries in 14 MiB, so four
/// generations take 56 MiB, twice: once in each process (SPEC 8.4).
const SLABS: usize = 3;
/// The longest a set can be, as a file or on the way to the crawler.
pub const MAX_BYTES: usize = 64 << 20;

const SLOT: usize = 24;
static EMPTY: [u8; SLOTS * SLOT] = [0; SLOTS * SLOT];
/// Marks added before the file is written anew.
pub const SLOTS: usize = 16_384;
/// Marks written at once, and so the most of one `append` that a crash can leave in doubt.
pub const BATCH: usize = 256;

/// The part of a mark that is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry([u8; 16]);

impl From<&Mark> for Entry {
    fn from(mark: &Mark) -> Self {
        let mut short = [0; 16];
        short.copy_from_slice(&mark.bytes()[..16]);
        Self(short)
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Entry")
    }
}

impl Entry {
    /// Its bits in a filter of this many bytes, a power of two. Two numbers give all of them (Kirsch and Mitzenmacher).
    fn bits(self, bytes: usize) -> impl Iterator<Item = (usize, u8)> {
        let both = u128::from_le_bytes(self.0);
        let (start, step) = (both as u64, (both >> 64) as u64 | 1);
        let mask = bytes as u64 * 8 - 1;
        (0..PROBES).map(move |n| {
            let bit = start.wrapping_add(step.wrapping_mul(n)) & mask;
            ((bit >> 3) as usize, 1 << (bit & 7))
        })
    }
}

struct Slab {
    entries: u64,
    bits: Vec<u8>,
}

impl Slab {
    fn bytes(nth: usize) -> usize {
        FIRST_SLAB << nth
    }

    fn holds(&self, e: Entry) -> bool {
        e.bits(self.bits.len())
            .all(|(at, bit)| self.bits[at] & bit != 0)
    }

    fn full(&self) -> bool {
        self.entries >= self.bits.len() as u64 / 2
    }
}

struct Generation {
    /// Seconds since 1970.
    began: u64,
    slabs: Vec<Slab>,
}

impl Generation {
    fn new(began: u64) -> Self {
        Self {
            began,
            slabs: Vec::new(),
        }
    }

    fn holds(&self, e: Entry) -> bool {
        // The newest slab is the largest
        self.slabs.iter().rev().any(|s| s.holds(e))
    }

    fn full(&self) -> bool {
        self.slabs.len() == SLABS && self.slabs.last().is_some_and(Slab::full)
    }

    fn insert(&mut self, e: Entry) {
        let n = self.slabs.len();
        // When it is full more go in than it was made for. That bars more good torrents and forgets no mark.
        if n < SLABS && self.slabs.last().is_none_or(Slab::full) {
            self.slabs.push(Slab {
                entries: 0,
                bits: vec![0; Slab::bytes(n)],
            });
        }
        if let Some(slab) = self.slabs.last_mut() {
            slab.entries = slab.entries.saturating_add(1);
            for (at, bit) in e.bits(slab.bits.len()) {
                slab.bits[at] |= bit;
            }
        }
    }
}

/// The whole set. Never empty of generations: the last is the one that grows.
pub struct Set {
    generations: Vec<Generation>,
}

impl fmt::Debug for Set {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Set")
    }
}

/// Why bytes are no set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    Damaged,
    /// Made with another `install.key`. No mark in it would ever be found.
    OtherKey,
}

/// A set as it was read.
#[derive(Debug)]
pub struct Found {
    pub set: Set,
    pub slots: Slots,
    /// The last write was cut off. The slots can take no more, so the file has to be written anew.
    pub torn: bool,
}

impl Set {
    /// `now` is in seconds since 1970, here and below.
    pub fn new(now: u64) -> Self {
        Self {
            generations: vec![Generation::new(now.max(CLOCK_IS_SET))],
        }
    }

    pub fn holds(&self, e: Entry) -> bool {
        self.generations.iter().rev().any(|g| g.holds(e))
    }

    /// Adds to the newest generation. `false` when that one says it has it. That an older one has it is not enough, since
    /// it goes sooner.
    pub fn insert(&mut self, e: Entry) -> bool {
        let Some(newest) = self.generations.last_mut().filter(|g| !g.holds(e)) else {
            return false;
        };
        newest.insert(e);
        true
    }

    /// Whether the newest generation has all it was made for. Every further mark makes it wrong more often, so past this
    /// only marks go in that must not be lost.
    pub fn full(&self) -> bool {
        self.generations.last().is_some_and(Generation::full)
    }

    /// Begins a new generation when it is time, and says so.
    ///
    /// Only ever one, however far the clock went: a clock set wrong must not empty the set. So a Sift that was off for
    /// long remembers for longer.
    pub fn age(&mut self, now: u64) -> bool {
        let Some(newest) = self.generations.last_mut().filter(|_| now >= CLOCK_IS_SET) else {
            return false;
        };
        // The clock was ahead when this one began. Left so, it might not end for years.
        newest.began = newest.began.min(now);
        if now - newest.began < PERIOD {
            return false;
        }
        self.generations.push(Generation::new(now));
        if self.generations.len() > GENERATIONS {
            self.generations.remove(0);
        }
        true
    }

    /// All of it in pieces of at most 8 MiB, none of them a copy, so that it can be sent without a second one in memory.
    pub fn pieces(&self, key: &InstallKey) -> Pieces<'_> {
        let mut head = MAGIC.to_vec();
        head.extend(which(key));
        head.push(self.generations.len() as u8);
        for g in &self.generations {
            head.extend(g.began.to_le_bytes());
            head.push(g.slabs.len() as u8);
            head.extend(g.slabs.iter().flat_map(|s| s.entries.to_le_bytes()));
        }
        let slabs: Vec<_> = self
            .generations
            .iter()
            .flat_map(|g| &g.slabs)
            .map(|s| &s.bits[..])
            .collect();
        let mut sealing = key.sealing(WHOLE);
        sealing.add(&head);
        slabs.iter().for_each(|s| sealing.add(s));
        Pieces {
            head,
            slabs,
            seal: sealing.done(),
        }
    }

    /// Writes all of it, with empty slots.
    pub fn write(&self, key: &InstallKey, out: &mut impl Write) -> io::Result<Slots> {
        let pieces = self.pieces(key);
        for piece in pieces.iter() {
            out.write_all(piece)?;
        }
        Ok(Slots {
            at: (pieces.bytes() - EMPTY.len()) as u64,
            seal: pieces.seal,
            used: 0,
        })
    }

    /// Reads what `write` wrote and the slots filled since, up to the end. A reader that fails counts as one that ends too
    /// soon. Never more than a set and its slots are held, however much comes.
    pub fn read(bytes: impl Read, key: &InstallKey) -> Result<Found, Bad> {
        let mut rest = Sealed {
            bytes,
            sealing: key.sealing(WHOLE),
            at: 0,
        };
        if rest.array()? != *MAGIC {
            return Err(Bad::Damaged);
        }
        if rest.array()? != which(key) {
            return Err(Bad::OtherKey);
        }
        let mut generations = Vec::new();
        for _ in 0..rest.number(1, GENERATIONS)? {
            let mut g = Generation::new(u64::from_le_bytes(rest.array()?));
            for _ in 0..rest.number(0, SLABS)? {
                g.slabs.push(Slab {
                    entries: u64::from_le_bytes(rest.array()?),
                    bits: Vec::new(),
                });
            }
            generations.push(g);
        }
        for g in &mut generations {
            for (nth, slab) in g.slabs.iter_mut().enumerate() {
                slab.bits = rest.take(Slab::bytes(nth))?;
            }
        }
        let Sealed { bytes, sealing, at } = rest;
        let mut end = Vec::new();
        let most = 32 + EMPTY.len();
        let read = bytes.take(most as u64 + 1).read_to_end(&mut end);
        let (seal, filled) = end.split_first_chunk::<32>().ok_or(Bad::Damaged)?;
        if read.is_err() || end.len() != most || *seal != sealing.done() {
            return Err(Bad::Damaged);
        }
        let mut slots = Slots {
            at: at + 32,
            seal: *seal,
            used: 0,
        };
        let (found, torn) = slots.read(key, filled)?;
        let mut set = Self { generations };
        for e in found {
            set.insert(e);
        }
        Ok(Found { set, slots, torn })
    }
}

/// A set on its way out.
pub struct Pieces<'a> {
    head: Vec<u8>,
    slabs: Vec<&'a [u8]>,
    seal: [u8; 32],
}

impl Pieces<'_> {
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let slabs = self.slabs.iter().copied();
        let end = [&self.seal[..], &EMPTY[..]];
        [&self.head[..]].into_iter().chain(slabs).chain(end)
    }

    /// All of them together.
    pub fn bytes(&self) -> usize {
        self.iter().map(<[u8]>::len).sum()
    }
}

impl fmt::Debug for Pieces<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pieces")
    }
}

fn which(key: &InstallKey) -> [u8; 16] {
    let mut short = [0; 16];
    short.copy_from_slice(&key.seal(WHICH_KEY, &[])[..16]);
    short
}

/// Bytes that are sealed as they are read.
struct Sealed<R> {
    bytes: R,
    sealing: Sealing,
    at: u64,
}

impl<R: Read> Sealed<R> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Bad> {
        self.bytes.read_exact(out).map_err(|_| Bad::Damaged)?;
        self.sealing.add(out);
        self.at += out.len() as u64;
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<Vec<u8>, Bad> {
        let mut out = vec![0; n];
        self.fill(&mut out)?;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Bad> {
        let mut out = [0; N];
        self.fill(&mut out)?;
        Ok(out)
    }

    fn number(&mut self, min: usize, max: usize) -> Result<usize, Bad> {
        let [n] = self.array()?;
        let n = usize::from(n);
        (min..=max).contains(&n).then_some(n).ok_or(Bad::Damaged)
    }
}

/// The room for new marks at the end of one file.
pub struct Slots {
    /// Where the first begins.
    at: u64,
    seal: [u8; 32],
    used: usize,
}

impl fmt::Debug for Slots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Slots")
    }
}

impl Slots {
    pub fn room(&self) -> usize {
        SLOTS - self.used
    }

    /// Whether the file is still the one these slots belong to. Another program may have put an older one in its place.
    pub fn belong_to(&self, file: &mut (impl Read + Seek)) -> io::Result<bool> {
        if file.seek(SeekFrom::End(0))? != self.at + (SLOTS * SLOT) as u64 {
            return Ok(false);
        }
        let mut seal = [0; 32];
        file.seek(SeekFrom::Start(self.at - 32))?;
        file.read_exact(&mut seal)?;
        Ok(seal == self.seal)
    }

    /// Fills the next slots. `sync` runs after every [`BATCH`] of them and has to make them durable: reading relies on it
    /// to tell a write that was cut off from damage. After an error the file has to be written anew.
    pub fn append<F: Write + Seek>(
        &mut self,
        key: &InstallKey,
        entries: &[Entry],
        file: &mut F,
        sync: impl Fn(&F) -> io::Result<()>,
    ) -> io::Result<()> {
        if entries.len() > self.room() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        for batch in entries.chunks(BATCH) {
            let mut bytes = Vec::with_capacity(batch.len() * SLOT);
            for (nth, e) in (self.used..).zip(batch) {
                bytes.extend(e.0);
                bytes.extend(self.check(key, nth, &e.0));
            }
            file.seek(SeekFrom::Start(self.at + (self.used * SLOT) as u64))?;
            file.write_all(&bytes)?;
            sync(file)?;
            self.used += batch.len();
        }
        Ok(())
    }

    /// Bound to the file and the place, so that a slot copied from elsewhere does not pass.
    fn check(&self, key: &InstallKey, nth: usize, entry: &[u8]) -> [u8; 8] {
        let nth = (nth as u64).to_le_bytes();
        let mut short = [0; 8];
        short.copy_from_slice(&key.seal(ONE, &[&self.seal, &nth, entry])[..8]);
        short
    }

    /// The entries, and whether some of the last batch are missing. Every batch but the last was durable before the next
    /// began, so a gap further back is damage.
    fn read(&mut self, key: &InstallKey, bytes: &[u8]) -> Result<(Vec<Entry>, bool), Bad> {
        let (slots, _) = bytes.as_chunks::<SLOT>();
        self.used = slots
            .iter()
            .rposition(|s| *s != [0; SLOT])
            .map_or(0, |last| last + 1);
        let mut found = Vec::new();
        let mut torn = false;
        for (nth, slot) in slots[..self.used].iter().enumerate() {
            let (entry, check) = slot.split_at(16);
            if self.check(key, nth, entry) == check {
                let mut e = [0; 16];
                e.copy_from_slice(entry);
                found.push(Entry(e));
            } else if self.used - nth <= BATCH {
                torn = true;
            } else {
                return Err(Bad::Damaged);
            }
        }
        Ok((found, torn))
    }
}

/// SPEC 8.5: the most packets and the most connects a resolved torrent should cost, and the 2 s a connect may take.
const PACKETS_EACH: u64 = 40;
const CONNECT_SECONDS_EACH: u64 = 10 * 2;

/// The most new marks the keeper takes from the crawler in an hour: as many as there would be torrents if the budget were
/// used up at the targets of SPEC 8.5, with every single one refused.
///
/// A crawler that was taken over could otherwise fill the set until it bars most good torrents.
pub fn marks_an_hour(queries_a_second: u32, connections: u32) -> u32 {
    let by_packets = u64::from(queries_a_second) * 3600 / PACKETS_EACH;
    let by_connects = u64::from(connections) * 3600 / CONNECT_SECONDS_EACH;
    by_packets.min(by_connects).try_into().unwrap_or(u32::MAX)
}

/// Counts the marks of one hour.
#[derive(Debug)]
pub struct Hourly {
    most: u32,
    began: u64,
    taken: u32,
}

impl Hourly {
    pub fn new(most: u32) -> Self {
        Self {
            most,
            began: 0,
            taken: 0,
        }
    }

    /// Whether another hour has begun. A clock that was set back begins one too.
    pub fn turn(&mut self, now: u64) -> bool {
        let new = now < self.began || now - self.began >= 3600;
        if new {
            (self.began, self.taken) = (now, 0);
        }
        new
    }

    /// Takes one more, if there is one left.
    pub fn take(&mut self) -> bool {
        let left = self.taken < self.most;
        self.taken += u32::from(left);
        left
    }
}

/// The crawler's copy. It has no way to a file or back to bytes.
///
/// It is built from bytes, which may come from the file or piece by piece through the pipe. After that new marks reach it
/// from two sides: the crawler's own refusals ([`refused`](View::refused)), and those that only the keeper knows of, a
/// report, an operator's list or a new rule set ([`learn`](View::learn)). For these the keeper has to send the mark, a
/// message that is still to be added. The crawler never looks at the file again. It does not hear of a generation that
/// ended, so until its next start it only bars more than it has to.
#[derive(Debug)]
pub struct View(Set);

impl View {
    pub fn read(bytes: impl Read, key: &InstallKey) -> Result<Self, Bad> {
        Ok(Self(Set::read(bytes, key)?.set))
    }

    /// Whether this torrent must not be fetched. Wrong for at most about one good torrent in 200.
    pub fn holds(&self, mark: &Mark) -> bool {
        self.0.holds(mark.into())
    }

    /// Adds a torrent the filter just refused. Not when the set is full: it is then fetched, and refused, once more.
    pub fn refused(&mut self, mark: &Mark) {
        if !self.0.full() {
            self.0.insert(mark.into());
        }
    }

    /// Adds a mark the keeper sent, full or not. The filter may not know why that torrent has to stay out.
    pub fn learn(&mut self, mark: &Mark) {
        self.0.insert(mark.into());
    }
}

#[cfg(test)]
mod tests;
