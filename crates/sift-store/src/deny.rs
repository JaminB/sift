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
//! the slabs' bits | a seal over all of the above, 32 | how many slots were filled before the last write, 8; its check, 8
//! 65,536 slots of 24: a shortened mark, 16; its check, 8
//! ```
//!
//! A new mark goes into the next empty slot. The slots are there from the start, so the file never changes its length: a
//! shorter one is damaged, whatever cut it. When the slots are full the file is written anew with all marks in the filters.
//!
//! What is not noticed: an older copy of the file put back while Sift does not run, since everything in it was once true.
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
const COUNT: &str = "sift deny.bin: how many slots were filled";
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
/// Marks added before the file is written anew, all 56 MiB of it when the set is full.
pub const SLOTS: usize = 65_536;
/// Empty slots are written in pieces, so that the program does not carry all of them.
static EMPTY: [u8; SLOTS * SLOT / 64] = [0; SLOTS * SLOT / 64];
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
    /// The last write was cut off. Like `lost`, this means that the file has to be written anew.
    pub torn: bool,
    /// Marks that were durable once are not there any more.
    pub lost: bool,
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

    /// Begins a new generation when it is time, and says so. Only for a time that [`Clock::steady`] trusts.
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
        let seal = sealing.done();
        Pieces {
            head,
            slabs,
            seal,
            count: count(key, &seal, 0),
        }
    }

    /// Writes all of it, with empty slots.
    pub fn write(&self, key: &InstallKey, out: &mut impl Write) -> io::Result<Slots> {
        let pieces = self.pieces(key);
        for piece in pieces.iter() {
            out.write_all(piece)?;
        }
        Ok(Slots::new(
            (pieces.bytes() - SLOTS * SLOT) as u64,
            pieces.seal,
        ))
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
        let most = 32 + 16 + SLOTS * SLOT;
        let read = bytes.take(most as u64 + 1).read_to_end(&mut end);
        let (seal, filled) = end.split_first_chunk::<32>().ok_or(Bad::Damaged)?;
        if read.is_err() || end.len() != most || *seal != sealing.done() {
            return Err(Bad::Damaged);
        }
        let (counted, filled) = filled.split_at(16);
        let mut slots = Slots::new(at + 32 + 16, *seal);
        let (found, cut_off) = slots.read(key, filled)?;
        let mut n = [0; 8];
        n.copy_from_slice(&counted[..8]);
        let n = u64::from_le_bytes(n);
        // One whose check does not fit was being written when it was cut off
        let fits = count(key, seal, n) == *counted;
        let torn = cut_off || !fits;
        let lost = fits && (slots.used as u64) < n;
        let mut set = Self { generations };
        for e in found {
            set.insert(e);
        }
        Ok(Found {
            set,
            slots,
            torn,
            lost,
        })
    }
}

/// A set on its way out.
pub struct Pieces<'a> {
    head: Vec<u8>,
    slabs: Vec<&'a [u8]>,
    seal: [u8; 32],
    count: [u8; 16],
}

impl Pieces<'_> {
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let slabs = self.slabs.iter().copied();
        let end = [&self.seal[..], &self.count[..]];
        let slots = std::iter::repeat_n(&EMPTY[..], 64);
        [&self.head[..]]
            .into_iter()
            .chain(slabs)
            .chain(end)
            .chain(slots)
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

/// A number of slots and its check.
fn count(key: &InstallKey, seal: &[u8; 32], slots: u64) -> [u8; 16] {
    let slots = slots.to_le_bytes();
    let check = key.seal(COUNT, &[seal, &slots]);
    let mut out = [0; 16];
    out[..8].copy_from_slice(&slots);
    out[8..].copy_from_slice(&check[..8]);
    out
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
    /// The last one filled.
    last: [u8; SLOT],
}

impl fmt::Debug for Slots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Slots")
    }
}

impl Slots {
    fn new(at: u64, seal: [u8; 32]) -> Self {
        Self {
            at,
            seal,
            used: 0,
            last: [0; SLOT],
        }
    }

    pub fn room(&self) -> usize {
        SLOTS - self.used
    }

    /// Whether the file is still the one these slots belong to: the same seal, our last mark in its slot and nothing after
    /// it. Another program may have put an older copy in its place.
    pub fn belong_to(&self, file: &mut (impl Read + Seek)) -> io::Result<bool> {
        if file.seek(SeekFrom::End(0))? != self.at + (SLOTS * SLOT) as u64 {
            return Ok(false);
        }
        let mut seal = [0; 32];
        file.seek(SeekFrom::Start(self.at - 48))?;
        file.read_exact(&mut seal)?;
        let mut same = seal == self.seal;
        let last = self.used.checked_sub(1).map(|nth| (nth, self.last));
        let next = (self.used < SLOTS).then_some((self.used, [0; SLOT]));
        for (nth, ours) in last.into_iter().chain(next) {
            let mut slot = [0; SLOT];
            file.seek(SeekFrom::Start(self.place(nth)))?;
            file.read_exact(&mut slot)?;
            same &= slot == ours;
        }
        Ok(same)
    }

    fn place(&self, nth: usize) -> u64 {
        self.at + (nth * SLOT) as u64
    }

    /// Fills the next slots, and first writes down how many were durable before. `sync` runs after every [`BATCH`] of them and has to make them durable: reading relies on it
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
        if !entries.is_empty() {
            file.seek(SeekFrom::Start(self.at - 16))?;
            file.write_all(&count(key, &self.seal, self.used as u64))?;
        }
        for batch in entries.chunks(BATCH) {
            let mut bytes = Vec::with_capacity(batch.len() * SLOT);
            for (nth, e) in (self.used..).zip(batch) {
                bytes.extend(e.0);
                bytes.extend(self.check(key, nth, &e.0));
            }
            file.seek(SeekFrom::Start(self.place(self.used)))?;
            file.write_all(&bytes)?;
            sync(file)?;
            self.used += batch.len();
            self.last.copy_from_slice(&bytes[bytes.len() - SLOT..]);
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
        if let Some(last) = slots[..self.used].last() {
            self.last = *last;
        }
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
/// This bounds how many torrents a crawler that was taken over can bar, not which: it can send the mark of any hash.
pub fn marks_an_hour(queries_a_second: u32, connections: u32) -> u32 {
    let by_packets = u64::from(queries_a_second) * 3600 / PACKETS_EACH;
    let by_connects = u64::from(connections) * 3600 / CONNECT_SECONDS_EACH;
    by_packets.min(by_connects).try_into().unwrap_or(u32::MAX)
}

/// The new marks of a day that are worth a line in the log: half of all the torrents the budget can bring.
///
/// The set is made for a fifth of them. What share the filter refuses is not known before M3, so the line is drawn well
/// above that, where more than every second torrent would have to be refused all day at full speed.
pub fn many_a_day(an_hour: u32) -> u32 {
    an_hour.saturating_mul(12)
}

/// So many within some seconds of running time, counted anew after that.
pub struct Quota {
    most: u32,
    seconds: u64,
    began: u64,
    taken: u32,
    told: bool,
}

impl Quota {
    pub fn new(most: u32, seconds: u64) -> Self {
        Self {
            most,
            seconds,
            began: 0,
            taken: 0,
            told: false,
        }
    }

    fn turn(&mut self, running: u64) {
        if running.saturating_sub(self.began) >= self.seconds {
            (self.began, self.taken, self.told) = (running, 0, false);
        }
    }

    /// Takes one more, if there is one left.
    pub fn take(&mut self, running: u64) -> bool {
        self.turn(running);
        let left = self.taken < self.most;
        self.taken += u32::from(left);
        left
    }

    /// Whether this is the first time it is asked within these seconds: for a line in the log.
    pub fn tell(&mut self, running: u64) -> bool {
        self.turn(running);
        !std::mem::replace(&mut self.told, true)
    }
}

impl fmt::Debug for Quota {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Quota")
    }
}

/// Whether to believe the time of day.
///
/// A machine without a battery starts with a wrong one, which the network corrects a little later. Were both believed, every
/// start could end a generation, and four starts would empty the set.
#[derive(Debug, Default)]
pub struct Clock {
    last: Option<(u64, u64)>,
    /// The running time at which it last jumped.
    since: u64,
}

impl Clock {
    /// How long a time of day must have gone on evenly, in seconds of running time. The first one counts as a jump.
    pub const STEADY: u64 = 3600;
    /// What is no jump, in seconds.
    const SLACK: u64 = 60;

    /// To be told both times whenever they are looked at. `running` never goes back.
    pub fn steady(&mut self, now: u64, running: u64) -> bool {
        let even = self.last.is_some_and(|(then, ran)| {
            let expected = then.saturating_add(running.saturating_sub(ran));
            now.abs_diff(expected) <= Self::SLACK
        });
        if !even {
            self.since = running;
        }
        self.last = Some((now, running));
        running.saturating_sub(self.since) >= Self::STEADY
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

    /// Adds a torrent the filter just refused. `false` when the set is full: the mark then has to go to the retry filter,
    /// which keeps it for a week. Without that the torrent would be fetched at every sighting.
    #[must_use]
    pub fn refused(&mut self, mark: &Mark) -> bool {
        let room = !self.0.full();
        if room {
            self.0.insert(mark.into());
        }
        room
    }

    /// Adds a mark the keeper sent, full or not. The filter may not know why that torrent has to stay out.
    pub fn learn(&mut self, mark: &Mark) {
        self.0.insert(mark.into());
    }
}

#[cfg(test)]
mod tests;
