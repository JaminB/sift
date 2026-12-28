//! The stored-hash filter (SPEC 8.6): what the crawler has instead of the store. It answers whether a hash that it met is
//! one that Sift keeps, and is wrong for a small share of the others.
//!
//! A row of Bloom filters over the hashes, ten bits for each and seven looked at. The keeper makes it out of the store at
//! the start of a run and hands it over through the pipe; the crawler adds what it sends. Neither writes it to the disk.
//!
//! **What a wrong yes costs:** that torrent is taken for one that is stored and is not fetched in this run. The keeper finds
//! no torrent for its sightings and counts them (`Done::unknown`). The next run has another salt, and with it other hashes
//! that the filter is wrong for.
//!
//! **What is deleted** stays in it until the next start. A torrent that was purged must not come back anyway, and one that
//! was pruned comes back a run later.

use sift_wire::id::InfoHash;
use std::fmt;

const MAGIC: &[u8; 16] = b"sift known 1\n\0\0\0";
const BITS_EACH: u64 = 10;
const PROBES: u64 = 7;
/// Room for this many more than there are at the start: two days at 5 torrents a second.
const SPARE: u64 = 1_000_000;
/// The most it is made for, in 125 MB. A store of the default size holds about 12 million.
pub const MAX_ENTRIES: u64 = 100_000_000;
/// Each further part is as large as all before it, so there are never more.
const MAX_PARTS: usize = 8;
/// The longest it can be on its way to the crawler.
pub const MAX_BYTES: usize = HEAD + (MAX_ENTRIES * BITS_EACH / 8) as usize + MAX_PARTS * 8;
const HEAD: usize = 16 + 16 + 1 + MAX_PARTS * 16;

struct Part {
    entries: u64,
    /// How many it is made for.
    room: u64,
    bits: Vec<u8>,
}

impl Part {
    fn new(room: u64) -> Self {
        Self {
            entries: 0,
            room,
            bits: vec![0; Self::bytes(room)],
        }
    }

    fn bytes(room: u64) -> usize {
        (room * BITS_EACH).div_ceil(8) as usize
    }

    /// The bits of a hash, out of two numbers (Kirsch and Mitzenmacher).
    fn bits(&self, (start, step): (u64, u64)) -> impl Iterator<Item = (usize, u8)> + use<> {
        let bits = self.bits.len() as u128 * 8;
        (0..PROBES).map(move |n| {
            let spread = start.wrapping_add(step.wrapping_mul(n));
            // A number of 64 bits brought down to one below `bits`
            let bit = ((u128::from(spread) * bits) >> 64) as usize;
            (bit >> 3, 1 << (bit & 7))
        })
    }

    fn holds(&self, of: (u64, u64)) -> bool {
        self.bits(of).all(|(at, bit)| self.bits[at] & bit != 0)
    }
}

pub struct Known {
    salt: [u64; 2],
    parts: Vec<Part>,
}

impl fmt::Debug for Known {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Known")
    }
}

impl Known {
    /// For so many hashes, and some more that come in a run.
    pub fn new(salt: [u64; 2], hashes: u64) -> Self {
        let room = (hashes + hashes / 8 + SPARE).min(MAX_ENTRIES);
        Self {
            salt,
            parts: vec![Part::new(room)],
        }
    }

    /// Two numbers in which each bit of the hash and of the salt has a say. Whoever makes hashes to order does not know the
    /// salt, and so not which of them the filter takes for another.
    fn spread(&self, hash: &InfoHash) -> (u64, u64) {
        let word = |at: usize| {
            let mut n = [0; 8];
            n.copy_from_slice(&hash.0[at..at + 8]);
            u64::from_le_bytes(n)
        };
        let mix = |n: u64| {
            // The end of splitmix64
            let n = (n ^ n >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let n = (n ^ n >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
            n ^ n >> 31
        };
        let first = mix(word(0) ^ self.salt[0]);
        let second = mix(word(8) ^ self.salt[1] ^ first);
        let third = mix(word(12) ^ first.rotate_left(32) ^ second);
        (second, third | 1)
    }

    pub fn holds(&self, hash: &InfoHash) -> bool {
        let of = self.spread(hash);
        self.parts.iter().any(|p| p.holds(of))
    }

    /// Adds a torrent that is stored now. `false` when there is no room for more: such a torrent is then fetched again when
    /// it is met again, and the keeper finds that it has it.
    pub fn insert(&mut self, hash: &InfoHash) -> bool {
        let of = self.spread(hash);
        if self.parts.last().is_none_or(|p| p.entries >= p.room) {
            let all: u64 = self.parts.iter().map(|p| p.room).sum();
            let room = all.max(SPARE).min(MAX_ENTRIES.saturating_sub(all));
            if room == 0 || self.parts.len() == MAX_PARTS {
                return false;
            }
            self.parts.push(Part::new(room));
        }
        let Some(part) = self.parts.last_mut() else {
            return false;
        };
        for (at, bit) in part.bits(of) {
            part.bits[at] |= bit;
        }
        part.entries += 1;
        true
    }

    /// For the pipe, in pieces, none of them a copy of the bits.
    pub fn pieces(&self) -> (Vec<u8>, impl Iterator<Item = &[u8]>) {
        let mut head = MAGIC.to_vec();
        self.salt.iter().for_each(|n| head.extend(n.to_le_bytes()));
        head.push(self.parts.len() as u8);
        for p in &self.parts {
            head.extend(p.entries.to_le_bytes());
            head.extend(p.room.to_le_bytes());
        }
        (head, self.parts.iter().map(|p| &p.bits[..]))
    }

    /// What `pieces` gave, put together. `None` for anything else. Takes no more memory than there are bytes.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let (magic, rest) = bytes.split_first_chunk()?;
        if magic != MAGIC || bytes.len() > MAX_BYTES {
            return None;
        }
        let mut rest = rest;
        let mut number = || {
            let (n, after) = rest.split_first_chunk()?;
            rest = after;
            Some(u64::from_le_bytes(*n))
        };
        let salt = [number()?, number()?];
        let (count, after) = rest.split_first()?;
        rest = after;
        let count = usize::from(*count);
        if !(1..=MAX_PARTS).contains(&count) {
            return None;
        }
        let (rooms, mut rest) = rest.split_at_checked(count * 16)?;
        let mut parts = Vec::with_capacity(count);
        let mut all = 0;
        for of in rooms.as_chunks::<8>().0.as_chunks::<2>().0 {
            let [entries, room] = of.map(u64::from_le_bytes);
            all += room.min(MAX_ENTRIES);
            if entries > room || room == 0 || room > MAX_ENTRIES || all > MAX_ENTRIES {
                return None;
            }
            let (bits, after) = rest.split_at_checked(Part::bytes(room))?;
            rest = after;
            parts.push(Part {
                entries,
                room,
                bits: bits.to_vec(),
            });
        }
        rest.is_empty().then_some(Self { salt, parts })
    }
}

#[cfg(test)]
mod tests;
