//! Whether all rows of `hashes` are there that lead to torrents (SPEC 8.6). A row that got lost looks like a torrent that
//! was never stored: a delete by its hash would miss it, and met again it would be stored a second time.
//!
//! So the hashes are parted by their first two bytes, and beside the rows stands the sum of each part. Whoever finds
//! nothing under a hash adds up the rows of its part, about 230 with 10 M torrents, once in a commit. When they do not
//! fit, the whole table is made anew from the torrents, and the sums from that. How many rows there are would not do: redb
//! keeps that number apart from the rows, and a key with a wrong bit counts like the right one.
//!
//! It finds accidents. Who can write the file can write both.

use super::{
    Fault, HASHES, Writing, both, pack,
    renew::{IN_MEMORY, sum_of},
};
use redb::{ReadableTable, TableDefinition, WriteTransaction};
use sift_wire::id::InfoHash;
use std::collections::{BTreeMap, BTreeSet};

/// The first two bytes of hashes, and the sum of the rows that begin with them. Not there for a part without rows.
pub(super) const TALLY: TableDefinition<u16, u128> = TableDefinition::new("tally");

fn part(hash: &[u8; 20]) -> u16 {
    u16::from_be_bytes([hash[0], hash[1]])
}

/// Adds up a whole table.
fn sums(hashes: &impl ReadableTable<&'static [u8; 20], u64>) -> Result<BTreeMap<u16, u128>, Fault> {
    let mut sums = BTreeMap::new();
    for row in hashes.iter()? {
        let (hash, id) = row?;
        let sum: &mut u128 = sums.entry(part(hash.value())).or_default();
        *sum = sum.wrapping_add(sum_of(hash.value(), id.value()));
    }
    Ok(sums)
}

/// For a file whose rows were just made or held against the torrents.
pub(super) fn begin(tx: &WriteTransaction) -> Result<(), Fault> {
    let mut tally = tx.open_table(TALLY)?;
    for (part, sum) in sums(&tx.open_table(HASHES)?)? {
        tally.insert(part, sum)?;
    }
    Ok(())
}

impl Writing<'_> {
    /// Lets a hash lead to this torrent, wherever it led before.
    pub(super) fn lead(&mut self, hash: &InfoHash, id: u64) -> Result<(), Fault> {
        let old = self.hashes.insert(&hash.0, id)?;
        let less = old.map_or(0, |old| sum_of(&hash.0, old.value()));
        self.weigh(part(&hash.0), less, sum_of(&hash.0, id))
    }

    /// Takes the row of a hash away.
    pub(super) fn unlead(&mut self, hash: &InfoHash) -> Result<(), Fault> {
        let old = self.hashes.remove(&hash.0)?;
        let less = old.map_or(0, |old| sum_of(&hash.0, old.value()));
        self.weigh(part(&hash.0), less, 0)
    }

    fn weigh(&mut self, part: u16, less: u128, more: u128) -> Result<(), Fault> {
        let sum = self.tally.get(part)?.map_or(0, |sum| sum.value());
        self.set(part, sum.wrapping_sub(less).wrapping_add(more))
    }

    fn set(&mut self, part: u16, sum: u128) -> Result<(), Fault> {
        match sum {
            0 => self.tally.remove(part)?,
            sum => self.tally.insert(part, sum)?,
        };
        Ok(())
    }

    /// Takes away the rows that lead to these torrents, and says how many there were.
    pub(super) fn unlead_all(&mut self, gone: &BTreeSet<u64>) -> Result<usize, Fault> {
        let mut n = 0;
        let mut less = BTreeMap::<u16, u128>::new();
        self.hashes.retain(|hash, id| {
            let goes = gone.contains(&id);
            if goes {
                n += 1;
                let sum = less.entry(part(hash)).or_default();
                *sum = sum.wrapping_add(sum_of(hash, id));
            }
            !goes
        })?;
        for (part, less) in less {
            self.weigh(part, less, 0)?;
        }
        Ok(n)
    }

    /// Whether the rows around this hash are those that were written, and each is found under its key. If so, one that is
    /// not found never was, or went. If not, whoever asks has to [`mend`](Self::mend): it is said once.
    ///
    /// A part is looked at once in a commit: anybody can make many torrents that share one, and each would go through the
    /// rows of all others. What is written after that changes the rows and the sum alike.
    pub(super) fn sound(&mut self, hash: &InfoHash) -> Result<bool, Fault> {
        let part = part(&hash.0);
        if self.mended || !self.checked.insert(part) {
            return Ok(true);
        }
        #[cfg(test)]
        LOOKS.with(|n| n.set(n.get() + 1));
        let (mut first, mut last) = ([0; 20], [u8::MAX; 20]);
        for end in [&mut first, &mut last] {
            end[..2].copy_from_slice(&part.to_be_bytes());
        }
        let mut sum = 0_u128;
        for row in self.hashes.range(&first..=&last)? {
            let (hash, id) = row?;
            // The way down to a row can be damaged where the row is not
            let found = self.hashes.get(hash.value())?.map(|id| id.value());
            if found != Some(id.value()) {
                return Ok(false);
            }
            sum = sum.wrapping_add(sum_of(hash.value(), id.value()));
        }
        Ok(sum == self.tally.get(part)?.map_or(0, |sum| sum.value()))
    }

    /// Makes all rows anew from the torrents, and all sums from the rows. Of two torrents with one hash the first gets it,
    /// as everywhere.
    ///
    /// It takes long, but nothing is left of the damage after it, so once in a commit is enough. To put only the wrong
    /// rows right is not: where keys are out of order, a row is not found again where it was written.
    pub(super) fn mend(&mut self) -> Result<(), Fault> {
        // Which torrents can be read, 64 to a number
        let mut readable = BTreeMap::<u64, u64>::new();
        for row in self.records.iter()? {
            let (id, row) = row?;
            let id = id.value();
            if pack::hashes(id, row.value()).is_some() {
                *readable.entry(id / 64).or_default() |= 1 << (id % 64);
            }
        }
        // Nothing but its row says what the hash of one is that cannot be read
        let mut unreadable = Vec::new();
        for row in self.hashes.iter()? {
            let (hash, id) = row?;
            let id = id.value();
            let those = readable.get(&(id / 64)).copied().unwrap_or(0);
            if those >> (id % 64) & 1 == 0 {
                unreadable.push((*hash.value(), id));
            }
        }
        self.hashes.retain(|_, _| false)?;
        self.tally.retain(|_, _| false)?;
        let mut from = Some(0);
        while let Some(first) = from.take() {
            let mut rows = Vec::new();
            for row in self.records.range(first..)? {
                let (id, row) = row?;
                let id = id.value();
                if rows.len() >= IN_MEMORY {
                    from = Some(id);
                    break;
                }
                if let Some(theirs) = pack::hashes(id, row.value()) {
                    rows.extend(both(&theirs).map(|hash| (hash.0, id)));
                }
            }
            self.fill(rows)?;
        }
        self.fill(unreadable)?;
        for (part, sum) in sums(&self.hashes)? {
            self.tally.insert(part, sum)?;
        }
        self.mended = true;
        Ok(())
    }

    /// Writes these rows, but for hashes that have one. In their order, which is many times quicker.
    fn fill(&mut self, mut rows: Vec<([u8; 20], u64)>) -> Result<(), Fault> {
        rows.sort_unstable();
        for (hash, id) in rows {
            if self.hashes.get(&hash)?.is_none() {
                self.hashes.insert(&hash, id)?;
            }
        }
        Ok(())
    }
}

// How often the rows of a part were gone through.
#[cfg(test)]
thread_local!(pub(super) static LOOKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

/// For the tests, whether each part has its sum and no sum is without a part.
#[cfg(test)]
pub(super) fn fits(tx: &redb::ReadTransaction) -> Result<(), Fault> {
    let mut said = BTreeMap::new();
    for row in tx.open_table(TALLY)?.iter()? {
        let (part, sum) = row?;
        said.insert(part.value(), sum.value());
    }
    let fits = said == sums(&tx.open_table(HASHES)?)?;
    fits.then_some(()).ok_or(Fault::Damaged)
}
