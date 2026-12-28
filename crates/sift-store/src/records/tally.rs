//! Whether all rows of `hashes` are there that lead to torrents (SPEC 8.6). A row that got lost looks like a torrent that
//! was never stored: a delete by its hash would miss it, and met again it would be stored a second time.
//!
//! So the hashes are parted by their first two bytes, and beside the rows stands the sum of each part. Whoever finds
//! nothing under a hash adds up the rows of its part, about 230 with 10 M torrents. When they do not fit, the rows are
//! made anew from the torrents. How many rows there are would not do: redb keeps that number apart from the rows, and
//! a key with a wrong bit counts like the right one.
//!
//! It finds accidents. Who can write the file can write both.

use super::{Fault, HASHES, Writing, both, pack, read, renew::sum_of};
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

    /// Whether the rows around this hash are those that were written. If so, one that is not there never was, or went.
    pub(super) fn sound(&self, hash: &InfoHash) -> Result<bool, Fault> {
        let part = part(&hash.0);
        let (mut first, mut last) = ([0; 20], [u8::MAX; 20]);
        for end in [&mut first, &mut last] {
            end[..2].copy_from_slice(&part.to_be_bytes());
        }
        let mut sum = 0_u128;
        for row in self.hashes.range(&first..=&last)? {
            let (hash, id) = row?;
            sum = sum.wrapping_add(sum_of(hash.value(), id.value()));
        }
        Ok(sum == self.tally.get(part)?.map_or(0, |sum| sum.value()))
    }

    /// Makes the rows of all parts that do not fit their sums anew from the torrents, and says which one has this hash. That
    /// comes from the torrents themselves, so it is right even where the rows cannot be put right.
    ///
    /// It goes through all torrents, once for all damage there is.
    pub(super) fn mend(&mut self, hash: &InfoHash) -> Result<Option<u64>, Fault> {
        let mut sums = sums(&self.hashes)?;
        let mut said = BTreeMap::new();
        for row in self.tally.iter()? {
            let (part, sum) = row?;
            said.insert(part.value(), sum.value());
        }
        let bad: BTreeSet<u16> = sums.keys().chain(said.keys()).copied().collect();
        let bad: BTreeSet<u16> = bad
            .into_iter()
            .filter(|part| sums.get(part) != said.get(part))
            .collect();
        for part in &bad {
            sums.insert(*part, 0);
        }
        // A row to a torrent that cannot be read stays: nothing else says what its hash is
        let (records, mut fault) = (&self.records, None);
        self.hashes.retain(|hash, id| {
            let part = part(hash);
            if !bad.contains(&part) {
                return true;
            }
            let stays = read::hashes(records, id).map(|theirs| theirs.is_none());
            let stays = stays.unwrap_or_else(|e| {
                fault = Some(e);
                true
            });
            if stays {
                let sum = sums.entry(part).or_default();
                *sum = sum.wrapping_add(sum_of(hash, id));
            }
            stays
        })?;
        if let Some(fault) = fault {
            return Err(fault);
        }
        let mut found = None;
        for row in self.records.iter()? {
            let (id, row) = row?;
            let id = id.value();
            let Some(theirs) = pack::hashes(id, row.value()) else {
                continue;
            };
            for own in both(&theirs) {
                if own == *hash {
                    found = found.or(Some(id));
                }
                let part = part(&own.0);
                if !bad.contains(&part) {
                    continue;
                }
                let old = self.hashes.get(&own.0)?.map(|id| id.value());
                // Of two with one hash the first stays, as everywhere
                if let Some(old) = old
                    && read::hashes(&self.records, old)?.is_some()
                {
                    continue;
                }
                self.hashes.insert(&own.0, id)?;
                let less = old.map_or(0, |old| sum_of(&own.0, old));
                let sum = sums.entry(part).or_default();
                *sum = sum.wrapping_sub(less).wrapping_add(sum_of(&own.0, id));
            }
        }
        for part in bad {
            self.set(part, sums.get(&part).copied().unwrap_or(0))?;
        }
        Ok(found)
    }
}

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
