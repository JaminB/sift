//! `shape.redb` (SPEC 10.4): the counts behind the plates, a snapshot of each day and the totals of each hour.
//!
//! It holds numbers and nothing else: no address, no id, no hash. What goes in is a [`Snapshot`], whose counts of nodes know no
//! number under five, and an [`Hour`].
//!
//! **What is not in it** (SPEC 4.4, 8.5): how many torrents were stored, fetched or decided in an hour or a day. The store says when
//! each torrent that it has was first seen. So a number of those that were stored would, less those that are there, give those
//! that were taken out since, by a new rule set too. Of the panel's figures the share of the decided and the times until
//! then are left out: they are off by a factor of the run, and a history of many runs would give it away.
//!
//! **The file** is opened for each write, about once an hour, and checked as a whole. A write is one transaction: after a kill or
//! a power cut the file is as before it or as after it. Any damage makes it [`Fault::Damaged`], and the keeper sets it aside. That
//! loses the history and nothing else.

pub use crate::records::Fault;
use crate::records::{Backend, begin, guarded, open_checked};
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_slice_iter_to_slice};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use sift_core::{
    pipe::Counter,
    shape::{BYTES, Figures, Kinds, Snapshot, two_digits},
};
use std::collections::BTreeMap;

/// The tables of a snapshot, the numbers of an hour, and how both are written. Another form needs the next number.
const SCHEMA: u64 = 1;
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const META_SCHEMA: &str = "schema";
/// By the day, in UTC.
const DAYS: TableDefinition<u32, &[u8]> = TableDefinition::new("days");
/// By the hour since 1970.
const HOURS: TableDefinition<u32, [u64; NUMBERS]> = TableDefinition::new("hours");

/// The longest the file may be.
pub const MAX_BYTES: u64 = 64 << 20;
/// What the snapshots may take of it. The rest is for the hours, for the free pages that a write needs, and for what lies idle
/// between rows of different length. A test fills it.
const DAYS_BYTES: usize = 36 << 20;
/// Five years.
const MAX_HOURS: u64 = 5 * 366 * 24;
const LEVEL: u8 = 6;

const COUNTERS: usize = Counter::ALL.len();
const NUMBERS: usize = COUNTERS + 6 + 4;

/// What there is of the panel that a history may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub hours: u8,
    pub seen: u64,
    pub once: u64,
    pub live_at_least: [u64; 2],
    pub at_most: Option<u8>,
}

impl From<Figures> for Coverage {
    fn from(f: Figures) -> Self {
        let Figures {
            hours,
            seen,
            once,
            live_at_least,
            coverage_at_most: at_most,
            // See above
            decided: _,
            waits: _,
        } = f;
        Self {
            hours,
            seen,
            once,
            live_at_least,
            at_most,
        }
    }
}

/// The totals of an hour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hour {
    counts: [u64; COUNTERS],
    pub coverage: Option<Coverage>,
    pub kinds: Option<Kinds>,
}

impl Hour {
    /// No more than a crawler can come to in an hour, whatever it says.
    pub fn count(&mut self, counter: Counter, more: u32) {
        for (counted, sum) in Counter::ALL.iter().zip(&mut self.counts) {
            if *counted == counter {
                *sum = sum.saturating_add(more.into()).min(counter.most_an_hour());
            }
        }
    }

    pub fn counted(&self, counter: Counter) -> u64 {
        let mut all = Counter::ALL.iter().zip(self.counts);
        all.find(|(c, _)| **c == counter).map_or(0, |(_, n)| n)
    }

    /// Of two parts of one hour. What is not a sum is of the later part.
    pub fn join(&mut self, later: &Self) {
        for ((sum, more), counter) in self.counts.iter_mut().zip(later.counts).zip(Counter::ALL) {
            *sum = sum.saturating_add(more).min(counter.most_an_hour());
        }
        self.coverage = later.coverage.or(self.coverage);
        self.kinds = later.kinds.or(self.kinds);
    }

    /// As it goes into the file: two digits, and nothing under a hundred. In an hour with little to do an exact number of
    /// connections would come near that of the torrents they brought.
    fn rough(mut self) -> Self {
        for n in &mut self.counts {
            *n = if *n < 100 { 0 } else { two_digits(*n) };
        }
        self
    }

    fn numbers(&self) -> [u64; NUMBERS] {
        let mut out = [0; NUMBERS];
        let coverage = self.coverage.map(|c| {
            let [low, high] = c.live_at_least;
            let at_most = c.at_most.map_or(0, |n| u64::from(n) + 1);
            [c.hours.into(), c.seen, c.once, low, high, at_most]
        });
        let kinds = self.kinds.map(|k| {
            let [a, b, c] = k.all().map(u64::from);
            [1, a, b, c]
        });
        let all = self.counts.into_iter();
        let all = all
            .chain(coverage.unwrap_or_default())
            .chain(kinds.unwrap_or_default());
        out.iter_mut().zip(all).for_each(|(to, n)| *to = n);
        out
    }

    fn of(numbers: [u64; NUMBERS]) -> Option<Self> {
        let (counts, rest) = numbers.split_first_chunk::<COUNTERS>()?;
        let [hours, seen, once, low, high, at_most, is, a, b, c] = *rest else {
            return None;
        };
        let small = |n: u64| u8::try_from(n).ok();
        let coverage = Coverage {
            hours: small(hours)?,
            seen,
            once,
            live_at_least: [low, high],
            at_most: at_most
                .checked_sub(1)
                .map(small)
                .map_or(Some(None), |n| n.map(Some))?,
        };
        let kinds = Kinds::read([small(a)?, small(b)?, small(c)?])?;
        Some(Self {
            counts: *counts,
            coverage: (hours > 0).then_some(coverage),
            kinds: (is > 0).then_some(kinds),
        })
    }
}

/// Makes a new file with nothing in it.
pub fn make(backend: Box<dyn Backend>) -> Result<(), Fault> {
    guarded(|| {
        let db = Database::builder().create_with_backend(crate::records::Disk(backend))?;
        let tx = begin(&db)?;
        tx.open_table(META)?.insert(META_SCHEMA, SCHEMA)?;
        tx.open_table(DAYS)?;
        tx.open_table(HOURS)?;
        tx.commit()?;
        Ok(())
    })
}

/// Adds these, all or none. What is there of the same day or hour is joined with them, and the oldest make room.
pub fn add(
    backend: Box<dyn Backend>,
    days: &[Snapshot],
    hours: &BTreeMap<u32, Hour>,
) -> Result<(), Fault> {
    guarded(|| {
        let db = open(backend)?;
        let tx = begin(&db)?;
        {
            let mut table = tx.open_table(DAYS)?;
            for new in days {
                let mut new = new.clone();
                if let Some(old) = table.get(new.day)? {
                    new.join(&unpack(new.day, old.value()).ok_or(Fault::Damaged)?);
                }
                table.insert(new.day, &pack(&new)[..])?;
            }
            let mut all = BTreeMap::new();
            for row in table.iter()? {
                let (day, row) = row?;
                all.insert(day.value(), room(row.value().len()));
            }
            while all.values().sum::<usize>() > DAYS_BYTES
                && let Some(day) = goes(all.keys().copied())
            {
                all.remove(&day);
                table.remove(day)?;
            }
            let mut table = tx.open_table(HOURS)?;
            for (at, new) in hours {
                let mut hour = Hour::default();
                if let Some(old) = table.get(at)? {
                    hour = Hour::of(old.value()).ok_or(Fault::Damaged)?;
                }
                hour.join(&new.rough());
                table.insert(at, hour.rough().numbers())?;
            }
            while redb::ReadableTableMetadata::len(&table)? > MAX_HOURS {
                table.pop_first()?;
            }
        }
        tx.commit()?;
        Ok(())
    })
}

/// The days there is a snapshot of, and all hours.
pub fn list(backend: Box<dyn Backend>) -> Result<(Vec<u32>, BTreeMap<u32, Hour>), Fault> {
    guarded(|| {
        let db = open(backend)?;
        let tx = db.begin_read()?;
        let days = tx.open_table(DAYS)?;
        let days = days.iter()?.map(|row| Ok(row?.0.value()));
        let days = days.collect::<Result<_, Fault>>()?;
        let hours = tx.open_table(HOURS)?;
        let hours = hours.iter()?.map(|row| {
            let (at, numbers) = row?;
            let hour = Hour::of(numbers.value()).ok_or(Fault::Damaged)?;
            Ok((at.value(), hour))
        });
        Ok((days, hours.collect::<Result<_, Fault>>()?))
    })
}

pub fn day(backend: Box<dyn Backend>, day: u32) -> Result<Option<Snapshot>, Fault> {
    guarded(|| {
        let db = open(backend)?;
        let table = db.begin_read()?.open_table(DAYS)?;
        let Some(row) = table.get(day)? else {
            return Ok(None);
        };
        unpack(day, row.value()).ok_or(Fault::Damaged).map(Some)
    })
}

fn open(backend: Box<dyn Backend>) -> Result<Database, Fault> {
    let db = open_checked(backend)?;
    let schema = {
        let tx = db.begin_read()?;
        let meta = tx.open_table(META)?;
        meta.get(META_SCHEMA)?.map(|n| n.value())
    };
    match schema {
        Some(SCHEMA) => Ok(db),
        Some(n) if n > SCHEMA => Err(Fault::Newer),
        _ => Err(Fault::Damaged),
    }
}

fn pack(snapshot: &Snapshot) -> Vec<u8> {
    compress_to_vec(&snapshot.bytes(), LEVEL)
}

/// Into as much memory as a snapshot has, whatever the bytes say.
fn unpack(day: u32, bytes: &[u8]) -> Option<Snapshot> {
    let mut out = vec![0; BYTES];
    let there = decompress_slice_iter_to_slice(&mut out, [bytes].into_iter(), false, true);
    (there == Ok(BYTES)).then(|| Snapshot::of(day, &out))?
}

/// The pages of a long row: a power of two of them.
fn room(len: usize) -> usize {
    (len + 64).next_power_of_two().max(4096)
}

/// Which day makes room: of the oldest week that has more than one the latest, so that the first one of each week stays. When
/// every week has one, the oldest.
fn goes(days: impl Iterator<Item = u32> + Clone) -> Option<u32> {
    // 1970 began on a Thursday
    let week = |day: u32| (day + 3) / 7;
    let mut pairs = days.clone().zip(days.clone().skip(1));
    let crowded = pairs.find(|(a, b)| week(*a) == week(*b));
    match crowded {
        Some((first, _)) => days.filter(|day| week(*day) == week(first)).last(),
        None => days.min(),
    }
}

#[cfg(test)]
mod tests;
