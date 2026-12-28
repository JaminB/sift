//! A new file: the first one, one out of an older schema, and one without what was deleted.

#[cfg(any(test, feature = "testkit"))]
use super::testkit;
use super::{
    Backend, CHANGED, CROWD, Disk, Fault, HASHES, LISTS, META, META_BATCH, META_CHANGE, META_CHECK,
    META_LEFT, META_NEXT, META_SCHEMA, META_STORE, META_USED, MOVED, Numbers, PRINTS, RECORDS,
    Rows, SCHEMA, SEEN, Seen, TITLES, Writing, begin, both, check,
    crowd::FROM_THE_START,
    guarded, in_order, number, open_checked, pack, prints,
    read::{self, id_of},
    readable, with_id,
};
use redb::{
    Database, Key, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, Value,
};
use sha2::{Digest, Sha256};
use sift_core::{
    crowd::{Group, touched},
    record::Record,
};
use std::collections::BTreeSet;

/// The first schema with `crowd` and `moved`. Of an older file they are made from its torrents.
const WITH_CROWD: u64 = 2;
/// Rows in one commit of a copy.
const TOGETHER: usize = 50_000;
/// Rows that wait in memory to be sorted, of about 32 bytes each. Few in the tests, which would else never see a second lot.
const IN_MEMORY: usize = if cfg!(test) { 50 } else { 1_000_000 };

fn create(backend: Box<dyn Backend>) -> Result<Database, Fault> {
    Ok(Database::builder()
        .set_cache_size(super::CACHE)
        .create_with_backend(Disk(backend))?)
}

/// Makes an empty store in an empty file. `store` tells it from others: the time in nanoseconds will do.
pub fn make(backend: Box<dyn Backend>, store: u64) -> Result<(), Fault> {
    guarded(|| make_as(backend, store, SCHEMA))
}

pub(super) fn make_as(backend: Box<dyn Backend>, store: u64, schema: u64) -> Result<(), Fault> {
    let db = create(backend)?;
    let tx = begin(&db)?;
    {
        let mut meta = tx.open_table(META)?;
        for (name, n) in [
            (META_SCHEMA, schema),
            (META_STORE, store),
            (META_NEXT, 0),
            (META_CHANGE, 0),
            (META_CHECK, check(store, 0, 0)),
            (META_BATCH, 0),
            (META_USED, 0),
        ] {
            meta.insert(name, n)?;
        }
        tx.open_table(HASHES)?;
        tx.open_table(RECORDS)?;
        tx.open_table(LISTS)?;
        tx.open_table(SEEN)?;
        tx.open_table(TITLES)?;
        tx.open_table(PRINTS)?;
        tx.open_table(CHANGED)?;
        if schema >= WITH_CROWD {
            tx.open_table(CROWD)?;
            tx.open_table(MOVED)?;
        }
    }
    tx.commit()?;
    Ok(db.close()?)
}

/// What a new file does not have since it could not be read in the old one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Left {
    pub torrents: u64,
    /// When and how often a torrent was seen, where the torrent itself is there.
    pub sightings: u64,
}

pub(super) fn left(meta: &impl ReadableTable<&'static str, u64>) -> Result<Left, Fault> {
    let get = |name| Ok::<_, Fault>(meta.get(name)?.map_or(0, |n| n.value()));
    let [torrents, sightings] = META_LEFT;
    Ok(Left {
        torrents: get(torrents)?,
        sightings: get(sightings)?,
    })
}

/// Writes all of a store that can be read into an empty file in the form of this Sift: an upgrade, or a copy that has
/// nothing left of what was deleted. The ids and the marks stay, so an index of the old file goes with the new one.
///
/// A torrent that cannot be read is left out, and noted for the index as deleted. The tables that lead to torrents are held
/// against the torrents, and made anew when they do not fit. Only a file that redb itself cannot read whole is refused.
///
/// What is given back stands in the new file too, with what the old one had there, until [`left_is_told`](super::Store::left_is_told): whatever
/// goes wrong after this, it is not forgotten.
///
/// The old one is only read. When anything goes wrong the new file is worth nothing and has to go.
pub fn renew(old: Box<dyn Backend>, new: Box<dyn Backend>) -> Result<Left, Fault> {
    guarded(|| renewed(old, new))
}

fn renewed(old: Box<dyn Backend>, new: Box<dyn Backend>) -> Result<Left, Fault> {
    // All pages first: what is wrong would else be copied, or end the process
    let from = open_checked(old)?;
    let from = from.begin_read()?;
    let schema = number(&from.open_table(META)?, META_SCHEMA)?;
    let open_seen: fn(u64, &[u8]) -> Option<Seen> = match schema {
        1..=SCHEMA => pack::open_seen,
        #[cfg(any(test, feature = "testkit"))]
        testkit::BEFORE => |_, row| testkit::seen_before(row),
        _ if schema > SCHEMA => return Err(Fault::Newer),
        _ => return Err(Fault::Damaged),
    };
    let mut numbers = Numbers::read(&from)?;
    let to = create(new)?;
    let mut copy = Copy {
        from: &from,
        to: &to,
        left: left(&from.open_table(META)?)?,
        gone: BTreeSet::new(),
        used: 0,
        sums: [Sum::default(); 4],
        moved: Vec::new(),
    };
    copy.torrents(open_seen)?;
    let mut sums = [
        copy.side(HASHES, |hash, id| (id, sum_of(*hash, id)))?,
        copy.side(TITLES, |key, ()| (id_of(*key), sum_of(*key, 0)))?,
        copy.side(PRINTS, |key, main| (id_of(*key), sum_of(*key, main.into())))?,
        Sum::default(),
    ];
    if schema >= WITH_CROWD {
        let mut moved = Vec::new();
        sums[3] = copy.side_without(
            CROWD,
            |key, ()| (id_of(*key), sum_of(*key, 0)),
            |key| {
                // The torrents that stay can have other marks without it
                let (group, _) = touched(key.first_chunk().expect("17 of 34 bytes"));
                if moved.last() != Some(&group) {
                    moved.push(group);
                }
            },
        )?;
        copy.moved = moved;
        if sums[3] != copy.sums[3] {
            // Then marks were worked out from wrong rows, and nobody knows whose. The index has to begin anew
            numbers.start_anew();
        }
    }
    copy.rest(&numbers, schema)?;
    if sums != copy.sums {
        copy.sides_anew()?;
    }
    copy.note_left()?;
    let left = copy.left;
    to.close()?;
    Ok(left)
}

/// Of rows in any order. Equal ones mean the same rows: the numbers are cut from SHA-256.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sum(u128);

fn sum_of(key: &[u8], value: u64) -> u128 {
    let all = Sha256::new_with_prefix(value.to_le_bytes())
        .chain_update(key)
        .finalize();
    u128::from_le_bytes(*all.first_chunk().expect("16 of 32 bytes"))
}

impl Sum {
    fn add(&mut self, row: u128) {
        self.0 = self.0.wrapping_add(row);
    }
}

struct Copy<'a> {
    from: &'a ReadTransaction,
    to: &'a Database,
    left: Left,
    /// The torrents that were left out.
    gone: BTreeSet<u64>,
    used: u64,
    /// The rows there should be in `hashes`, `titles`, `prints` and `crowd`.
    sums: [Sum; 4],
    /// The groups that lost a torrent.
    moved: Vec<Group>,
}

impl Copy<'_> {
    /// The rows by id, in their order, which fills the pages.
    fn torrents(&mut self, open_seen: fn(u64, &[u8]) -> Option<Seen>) -> Result<(), Fault> {
        let records = self.from.open_table(RECORDS)?;
        let (lists, sightings) = (self.from.open_table(LISTS)?, self.from.open_table(SEEN)?);
        let mut rows = records.iter()?;
        loop {
            let tx = begin(self.to)?;
            let mut n = 0;
            {
                let mut new = tx.open_table(RECORDS)?;
                let (mut new_lists, mut new_seen) = (tx.open_table(LISTS)?, tx.open_table(SEEN)?);
                for row in rows.by_ref().take(TOGETHER) {
                    n += 1;
                    let (id, row) = row?;
                    let id = id.value();
                    let Some(Some(record)) = readable(read::record(&records, &lists, id))? else {
                        self.left.torrents += 1;
                        self.gone.insert(id);
                        continue;
                    };
                    let list = lists.get(id)?.ok_or(Fault::Damaged)?;
                    let title = pack::open_record(id, row.value()).and_then(|(title, _)| title);
                    self.count(id, &record, title.as_ref());
                    self.used += in_order(row.value().len(), list.value().len());
                    new.insert(id, row.value())?;
                    new_lists.insert(id, list.value())?;
                    let seen = sightings
                        .get(id)?
                        .and_then(|row| open_seen(id, row.value()));
                    match seen {
                        Some(seen) => drop(new_seen.insert(id, &pack::seen(id, &seen)[..])?),
                        None => self.left.sightings += 1,
                    }
                }
            }
            tx.commit()?;
            if n < TOGETHER {
                break;
            }
        }
        // Torrents of which the record is lost and something else is there. That there are as many rows says nothing
        for table in [&lists, &sightings] {
            for row in table.iter()? {
                let id = row?.0.value();
                if records.get(id)?.is_none() && self.gone.insert(id) {
                    self.left.torrents += 1;
                }
            }
        }
        Ok(())
    }

    fn note_left(&self) -> Result<(), Fault> {
        let tx = begin(self.to)?;
        {
            let mut meta = tx.open_table(META)?;
            let left = [self.left.torrents, self.left.sightings];
            for (name, n) in META_LEFT.into_iter().zip(left) {
                if n > 0 {
                    meta.insert(name, n)?;
                }
            }
        }
        Ok(tx.commit()?)
    }

    /// What the other tables should have of this torrent.
    fn count(&mut self, id: u64, record: &Record, title: Option<&[u8; 16]>) {
        let mut rows = Rows::default();
        let [hashes, titles, all, crowd] = &mut self.sums;
        for hash in both(&record.hashes) {
            hashes.add(sum_of(&hash.0, id));
            rows.hashes += 1;
        }
        if let Some(title) = title {
            titles.add(sum_of(&with_id::<16, 24>(title, id), 0));
            rows.titles += 1;
        }
        for (file, main) in prints(record) {
            all.add(sum_of(&with_id::<17, 25>(&file, id), main.into()));
            rows.prints += 1;
        }
        for row in sift_core::crowd::rows(record) {
            crowd.add(sum_of(&with_id::<26, 34>(&row, id), 0));
            rows.crowd += 1;
        }
        self.used += rows.room();
    }

    /// Goes through a table in its order, which fills the pages of the new one, and leaves out what leads to a torrent that
    /// is not there any more. `of` gives the id and the number of a row.
    fn side<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'static, K, V>,
        of: impl for<'r> Fn(&K::SelfType<'r>, V::SelfType<'r>) -> (u64, u128),
    ) -> Result<Sum, Fault> {
        self.side_without(table, of, |_| {})
    }

    /// The same, and hears of each key that is left out.
    fn side_without<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'static, K, V>,
        of: impl for<'r> Fn(&K::SelfType<'r>, V::SelfType<'r>) -> (u64, u128),
        mut out: impl for<'r> FnMut(&K::SelfType<'r>),
    ) -> Result<Sum, Fault> {
        let old = self.from.open_table(table)?;
        let mut rows = old.iter()?;
        let mut sum = Sum::default();
        loop {
            let tx = begin(self.to)?;
            let mut n = 0;
            {
                let mut new = tx.open_table(table)?;
                for row in rows.by_ref().take(TOGETHER) {
                    n += 1;
                    let (key, value) = row?;
                    let (id, number) = of(&key.value(), value.value());
                    if !self.gone.contains(&id) {
                        sum.add(number);
                        new.insert(key.value(), value.value())?;
                    } else {
                        out(&key.value());
                    }
                }
            }
            tx.commit()?;
            if n < TOGETHER {
                return Ok(sum);
            }
        }
    }

    /// The list for the index, with what was left out, and the numbers of the store.
    fn rest(&self, numbers: &Numbers, schema: u64) -> Result<(), Fault> {
        // An index that is built anew needs none of it
        if !numbers.anew {
            self.side(CHANGED, |_, _| (u64::MAX, 0))?;
            if schema >= WITH_CROWD {
                self.side(MOVED, |_, _| (u64::MAX, 0))?;
            }
        }
        let old = self.from.open_table(META)?;
        let (store, first) = (numbers.store, numbers.change);
        let change = first.checked_add(self.gone.len() as u64);
        let change = change.ok_or(Fault::Damaged)?;
        let tx = begin(self.to)?;
        {
            let mut changed = tx.open_table(CHANGED)?;
            for (id, change) in self.gone.iter().zip(first..) {
                changed.insert(id, change)?;
            }
            tx.open_table(CROWD)?;
            // Made here too, for a file that has none. A group that was on its way begins again
            let mut moved = tx.open_table(MOVED)?;
            for group in self.moved.iter().filter(|_| !numbers.anew) {
                moved.insert(group, &FROM_THE_START)?;
            }
            let mut meta = tx.open_table(META)?;
            for (name, n) in [
                (META_SCHEMA, SCHEMA),
                (META_STORE, store),
                (META_NEXT, numbers.next),
                (META_CHANGE, change),
                (META_CHECK, check(store, numbers.next, change)),
                (META_BATCH, number(&old, META_BATCH)?),
                (META_USED, self.used),
            ] {
                meta.insert(name, n)?;
            }
        }
        Ok(tx.commit()?)
    }

    /// Makes the tables that lead to torrents out of the torrents that are now in the new file. The order of their keys is
    /// another one, so as many as fit into memory are put in at a time.
    ///
    /// Of two torrents with one hash the first stays, as when the second is added.
    fn sides_anew(&mut self) -> Result<(), Fault> {
        let tx = begin(self.to)?;
        tx.delete_table(HASHES)?;
        tx.delete_table(TITLES)?;
        tx.delete_table(PRINTS)?;
        tx.delete_table(CROWD)?;
        // Made here, so that they are there when there is no torrent
        tx.open_table(HASHES)?;
        tx.open_table(TITLES)?;
        tx.open_table(PRINTS)?;
        tx.open_table(CROWD)?;
        tx.commit()?;
        let mut twice = BTreeSet::new();
        let mut from = 0;
        loop {
            let (mut all_hashes, mut all_titles, mut all_prints) = (vec![], vec![], vec![]);
            let mut all_crowd = vec![];
            let read = self.to.begin_read()?;
            let (records, lists) = (read.open_table(RECORDS)?, read.open_table(LISTS)?);
            let mut more = false;
            for row in records.range(from..)? {
                let (id, row) = row?;
                let id = id.value();
                let waiting =
                    all_hashes.len() + all_titles.len() + all_prints.len() + all_crowd.len();
                if waiting >= IN_MEMORY {
                    (from, more) = (id, true);
                    break;
                }
                let record = read::record(&records, &lists, id)?.ok_or(Fault::Damaged)?;
                let title = pack::open_record(id, row.value()).and_then(|(title, _)| title);
                all_hashes.extend(both(&record.hashes).map(|hash| (hash.0, id)));
                all_titles.extend(title.map(|title| with_id::<16, 24>(&title, id)));
                let prints = prints(&record).into_iter();
                all_prints.extend(prints.map(|(p, main)| (with_id::<17, 25>(&p, id), main)));
                let crowd = sift_core::crowd::rows(&record).into_iter();
                all_crowd.extend(crowd.map(|row| with_id::<26, 34>(&row, id)));
            }
            all_hashes.sort_unstable();
            all_titles.sort_unstable();
            all_prints.sort_unstable();
            all_crowd.sort_unstable();
            let tx = begin(self.to)?;
            {
                let mut hashes = tx.open_table(HASHES)?;
                for (hash, id) in &all_hashes {
                    if hashes.get(hash)?.is_some() {
                        twice.insert(*id);
                    } else {
                        hashes.insert(hash, id)?;
                    }
                }
                let mut titles = tx.open_table(TITLES)?;
                for key in &all_titles {
                    titles.insert(key, ())?;
                }
                let mut prints = tx.open_table(PRINTS)?;
                for (key, main) in &all_prints {
                    prints.insert(key, main)?;
                }
                let mut crowd = tx.open_table(CROWD)?;
                for key in &all_crowd {
                    crowd.insert(key, ())?;
                }
            }
            tx.commit()?;
            if !more {
                break;
            }
        }
        if twice.is_empty() {
            return Ok(());
        }
        self.left.torrents += twice.len() as u64;
        let tx = begin(self.to)?;
        Writing::new(&tx)?.without(&twice)?;
        Ok(tx.commit()?)
    }
}

#[cfg(test)]
mod tests;
