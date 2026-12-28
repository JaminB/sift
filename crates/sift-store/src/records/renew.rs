//! A new file: the first one, one out of an older schema, and one without what was deleted.

#[cfg(any(test, feature = "testkit"))]
use super::testkit;
use super::{
    Backend, CHANGED, CROWD, Disk, Fault, HASHES, LISTS, META, META_BATCH, META_CHANGE, META_CHECK,
    META_FORGOTTEN, META_LEFT, META_NEXT, META_ROUND, META_SCHEMA, META_STORE, META_USED, Numbers,
    PRINTS, RECORDS, Rows, SCHEMA, SEEN, Seen, TITLES, Writing, begin, both, check, forgotten,
    guarded, in_order, number, open_checked, pack, prints,
    read::{self, id_of},
    readable, tally, with_id,
};
use redb::{
    Database, Key, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, Value,
};
use sha2::{Digest, Sha256};
use sift_core::record::Record;
use std::collections::BTreeSet;

/// The first schema with `crowd`. Of an older file they are made from its torrents.
const WITH_CROWD: u64 = 2;
/// The first one with `tally`, which each new file gets anew.
const WITH_TALLY: u64 = 3;
/// Rows in one commit of a copy.
const TOGETHER: usize = 50_000;
/// Rows that wait in memory to be sorted, of about 32 bytes each. Few in the tests, which would else never see a second lot.
pub(super) const IN_MEMORY: usize = if cfg!(test) { 50 } else { 1_000_000 };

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
        }
        if schema >= WITH_TALLY {
            tx.open_table(tally::TALLY)?;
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
/// against the torrents before anything of them is written, and made anew when they do not fit: a row that leads to nothing is
/// something of a torrent that was deleted, and would stay in the bytes of the new file (SPEC 4.5). Only a file that redb itself cannot read whole is refused.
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
    };
    copy.torrents(open_seen)?;
    let there = [
        copy.sum(HASHES, hash_row)?,
        copy.sum(TITLES, title_row)?,
        copy.sum(PRINTS, print_row)?,
        match schema {
            WITH_CROWD.. => copy.sum(CROWD, crowd_row)?,
            _ => (Sum::default(), false),
        },
    ];
    let mut round = from.open_table(META)?.get(META_ROUND)?.map(|n| n.value());
    let (crowd, lost) = there[3];
    if schema >= WITH_CROWD && crowd != copy.sums[3] {
        // Then marks were worked out from wrong rows, and nobody knows whose. The index has to begin anew
        numbers.start_anew();
    } else if lost {
        // Those that stay can have other marks without them. A round from the beginning
        round = Some(0);
    }
    copy.rest(&numbers, round)?;
    if schema >= WITH_CROWD && there.map(|(sum, _)| sum) == copy.sums {
        copy.side(HASHES, hash_row)?;
        copy.side(TITLES, title_row)?;
        copy.side(PRINTS, print_row)?;
        copy.side(CROWD, crowd_row)?;
        copy.tally()?;
    } else {
        copy.sides_anew()?;
    }
    copy.note_left()?;
    let left = copy.left;
    to.close()?;
    Ok(left)
}

/// The id of a row, and what it adds to the sum of its table.
fn hash_row(hash: &&[u8; 20], id: u64) -> (u64, u128) {
    (id, sum_of(*hash, id))
}

fn title_row(key: &&[u8; 24], (): ()) -> (u64, u128) {
    (id_of(*key), sum_of(*key, 0))
}

fn print_row(key: &&[u8; 25], main: bool) -> (u64, u128) {
    (id_of(*key), sum_of(*key, main.into()))
}

fn crowd_row(key: &&[u8; 34], (): ()) -> (u64, u128) {
    (id_of(*key), sum_of(*key, 0))
}

/// Of rows in any order. Equal ones mean the same rows: the numbers are cut from SHA-256.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sum(u128);

pub(super) fn sum_of(key: &[u8], value: u64) -> u128 {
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

    /// Once the rows of `hashes` are there.
    fn tally(&self) -> Result<(), Fault> {
        let tx = begin(self.to)?;
        tally::begin(&tx)?;
        Ok(tx.commit()?)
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

    /// Of the rows of a table without those that lead to a torrent that was left out, and whether there were any of these.
    fn sum<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'static, K, V>,
        of: impl for<'r> Fn(&K::SelfType<'r>, V::SelfType<'r>) -> (u64, u128),
    ) -> Result<(Sum, bool), Fault> {
        let (mut sum, mut lost) = (Sum::default(), false);
        for row in self.from.open_table(table)?.iter()? {
            let (key, value) = row?;
            let (id, number) = of(&key.value(), value.value());
            if self.gone.contains(&id) {
                lost = true;
            } else {
                sum.add(number);
            }
        }
        Ok((sum, lost))
    }

    /// Copies them in their order, which fills the pages of the new table.
    fn side<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'static, K, V>,
        of: impl for<'r> Fn(&K::SelfType<'r>, V::SelfType<'r>) -> (u64, u128),
    ) -> Result<(), Fault> {
        let old = self.from.open_table(table)?;
        let mut rows = old.iter()?;
        loop {
            let tx = begin(self.to)?;
            let mut n = 0;
            {
                let mut new = tx.open_table(table)?;
                for row in rows.by_ref().take(TOGETHER) {
                    n += 1;
                    let (key, value) = row?;
                    if !self.gone.contains(&of(&key.value(), value.value()).0) {
                        new.insert(key.value(), value.value())?;
                    }
                }
            }
            tx.commit()?;
            if n < TOGETHER {
                return Ok(());
            }
        }
    }

    /// The list for the index, with what was left out, and the numbers of the store.
    fn rest(&self, numbers: &Numbers, round: Option<u64>) -> Result<(), Fault> {
        // An index that is built anew needs none of it
        let round = round.filter(|_| !numbers.anew);
        if !numbers.anew {
            self.side(CHANGED, |_, _| (u64::MAX, 0))?;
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
            if !numbers.anew {
                meta.insert(META_FORGOTTEN, forgotten(&old)?)?;
            }
            if let Some(round) = round {
                meta.insert(META_ROUND, round)?;
            }
        }
        Ok(tx.commit()?)
    }

    /// Makes the tables that lead to torrents out of the torrents that are now in the new file. The order of their keys is
    /// another one, so as many as fit into memory are put in at a time.
    ///
    /// Of two torrents with one hash the first stays, as when the second is added. The second is written before that is known
    /// and stays in the bytes of the file. From an honest crawler it is the same info dict as the first; one that was taken over can
    /// send two different records with one hash.
    fn sides_anew(&mut self) -> Result<(), Fault> {
        let tx = begin(self.to)?;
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
        self.tally()?;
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
