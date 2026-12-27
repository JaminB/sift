//! A new file: the first one, one out of an older schema, and one without what was deleted.

#[cfg(any(test, feature = "testkit"))]
use super::testkit;
use super::{
    Backend, CHANGED, Disk, Fault, HASHES, LISTS, META, META_BATCH, META_CHANGE, META_NEXT,
    META_SCHEMA, META_STORE, META_USED, PRINTS, RECORDS, SCHEMA, SEEN, TITLES, begin, number,
    open_checked, pack,
};
use redb::{
    Database, Key, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, Value,
};

/// Rows in one commit of a copy.
const TOGETHER: usize = 50_000;

fn create(backend: Box<dyn Backend>) -> Result<Database, Fault> {
    Ok(Database::builder()
        .set_cache_size(super::CACHE)
        .create_with_backend(Disk(backend))?)
}

/// Makes an empty store in an empty file. `store` tells it from others: the time in nanoseconds will do.
pub fn make(backend: Box<dyn Backend>, store: u64) -> Result<(), Fault> {
    make_as(backend, store, SCHEMA)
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
    }
    tx.commit()?;
    Ok(db.close()?)
}

/// Writes all of a store into an empty file in the form of this Sift: an upgrade, or a copy that has nothing left of what
/// was deleted. The ids and the marks stay, so an index of the old file goes with the new one.
///
/// The old one is only read. When anything goes wrong, or is damaged, the new file is worth nothing and has to go.
pub fn renew(old: Box<dyn Backend>, new: Box<dyn Backend>) -> Result<(), Fault> {
    // All pages first: what is wrong would else be copied, or end the process
    let from = open_checked(old)?;
    let tx = from.begin_read()?;
    let schema = number(&tx.open_table(META)?, META_SCHEMA)?;
    if schema > SCHEMA {
        return Err(Fault::Newer);
    }
    let to = create(new)?;
    let copy = Copy { from: &tx, to: &to };
    let whole = |good: bool| if good { Ok(()) } else { Err(Fault::Damaged) };
    match schema {
        SCHEMA => copy.table(SEEN, |id, row, put| {
            whole(pack::open_seen(id, row).is_some())?;
            put(id, row)
        })?,
        #[cfg(any(test, feature = "testkit"))]
        testkit::BEFORE => copy.table(SEEN, |id, row, put| {
            let seen = testkit::seen_before(row).ok_or(Fault::Damaged)?;
            put(id, &pack::seen(id, &seen))
        })?,
        _ => return Err(Fault::Damaged),
    }
    copy.table(RECORDS, |id, row, put| {
        whole(pack::open_record(id, row).is_some())?;
        put(id, row)
    })?;
    copy.table(LISTS, |id, row, put| {
        whole(pack::list_is_whole(id, row))?;
        put(id, row)
    })?;
    copy.table(HASHES, |hash, id, put| put(hash, id))?;
    copy.table(TITLES, |key, (), put| put(key, ()))?;
    copy.table(PRINTS, |key, main, put| put(key, main))?;
    copy.table(CHANGED, |id, change, put| put(id, change))?;
    // Last, so that a file without it is no store
    copy.table(META, |name, n, put| {
        put(name, if name == META_SCHEMA { SCHEMA } else { n })
    })?;
    drop(tx);
    Ok(to.close()?)
}

struct Copy<'a> {
    from: &'a ReadTransaction,
    to: &'a Database,
}

impl Copy<'_> {
    /// Goes through a table in its order, which fills the pages of the new one.
    fn table<K: Key + 'static, V: Value + 'static>(
        &self,
        table: TableDefinition<'static, K, V>,
        mut row: impl for<'r> FnMut(
            K::SelfType<'r>,
            V::SelfType<'r>,
            &mut dyn for<'p> FnMut(K::SelfType<'p>, V::SelfType<'p>) -> Result<(), Fault>,
        ) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        let old = self.from.open_table(table)?;
        let mut rows = old.iter()?;
        loop {
            let tx = begin(self.to)?;
            let mut n = 0;
            {
                let mut new = tx.open_table(table)?;
                for entry in rows.by_ref().take(TOGETHER) {
                    let (key, value) = entry?;
                    row(key.value(), value.value(), &mut |key, value| {
                        new.insert(key, value)?;
                        Ok(())
                    })?;
                    n += 1;
                }
            }
            tx.commit()?;
            if n < TOGETHER {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests;
