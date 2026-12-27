//! Reading: one state of the store for as long as somebody looks at it, whatever is written meanwhile.

use super::{
    CHANGED, Fault, HASHES, Id, LISTS, META, META_CHANGE, META_NEXT, META_STORE, META_USED, Mark,
    PRINTS, RECORDS, SEEN, Seen, TITLES, number, pack, short, with_id,
};
use crate::known::Known;
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use sift_core::{
    identity::{Print, contradict},
    record::Record,
};
use sift_wire::id::InfoHash;
use std::{
    fmt,
    sync::{Arc, PoisonError, RwLock},
};

/// The open file, shared by the writer and all who read. It is closed for a moment after trouble with the disk.
#[derive(Clone)]
pub struct Shelf(Arc<RwLock<Option<Database>>>);

impl fmt::Debug for Shelf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shelf")
    }
}

impl Shelf {
    pub(super) fn new(db: Database) -> Self {
        Self(Arc::new(RwLock::new(Some(db))))
    }

    pub(super) fn is_open(&self) -> bool {
        let there = self.0.read().unwrap_or_else(PoisonError::into_inner);
        there.is_some()
    }

    /// Closing ends the reading that goes on, with an error for whoever reads.
    pub(super) fn close(&self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// For the writer, who opens the file when it is closed.
    pub(super) fn with<T>(
        &self,
        open: impl FnOnce() -> Result<Database, Fault>,
        work: impl FnOnce(&Database) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        {
            let mut there = self.0.write().unwrap_or_else(PoisonError::into_inner);
            if there.is_none() {
                *there = Some(open()?);
            }
        }
        // Others read while this goes on
        let there = self.0.read().unwrap_or_else(PoisonError::into_inner);
        work(there.as_ref().ok_or(CLOSED)?)
    }

    /// The store as the last commit left it.
    pub fn snapshot(&self) -> Result<Snapshot, Fault> {
        let there = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let tx = there.as_ref().ok_or(CLOSED)?.begin_read()?;
        Ok(Snapshot { tx })
    }
}

const CLOSED: Fault = Fault::Io(std::io::ErrorKind::NotConnected);

/// One state of the store.
pub struct Snapshot {
    pub(super) tx: ReadTransaction,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snapshot")
    }
}

/// A torrent that says it has a file. **No proof that it does**: the hashes of a well-known file cost nothing to copy
/// (SPEC 5.1). So a number of these is a number of claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    pub id: Id,
    /// It is the largest file of that torrent.
    pub main: bool,
}

/// The record under this id, with its files.
pub(super) fn record(
    records: &impl ReadableTable<u64, &'static [u8]>,
    lists: &impl ReadableTable<u64, &'static [u8]>,
    id: u64,
) -> Result<Option<Record>, Fault> {
    let Some(row) = records.get(id)? else {
        return Ok(None);
    };
    let list = lists.get(id)?.ok_or(Fault::Damaged)?;
    let read = || {
        let (_, head) = pack::open_record(id, row.value())?;
        let list = pack::Unpacker::new().ok()?.list(id, list.value())?;
        Record::from_store(head, &list)
    };
    read().ok_or(Fault::Damaged).map(Some)
}

pub(super) fn seen(
    table: &impl ReadableTable<u64, &'static [u8]>,
    id: u64,
) -> Result<Option<Seen>, Fault> {
    let Some(row) = table.get(id)? else {
        return Ok(None);
    };
    pack::open_seen(id, row.value())
        .ok_or(Fault::Damaged)
        .map(Some)
}

impl Snapshot {
    /// Which torrent has this hash, as SHA-1 or as the front of a SHA-256.
    pub fn id(&self, hash: &InfoHash) -> Result<Option<Id>, Fault> {
        let table = self.tx.open_table(HASHES)?;
        let found = table.get(&hash.0)?;
        Ok(found.map(|id| Id(id.value())))
    }

    pub fn record(&self, id: Id) -> Result<Option<Record>, Fault> {
        record(
            &self.tx.open_table(RECORDS)?,
            &self.tx.open_table(LISTS)?,
            id.0,
        )
    }

    pub fn seen(&self, id: Id) -> Result<Option<Seen>, Fault> {
        seen(&self.tx.open_table(SEEN)?, id.0)
    }

    /// How many torrents there are.
    pub fn count(&self) -> Result<u64, Fault> {
        Ok(self.tx.open_table(RECORDS)?.len()?)
    }

    /// About how many bytes of the file are in use. The file is longer: redb doubles it up to 4 GiB, then adds 4 GiB at a
    /// time, and what was deleted is used again.
    pub fn used(&self) -> Result<u64, Fault> {
        number(&self.tx.open_table(META)?, META_USED)
    }

    /// The ids from this one on, at most so many. To go through all torrents, new ones for the index among them.
    pub fn ids(&self, from: Id, most: usize) -> Result<Vec<Id>, Fault> {
        let table = self.tx.open_table(RECORDS)?;
        let rows = table.range(from.0..)?.take(most);
        rows.map(|row| Ok(Id(row?.0.value()))).collect()
    }

    /// The torrents that claim a file with this identity, the oldest first, at most so many.
    pub fn claims(&self, identity: &Print, most: usize) -> Result<Vec<Claim>, Fault> {
        let key = short(identity);
        let (first, last): ([u8; 25], _) = (with_id(&key, 0), with_id(&key, u64::MAX));
        let table = self.tx.open_table(PRINTS)?;
        let rows = table.range(&first..=&last)?.take(most);
        rows.map(|row| {
            let (key, main) = row?;
            let id = Id(id_of(key.value()));
            Ok(Claim {
                id,
                main: main.value(),
            })
        })
        .collect()
    }

    /// The torrents that say they have the same main file as this one: its family (SPEC 8.7). At most so many claims are
    /// looked at for each of its identities.
    ///
    /// Without a hybrid that contradicts this one (5.1). And only those that share an identity with **this** torrent. A
    /// family of a family is none: a hybrid shares one identity with a v1 torrent and the other with a v2 torrent, and those
    /// two have nothing in common.
    pub fn same_main_file(&self, id: Id, most: usize) -> Result<Vec<Id>, Fault> {
        let Some(own) = self.record(id)? else {
            return Ok(Vec::new());
        };
        let mains = |r: &Record| {
            let of = r.identities.iter().filter(|i| i.file == r.derived.largest);
            // The hash of a whole file says nothing more than the identity beside it
            let of = of.map(|i| i.id);
            of.filter(|id| matches!(id, Print::V1(_) | Print::V2(_)))
                .collect::<Vec<_>>()
        };
        let mut out = Vec::new();
        for identity in mains(&own) {
            for claim in self.claims(&identity, most)? {
                if !claim.main || claim.id == id || out.contains(&claim.id) {
                    continue;
                }
                let other = self.record(claim.id)?.ok_or(Fault::Damaged)?;
                if !mains(&other).contains(&identity) {
                    return Err(Fault::Damaged);
                }
                if !contradict(&own, &other, &identity) {
                    out.push(claim.id);
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// The torrents of a title ([`Guesses::title_key`](sift_core::guess::Guesses::title_key)), the oldest first, at most
    /// so many. Candidates for a likely family or an odd one out: other seasons and other works of that name are among them.
    pub fn titled(&self, key: &[u8; 16], most: usize) -> Result<Vec<Id>, Fault> {
        let (first, last): ([u8; 24], _) = (with_id(key, 0), with_id(key, u64::MAX));
        let table = self.tx.open_table(TITLES)?;
        let rows = table.range(&first..=&last)?.take(most);
        rows.map(|row| Ok(Id(id_of(row?.0.value())))).collect()
    }

    /// What an index that has all of this state notes in its own commit.
    pub fn mark(&self) -> Result<Mark, Fault> {
        let meta = self.tx.open_table(META)?;
        Ok(Mark {
            store: number(&meta, META_STORE)?,
            next: number(&meta, META_NEXT)?,
            change: number(&meta, META_CHANGE)?,
        })
    }

    /// The torrents behind `after` that an index with this mark has and that were seen again or deleted since, at most so
    /// many. New ones it finds with [`ids`](Self::ids) from [`Mark::next`] on.
    ///
    /// `None` when the index is not one of this store or is ahead of it, since an older copy was put back: then it has to
    /// be built anew.
    pub fn changed(
        &self,
        since: &Mark,
        after: Option<Id>,
        most: usize,
    ) -> Result<Option<Vec<Id>>, Fault> {
        let now = self.mark()?;
        if since.store != now.store || since.next > now.next || since.change > now.change {
            return Ok(None);
        }
        let from = after.map_or(0, |id| id.0.saturating_add(1));
        if from >= since.next || most == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut out = Vec::new();
        for row in self.tx.open_table(CHANGED)?.range(from..since.next)? {
            let (id, change) = row?;
            if change.value() >= since.change {
                out.push(Id(id.value()));
            }
            if out.len() >= most {
                break;
            }
        }
        Ok(Some(out))
    }

    /// All hashes in the form the crawler gets them. `salt` is drawn anew for each run: which other hashes the filter is
    /// wrong for then changes from run to run.
    pub fn known(&self, salt: [u64; 2]) -> Result<Known, Fault> {
        let table = self.tx.open_table(HASHES)?;
        let mut known = Known::new(salt, table.len()?);
        for row in table.iter()? {
            known.insert(&InfoHash(*row?.0.value()));
        }
        Ok(known)
    }
}

/// The id at the end of a key.
fn id_of(key: &[u8]) -> u64 {
    key.last_chunk().map_or(0, |id| u64::from_be_bytes(*id))
}
