//! Reading: one state of the store for as long as somebody looks at it, whatever is written meanwhile.

use super::{
    CHANGED, Fault, HASHES, Id, LISTS, META, META_USED, Mark, Numbers, PRINTS, RECORDS, SEEN, Seen,
    TITLES,
    crowd::{CROWD, Rows},
    forgotten, guarded, has, number, pack, readable,
    renew::{Left, left},
    short, survived, with_id,
};
use crate::known::Known;
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use sift_core::{
    crowd,
    identity::{Print, contradict},
    record::{Hashes, Record},
    risk::Risk,
};
use sift_wire::id::InfoHash;
use std::{
    fmt,
    sync::{Arc, PoisonError, RwLock},
};

/// The open file, shared by the writer and all who read. It is closed after trouble with the disk or with what stands in
/// the file, until the writer opens it again.
#[derive(Clone)]
pub struct Shelf(Arc<RwLock<Option<Open>>>);

/// Closing works with the file as well.
struct Open(Option<Database>);

impl Drop for Open {
    fn drop(&mut self) {
        let _ = survived(|| drop(self.0.take()));
    }
}

impl fmt::Debug for Shelf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shelf")
    }
}

impl Shelf {
    pub(super) fn new(db: Database) -> Self {
        Self(Arc::new(RwLock::new(Some(Open(Some(db))))))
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
        if !self.is_open() {
            // Nobody waits for this: whoever reads meanwhile hears that it is closed
            let db = Open(Some(guarded(open)?));
            *self.0.write().unwrap_or_else(PoisonError::into_inner) = Some(db);
        }
        // Others read while this goes on
        self.look(work)
    }

    /// The store as the last commit left it.
    pub fn snapshot(&self) -> Result<Snapshot, Fault> {
        let tx = self.look(|db| Ok(db.begin_read()?))?;
        Ok(Snapshot {
            tx: Some(tx),
            shelf: self.clone(),
        })
    }

    /// After a panic the file is closed: what redb holds of it is not used on.
    fn look<T>(&self, work: impl FnOnce(&Database) -> Result<T, Fault>) -> Result<T, Fault> {
        let done = {
            let there = self.0.read().unwrap_or_else(PoisonError::into_inner);
            let db = there.as_ref().and_then(|open| open.0.as_ref());
            let db = db.ok_or(CLOSED)?;
            survived(|| work(db))
        };
        self.or_closed(done)
    }

    fn or_closed<T>(&self, done: Option<Result<T, Fault>>) -> Result<T, Fault> {
        done.unwrap_or_else(|| {
            self.close();
            Err(Fault::Damaged)
        })
    }
}

const CLOSED: Fault = Fault::Io(std::io::ErrorKind::NotConnected);

/// One state of the store.
pub struct Snapshot {
    tx: Option<ReadTransaction>,
    shelf: Shelf,
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = survived(|| drop(self.tx.take()));
    }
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
        let list = pack::open_list(id, list.value())?;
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

/// The hashes of the record under this id. `None` when it cannot be read or is not there.
pub(super) fn hashes(
    records: &impl ReadableTable<u64, &'static [u8]>,
    id: u64,
) -> Result<Option<Hashes>, Fault> {
    let row = records.get(id)?;
    Ok(row.and_then(|row| pack::hashes(id, row.value())))
}

/// All look-ups that lead to a torrent look whether it is the right one. One that asks for a single torrent and is led
/// elsewhere says that this is damage. One that asks for many leaves such a row out.
impl Snapshot {
    pub(super) fn read<T>(
        &self,
        work: impl FnOnce(&ReadTransaction) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let tx = self.tx.as_ref().ok_or(CLOSED)?;
        self.shelf.or_closed(survived(|| work(tx)))
    }

    /// Which torrent has this hash, as SHA-1 or as the front of a SHA-256.
    pub fn id(&self, hash: &InfoHash) -> Result<Option<Id>, Fault> {
        self.read(|tx| {
            let Some(id) = tx.open_table(HASHES)?.get(&hash.0)?.map(|id| id.value()) else {
                return Ok(None);
            };
            match hashes(&tx.open_table(RECORDS)?, id)? {
                Some(theirs) if has(&theirs, hash) => Ok(Some(Id(id))),
                _ => Err(Fault::Damaged),
            }
        })
    }

    /// Whether there is a torrent under this id, readable or not.
    pub fn has(&self, id: Id) -> Result<bool, Fault> {
        self.read(|tx| Ok(tx.open_table(RECORDS)?.get(id.0)?.is_some()))
    }

    pub fn record(&self, id: Id) -> Result<Option<Record>, Fault> {
        self.read(|tx| record(&tx.open_table(RECORDS)?, &tx.open_table(LISTS)?, id.0))
    }

    /// The signals of a torrent, with those that the others in the store bring (SPEC 5.3): what is shown of it, and what an
    /// index keeps a copy of. Worked out anew each time.
    pub fn risk(&self, id: Id) -> Result<Option<Risk>, Fault> {
        let record = self.record(id)?;
        record.map(|r| self.risk_of(&r)).transpose()
    }

    /// The same for a record that was read already.
    pub fn risk_of(&self, record: &Record) -> Result<Risk, Fault> {
        self.read(|tx| crowd::risk(record, &Rows(&tx.open_table(CROWD)?)))
    }

    /// `None` also for a torrent whose numbers were damaged and left out of a new file, until it is seen again.
    pub fn seen(&self, id: Id) -> Result<Option<Seen>, Fault> {
        self.read(|tx| seen(&tx.open_table(SEEN)?, id.0))
    }

    /// How many torrents there are.
    pub fn count(&self) -> Result<u64, Fault> {
        self.read(|tx| Ok(tx.open_table(RECORDS)?.len()?))
    }

    /// About how many bytes of the file are in use. The file is longer: redb doubles it up to 4 GiB, then adds 4 GiB at a
    /// time, and what was deleted is used again.
    pub fn used(&self) -> Result<u64, Fault> {
        self.read(|tx| number(&tx.open_table(META)?, META_USED))
    }

    /// The ids from this one on, at most so many. To go through all torrents, new ones for the index among them.
    pub fn ids(&self, from: Id, most: usize) -> Result<Vec<Id>, Fault> {
        self.read(|tx| {
            let table = tx.open_table(RECORDS)?;
            let rows = table.range(from.0..)?.take(most);
            rows.map(|row| Ok(Id(row?.0.value()))).collect()
        })
    }

    /// The torrents that claim a file with this identity, the oldest first, at most so many.
    pub fn claims(&self, identity: &Print, most: usize) -> Result<Vec<Claim>, Fault> {
        let key = short(identity);
        let (first, last): ([u8; 25], _) = (with_id(&key, 0), with_id(&key, u64::MAX));
        self.read(|tx| {
            let table = tx.open_table(PRINTS)?;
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
        })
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
                let Some(other) = readable(self.record(claim.id))?.flatten() else {
                    continue;
                };
                if mains(&other).contains(&identity) && !contradict(&own, &other, &identity) {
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
        self.read(|tx| {
            let (table, records) = (tx.open_table(TITLES)?, tx.open_table(RECORDS)?);
            let mut out = Vec::new();
            for row in table.range(&first..=&last)? {
                if out.len() >= most {
                    break;
                }
                let id = id_of(row?.0.value());
                let own = records.get(id)?.is_some_and(|row| {
                    let title = pack::open_record(id, row.value()).and_then(|(title, _)| title);
                    title.as_ref() == Some(key)
                });
                if own {
                    out.push(Id(id));
                }
            }
            Ok(out)
        })
    }

    /// What could not be read when this file was written out of another, and nobody was told of yet.
    pub fn left(&self) -> Result<Left, Fault> {
        self.read(|tx| left(&tx.open_table(META)?))
    }

    /// What an index that has all of this state notes in its own commit.
    pub fn mark(&self) -> Result<Mark, Fault> {
        self.read(|tx| {
            let now = Numbers::read(tx)?;
            Ok(Mark {
                store: now.store,
                next: now.next,
                change: now.change,
            })
        })
    }

    /// The torrents behind `after` that an index with this mark has and that were seen again, were deleted or may have other
    /// marks since, at most so many. Of a change that concerns many torrents it hears over several commits. New ones it
    /// finds with [`ids`](Self::ids) from [`Mark::next`] on.
    ///
    /// `None` when the index has to be built anew: it is not one of this store; it is ahead of it, since an older copy of
    /// the store was put back; or it is an older copy itself, and what changed after it was already forgotten.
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
        let forgotten = self.read(|tx| forgotten(&tx.open_table(META)?))?;
        // Not over what there is, or a wrong number would have it built anew for ever
        if since.change < forgotten.min(now.change) {
            return Ok(None);
        }
        let from = after.map_or(0, |id| id.0.saturating_add(1));
        if from >= since.next || most == 0 {
            return Ok(Some(Vec::new()));
        }
        self.read(|tx| {
            let mut out = Vec::new();
            for row in tx.open_table(CHANGED)?.range(from..since.next)? {
                let (id, change) = row?;
                if change.value() >= since.change {
                    out.push(Id(id.value()));
                }
                if out.len() >= most {
                    break;
                }
            }
            Ok(Some(out))
        })
    }

    /// All hashes in the form the crawler gets them. `salt` is drawn anew for each run: which other hashes the filter is
    /// wrong for then changes from run to run.
    pub fn known(&self, salt: [u64; 2]) -> Result<Known, Fault> {
        self.read(|tx| {
            let table = tx.open_table(HASHES)?;
            let mut known = Known::new(salt, table.len()?);
            for row in table.iter()? {
                known.insert(&InfoHash(*row?.0.value()));
            }
            Ok(known)
        })
    }
}

/// The id at the end of a key.
pub(super) fn id_of(key: &[u8]) -> u64 {
    key.last_chunk().map_or(0, |id| u64::from_be_bytes(*id))
}
