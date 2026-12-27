//! The record store (SPEC 8.6): every torrent that Sift keeps, in one redb file.
//!
//! **What can get in.** A torrent only as a [`Record`], which nothing but the filter's yes makes in the crawler and which
//! the pipe checks once more, and what was seen of it only as a [`Sighting`], which has three small numbers. There is no
//! way in for a name, a hash that was refused, or the address of a node or a peer:
//!
//! ```compile_fail,E0308
//! fn add(store: &mut sift_store::records::Store, sighting: sift_store::records::Sighting) {
//!     let _ = store.add("a name", sighting, 0);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! use std::net::Ipv4Addr;
//! let _ = sift_store::records::Sighting { times: 1, nodes: Ipv4Addr::LOCALHOST, peers: None };
//! ```
//!
//! ```compile_fail,E0308
//! // Nor as a number: an address has 32 bits
//! let _ = sift_store::records::Sighting { times: 1, nodes: 0x7f00_0001_u32, peers: None };
//! ```
//!
//! **One writer.** What is added waits in memory until [`Store::commit`] puts all of it into one transaction, so a kill at
//! any point loses what was not committed and nothing else. After an error the file is closed, what waits is kept, and the
//! next commit opens the file anew: redb wants that after any trouble with the disk. A commit that said it failed may have
//! reached the disk all the same, so each has a number, and none is done twice.
//!
//! **Ids** count up and are never used again. The index learns of new torrents by the id it has come to.
//!
//! **What is read back is not believed.** Each value has a short seal over its id and its bytes, and a record is held to
//! everything that one from the pipe is held to. redb itself trusts a file that was closed well. What does not fit is
//! [`Fault::Damaged`], and never half a record.
//!
//! Nothing here opens a file. The keeper hands over something that can be read and written ([`Backend`]).

mod pack;
mod read;
mod renew;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use read::{Claim, Shelf, Snapshot};
pub use redb::{BackendError, StorageBackend as Backend, backends::FileBackend};
pub use renew::{make, renew};

use pack::Packer;
use redb::{Database, ReadableTable, Table, TableDefinition, WriteTransaction};
use sift_core::{
    identity::Print,
    record::{Hashes, Record, Stored},
};
use sift_wire::id::InfoHash;
use std::{collections::BTreeMap, fmt, io};

/// The form of all that is below, `Record::to_store`, the title key and the dictionary. Any change to one of them that an
/// older Sift could not read, or that makes other bytes of the same torrent, needs the next number and a step in `renew`.
pub const SCHEMA: u64 = 1;

/// The numbers of the store itself, by the names below.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Both hashes of a hybrid lead to it.
const HASHES: TableDefinition<&[u8; 20], u64> = TableDefinition::new("hashes");
const RECORDS: TableDefinition<u64, &[u8]> = TableDefinition::new("records");
const LISTS: TableDefinition<u64, &[u8]> = TableDefinition::new("lists");
const SEEN: TableDefinition<u64, &[u8]> = TableDefinition::new("seen");
/// The key of a title and an id. Which torrents have it is the range that begins with it.
const TITLES: TableDefinition<&[u8; 24], ()> = TableDefinition::new("titles");
/// The kind of a file's identity, its first 16 bytes and an id; and whether that is the torrent's main file.
const PRINTS: TableDefinition<&[u8; 25], bool> = TableDefinition::new("prints");
/// Torrents that were seen again or deleted, with the number of the last change to each, until the index has it.
const CHANGED: TableDefinition<u64, u64> = TableDefinition::new("changed");

const META_SCHEMA: &str = "schema";
/// Which store this is, so that an index of another one is noticed.
const META_STORE: &str = "store";
const META_NEXT: &str = "next id";
const META_CHANGE: &str = "next change";
const META_BATCH: &str = "last commit";
/// Bytes in use, as [`room`] counts them.
const META_USED: &str = "used";

/// What redb may keep of the file in memory. Reading and writing are much slower with less, which 5 torrents a second do
/// not notice.
const CACHE: usize = 16 << 20;
/// What may wait for a commit. One record more may be in it, since it is looked at before a record is taken in.
pub const MAX_WAITING: usize = 16 << 20;
/// What something that waits takes beside its bytes, at most.
const EACH: usize = 256;

/// The start of 2026. A clock that says less was never set.
const CLOCK_IS_SET: u64 = 1_767_225_600;

/// A torrent in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(pub u64);

/// What the crawler can say of a hash that it heard again: only numbers, and each too small for an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sighting {
    /// How often a node gave it as a sample.
    pub times: u16,
    /// How many of the nodes had not given it before, as far as the crawler knows.
    pub nodes: u16,
    /// How many different peers it was told of, if it asked.
    pub peers: Option<u16>,
}

/// What was seen of a torrent. Times in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub first: u64,
    pub last: u64,
    pub times: u32,
    /// Different nodes. After a restart the crawler has forgotten which it knew, so one can count again.
    pub nodes: u32,
    pub peers: Option<Peers>,
}

/// A number of peers and when it was said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peers {
    pub count: u16,
    pub at: u64,
}

impl Seen {
    fn new(s: Sighting, at: u64) -> Self {
        let at = at.max(CLOCK_IS_SET);
        let mut seen = Self {
            first: at,
            last: at,
            times: 0,
            nodes: 0,
            peers: None,
        };
        seen.add(s, at);
        seen
    }

    fn add(&mut self, s: Sighting, at: u64) {
        self.times = self.times.saturating_add(s.times.into());
        self.nodes = self.nodes.saturating_add(s.nodes.into());
        // A clock that was never set says nothing. One that went back does, or one wrong time would stay for ever
        let at = if at < CLOCK_IS_SET { self.last } else { at };
        (self.first, self.last) = (self.first.min(at), at);
        if let Some(count) = s.peers {
            self.peers = Some(Peers { count, at });
        }
    }
}

/// Why the store cannot go on. No case has room for anything that is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The disk: worth another try.
    Io(io::ErrorKind),
    /// What stands there is not what Sift wrote.
    Damaged,
    /// Written by a newer Sift.
    Newer,
    /// Written by an older Sift, and to be renewed.
    Older,
    /// Another process has it open.
    InUse,
}

impl Fault {
    /// Whether trying again can help.
    pub fn may_pass(self) -> bool {
        matches!(self, Fault::Io(_))
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Io(kind) => kind.fmt(f),
            Fault::Damaged => f.write_str("damaged"),
            Fault::Newer => f.write_str("written by a newer Sift"),
            Fault::Older => f.write_str("written by an older Sift"),
            Fault::InUse => f.write_str("in use by another process"),
        }
    }
}

impl std::error::Error for Fault {}

impl From<redb::Error> for Fault {
    /// Drops the text, which can name a table but might one day name more.
    fn from(e: redb::Error) -> Self {
        use redb::Error as E;
        match e {
            E::Io(e) => match e.kind() {
                // Not a file of redb, and one that is shorter than it says
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => Fault::Damaged,
                kind => Fault::Io(kind),
            },
            E::DatabaseAlreadyOpen => Fault::InUse,
            E::Backend(_)
            | E::Unsupported
            | E::PreviousIo
            | E::DatabaseClosed
            | E::LockPoisoned(_) => Fault::Io(io::ErrorKind::Other),
            _ => Fault::Damaged,
        }
    }
}

macro_rules! faults {
    ($($of:ident)*) => { $(impl From<redb::$of> for Fault {
        fn from(e: redb::$of) -> Self {
            redb::Error::from(e).into()
        }
    })* };
}
faults!(StorageError TableError TransactionError CommitError DatabaseError);

/// The file, whatever it is made of.
#[derive(Debug)]
pub(crate) struct Disk(pub Box<dyn Backend>);

/// All of it, so that a file keeps its locks.
impl Backend for Disk {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0.set_len(len)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.0.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.0.write(offset, data)
    }
    fn close(&self) -> Result<(), BackendError> {
        self.0.close()
    }
    fn try_lock_range(&self, start: Bound, end: Bound) -> Result<bool, BackendError> {
        self.0.try_lock_range(start, end)
    }
    fn try_lock_shared_range(&self, start: Bound, end: Bound) -> Result<bool, BackendError> {
        self.0.try_lock_shared_range(start, end)
    }
    fn lock_range(&self, start: Bound, end: Bound) -> Result<(), BackendError> {
        self.0.lock_range(start, end)
    }
    fn lock_shared_range(&self, start: Bound, end: Bound) -> Result<(), BackendError> {
        self.0.lock_shared_range(start, end)
    }
    fn unlock_range(&self, start: Bound, end: Bound) -> Result<(), BackendError> {
        self.0.unlock_range(start, end)
    }
    fn query_lock_range(&self, start: Bound, end: Bound) -> Result<bool, BackendError> {
        self.0.query_lock_range(start, end)
    }
}

type Bound = std::ops::Bound<u64>;

/// Opens the file: at the start, and again after an error.
pub type Opener = Box<dyn FnMut() -> io::Result<Box<dyn Backend>> + Send>;

fn open(backend: Box<dyn Backend>) -> Result<Database, Fault> {
    open_with(backend, false)
}

/// Reads the whole file first and holds each page to its checksum. Only this finds all damage: redb trusts a file that was
/// closed well, and may end the process at one that was changed since.
fn open_checked(backend: Box<dyn Backend>) -> Result<Database, Fault> {
    open_with(backend, true)
}

fn open_with(backend: Box<dyn Backend>, check: bool) -> Result<Database, Fault> {
    // redb would begin a new store in an empty file. Sift makes one under another name, so this one was cut off
    let len = backend.len().map_err(redb::StorageError::from)?;
    if len == 0 {
        return Err(Fault::Damaged);
    }
    Ok(Database::builder()
        .set_cache_size(CACHE)
        .set_check_integrity_on_open(check)
        .create_with_backend(Disk(backend))?)
}

fn begin(db: &Database) -> Result<WriteTransaction, Fault> {
    let mut tx = db.begin_write()?;
    // Else redb reads the whole file after a kill before it opens
    tx.set_quick_repair(true);
    Ok(tx)
}

/// How far an index has come in a store. It keeps this in each commit of its own, tells the store after it
/// ([`Store::indexed`]), and asks from there when it starts ([`Snapshot::changed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    store: u64,
    /// The first id it does not have.
    next: u64,
    /// The first change it does not have.
    change: u64,
}

impl Mark {
    pub fn bytes(&self) -> [u8; 24] {
        let mut out = [0; 24];
        for (to, n) in out.chunks_mut(8).zip([self.store, self.next, self.change]) {
            to.copy_from_slice(&n.to_le_bytes());
        }
        out
    }

    pub fn read(bytes: &[u8]) -> Option<Self> {
        let (numbers, []) = bytes.as_chunks::<8>() else {
            return None;
        };
        let [store, next, change] = *numbers else {
            return None;
        };
        let [store, next, change] = [store, next, change].map(u64::from_le_bytes);
        Some(Self {
            store,
            next,
            change,
        })
    }

    /// The first id the index does not have. Those from here on are new to it.
    pub fn next(&self) -> Id {
        Id(self.next)
    }
}

/// A record on its way in, already in the form it is stored in.
struct New {
    hashes: Hashes,
    head: Vec<u8>,
    list: Vec<u8>,
    title: Option<[u8; 16]>,
    prints: Vec<([u8; 17], bool)>,
    sighting: Sighting,
    at: u64,
}

enum Change {
    Add(Box<New>),
    Sight(InfoHash, Sighting, u64),
    Delete(InfoHash),
    Indexed(Mark),
}

impl Change {
    fn bytes(&self) -> usize {
        EACH + match self {
            Change::Add(new) => new.head.len() + new.list.len() + size_of_val(&new.prints[..]),
            _ => 0,
        }
    }
}

/// What a commit came to, in numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Done {
    pub added: u32,
    pub sighted: u32,
    /// Sightings of a hash that is not there: it was deleted, or the crawler's filter took it for another one.
    pub unknown: u32,
    pub deleted: u32,
    /// Records that share one of their hashes with a stored torrent and not the other. Both cannot be true, and the one
    /// that was first stays.
    pub clashes: u32,
}

impl Done {
    /// Both together.
    pub fn and(self, more: Done) -> Done {
        Done {
            added: self.added + more.added,
            sighted: self.sighted + more.sighted,
            unknown: self.unknown + more.unknown,
            deleted: self.deleted + more.deleted,
            clashes: self.clashes + more.clashes,
        }
    }
}

/// Why something was not taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Not {
    /// There is no room for more to wait. Whoever has a record has to hold it until a commit went well.
    Full,
    /// A record that neither the parser nor the pipe can make. It could not be read back.
    Sound,
}

/// The store for its one writer.
pub struct Store {
    shelf: Shelf,
    opener: Opener,
    packer: Packer,
    waiting: Vec<Change>,
    bytes: usize,
    /// How many of `waiting` were in a try that went wrong at its very end.
    tried: usize,
    /// What that try came to, if it reached the disk after all.
    perhaps: Done,
    /// What reached the disk and was not told yet.
    untold: Done,
    /// The number of the next commit. It has the same one until it went well.
    batch: u64,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store")
    }
}

impl Store {
    /// Opens a store that is there. [`make`] makes one, and [`renew`] one out of an older.
    pub fn open(mut opener: Opener) -> Result<Self, Fault> {
        let db = open(opener()?)?;
        let batch = {
            let tx = begin(&db)?;
            let meta = tx.open_table(META)?;
            match number(&meta, META_SCHEMA)? {
                SCHEMA => {}
                0..SCHEMA => return Err(Fault::Older),
                _ => return Err(Fault::Newer),
            }
            // All that is needed is there
            tx.open_table(HASHES)?;
            tx.open_table(RECORDS)?;
            tx.open_table(LISTS)?;
            tx.open_table(SEEN)?;
            tx.open_table(TITLES)?;
            tx.open_table(PRINTS)?;
            tx.open_table(CHANGED)?;
            for name in [META_STORE, META_NEXT, META_CHANGE, META_USED] {
                number(&meta, name)?;
            }
            number(&meta, META_BATCH)? + 1
        };
        Ok(Self {
            shelf: Shelf::new(db),
            opener,
            packer: Packer::new()?,
            waiting: Vec::new(),
            bytes: 0,
            tried: 0,
            perhaps: Done::default(),
            untold: Done::default(),
            batch,
        })
    }

    /// For those who read. It goes on after an error, once the file is open again.
    pub fn shelf(&self) -> Shelf {
        self.shelf.clone()
    }

    /// Takes in a torrent, or a sighting when it is there already. `at` is in seconds since 1970, here and below.
    pub fn add(&mut self, record: &Record, sighting: Sighting, at: u64) -> Result<(), Not> {
        self.room()?;
        // Read back at once: a row that no later read accepts would be found when it is too late
        let sound = |s: &Stored| Record::from_store(&s.head, &s.list).as_ref() == Some(record);
        let stored = record.to_store().filter(sound).ok_or(Not::Sound)?;
        let new = New {
            hashes: record.hashes,
            head: stored.head,
            list: self.packer.pack(stored.list),
            title: record.derived.guesses.title_key(),
            prints: prints(record),
            sighting,
            at,
        };
        self.push(Change::Add(Box::new(new)));
        Ok(())
    }

    /// Notes that a torrent was heard of again, under either of its hashes.
    pub fn sight(&mut self, hash: InfoHash, sighting: Sighting, at: u64) -> Result<(), Not> {
        self.room()?;
        self.push(Change::Sight(hash, sighting, at));
        Ok(())
    }

    /// Takes a torrent out, under either of its hashes. Always, since what has to go must go.
    ///
    /// **Its bytes can stay in the file** until redb uses their pages for something else. Only [`renew`] leaves nothing.
    pub fn delete(&mut self, hash: InfoHash) {
        self.push(Change::Delete(hash));
    }

    /// The index has everything up to there.
    pub fn indexed(&mut self, mark: Mark) {
        self.push(Change::Indexed(mark));
    }

    fn room(&self) -> Result<(), Not> {
        if self.bytes >= MAX_WAITING {
            return Err(Not::Full);
        }
        Ok(())
    }

    fn push(&mut self, change: Change) {
        self.bytes += change.bytes();
        self.waiting.push(change);
    }

    /// Whether anything waits for a commit.
    pub fn waits(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Makes all that waits durable, or nothing of it.
    ///
    /// After an error it still waits here, and the next call opens the file and tries again. Until then nobody can read.
    /// The numbers are of all that became durable since the last call that went well.
    pub fn commit(&mut self) -> Result<Done, Fault> {
        if self.waiting.is_empty() && self.shelf.is_open() {
            return Ok(Done::default());
        }
        let done = self.try_commit();
        match done {
            Ok(_) => {
                self.waiting = Vec::new();
                self.bytes = 0;
                self.tried = 0;
                self.untold = Done::default();
                self.batch += 1;
            }
            Err(_) => self.shelf.close(),
        }
        done
    }

    fn try_commit(&mut self) -> Result<Done, Fault> {
        let Self {
            shelf,
            opener,
            waiting,
            tried,
            perhaps,
            untold,
            batch,
            bytes,
            ..
        } = self;
        shelf.with(
            || open(opener()?),
            |db| {
                let tx = begin(db)?;
                let last = number(&tx.open_table(META)?, META_BATCH)?;
                if last >= *batch {
                    // The last try reached the disk, although it said it had not. More may have come since
                    waiting.drain(..*tried);
                    *bytes = waiting.iter().map(Change::bytes).sum();
                    (*tried, *batch) = (0, last + 1);
                    *untold = untold.and(std::mem::take(perhaps));
                }
                let done = Writing::new(&tx)?.all(waiting, *batch)?;
                (*tried, *perhaps) = (waiting.len(), done);
                tx.commit()?;
                Ok(untold.and(done))
            },
        )
    }

    /// Closes the file for as long as `work` takes, which can then put another in its place: this store, written anew. The
    /// next [`commit`](Self::commit) opens it, also when nothing waits.
    pub fn closed_for<T>(&mut self, work: impl FnOnce() -> T) -> T {
        self.shelf.close();
        work()
    }

    /// Ends all reading and closes the file.
    pub fn close(self) {
        self.shelf.close();
    }
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Self {
        Fault::Io(e.kind())
    }
}

/// What finds a torrent by its files, each once: the kind, the first 16 bytes, and whether it is the main file's.
fn prints(r: &Record) -> Vec<([u8; 17], bool)> {
    let mut all = BTreeMap::new();
    for i in &r.identities {
        *all.entry(short(&i.id)).or_default() |= i.file == r.derived.largest;
    }
    all.into_iter().collect()
}

/// Of a hash that is longer, 16 bytes find it as well. The record has all of it.
fn short(id: &Print) -> [u8; 17] {
    let mut out = [id.kind(); 17];
    out[1..].copy_from_slice(&id.bytes()[..16]);
    out
}

/// Something and an id behind it, so that all ids of it stand together and in order.
fn with_id<const N: usize, const M: usize>(of: &[u8; N], id: u64) -> [u8; M] {
    const { assert!(N + 8 == M) };
    let mut out = [0; M];
    out[..N].copy_from_slice(of);
    out[N..].copy_from_slice(&id.to_be_bytes());
    out
}

fn number(meta: &impl ReadableTable<&'static str, u64>, name: &str) -> Result<u64, Fault> {
    Ok(meta.get(name)?.ok_or(Fault::Damaged)?.value())
}

/// One transaction and its tables.
struct Writing<'t> {
    meta: Table<'t, &'static str, u64>,
    hashes: Table<'t, &'static [u8; 20], u64>,
    records: Table<'t, u64, &'static [u8]>,
    lists: Table<'t, u64, &'static [u8]>,
    seen: Table<'t, u64, &'static [u8]>,
    titles: Table<'t, &'static [u8; 24], ()>,
    prints: Table<'t, &'static [u8; 25], bool>,
    changed: Table<'t, u64, u64>,
    next: u64,
    change: u64,
    used: u64,
}

impl<'t> Writing<'t> {
    fn new(tx: &'t WriteTransaction) -> Result<Self, Fault> {
        let meta = tx.open_table(META)?;
        Ok(Self {
            next: number(&meta, META_NEXT)?,
            change: number(&meta, META_CHANGE)?,
            used: number(&meta, META_USED)?,
            meta,
            hashes: tx.open_table(HASHES)?,
            records: tx.open_table(RECORDS)?,
            lists: tx.open_table(LISTS)?,
            seen: tx.open_table(SEEN)?,
            titles: tx.open_table(TITLES)?,
            prints: tx.open_table(PRINTS)?,
            changed: tx.open_table(CHANGED)?,
        })
    }

    fn all(mut self, waiting: &[Change], batch: u64) -> Result<Done, Fault> {
        let mut done = Done::default();
        for change in waiting {
            match change {
                Change::Add(new) => self.add(new, &mut done)?,
                Change::Sight(hash, sighting, at) => {
                    let id = self.hashes.get(&hash.0)?.map(|id| id.value());
                    match id {
                        Some(id) => self.sight(id, *sighting, *at, &mut done)?,
                        None => done.unknown += 1,
                    }
                }
                Change::Delete(hash) => self.delete(hash, &mut done)?,
                Change::Indexed(mark) => {
                    if mark.store == number(&self.meta, META_STORE)? {
                        self.changed.retain(|_, change| change >= mark.change)?;
                    }
                }
            }
        }
        for (name, n) in [
            (META_NEXT, self.next),
            (META_CHANGE, self.change),
            (META_USED, self.used),
            (META_BATCH, batch),
        ] {
            self.meta.insert(name, n)?;
        }
        Ok(done)
    }

    fn add(&mut self, new: &New, done: &mut Done) -> Result<(), Fault> {
        let both = [Some(new.hashes.key()), new.hashes.other()];
        let mut there = Vec::new();
        for hash in both.iter().flatten() {
            there.extend(self.hashes.get(&hash.0)?.map(|id| id.value()));
        }
        if let Some(id) = there.first().copied() {
            if self.record(id)?.hashes == new.hashes {
                return self.sight(id, new.sighting, new.at, done);
            }
            done.clashes += 1;
            return Ok(());
        }
        let id = self.next;
        self.next += 1;
        let record = pack::record(id, new.title, &new.head);
        let list = pack::list(id, &new.list);
        let seen = pack::seen(id, &Seen::new(new.sighting, new.at));
        self.used += room(
            &record,
            &list,
            both.iter().flatten().count(),
            new.title,
            new.prints.len(),
        );
        for hash in both.iter().flatten() {
            self.hashes.insert(&hash.0, id)?;
        }
        self.records.insert(id, &record[..])?;
        self.lists.insert(id, &list[..])?;
        self.seen.insert(id, &seen[..])?;
        if let Some(title) = &new.title {
            self.titles.insert(&with_id(title, id), ())?;
        }
        for (identity, main) in &new.prints {
            self.prints.insert(&with_id(identity, id), main)?;
        }
        done.added += 1;
        Ok(())
    }

    fn record(&self, id: u64) -> Result<Record, Fault> {
        read::record(&self.records, &self.lists, id)?.ok_or(Fault::Damaged)
    }

    fn sight(&mut self, id: u64, s: Sighting, at: u64, done: &mut Done) -> Result<(), Fault> {
        let mut seen = read::seen(&self.seen, id)?.ok_or(Fault::Damaged)?;
        seen.add(s, at);
        self.seen.insert(id, &pack::seen(id, &seen)[..])?;
        self.note(id)?;
        done.sighted += 1;
        Ok(())
    }

    fn delete(&mut self, hash: &InfoHash, done: &mut Done) -> Result<(), Fault> {
        let Some(id) = self.hashes.get(&hash.0)?.map(|id| id.value()) else {
            return Ok(());
        };
        let record = self.record(id)?;
        let both = [Some(record.hashes.key()), record.hashes.other()];
        // A hash that leads to a torrent which does not have it
        if !both.contains(&Some(*hash)) {
            return Err(Fault::Damaged);
        }
        let prints = prints(&record);
        let row = self.records.remove(id)?.ok_or(Fault::Damaged)?;
        let list = self.lists.remove(id)?.ok_or(Fault::Damaged)?;
        let (title, _) = pack::open_record(id, row.value()).ok_or(Fault::Damaged)?;
        let less = room(
            row.value(),
            list.value(),
            both.iter().flatten().count(),
            title,
            prints.len(),
        );
        drop((row, list));
        self.used = self.used.saturating_sub(less);
        for hash in both.iter().flatten() {
            self.hashes.remove(&hash.0)?;
        }
        self.seen.remove(id)?;
        if let Some(title) = &title {
            self.titles.remove(&with_id(title, id))?;
        }
        for (identity, _) in &prints {
            self.prints.remove(&with_id(identity, id))?;
        }
        self.note(id)?;
        done.deleted += 1;
        Ok(())
    }

    /// For the index. New torrents are not noted: it finds them by their ids.
    fn note(&mut self, id: u64) -> Result<(), Fault> {
        self.changed.insert(id, self.change)?;
        self.change += 1;
        Ok(())
    }
}

/// About how many bytes of the file a torrent takes, free places within pages included. redb can only say what is in use
/// by reading the whole file. Held to what it says then by a test.
fn room(record: &[u8], list: &[u8], hashes: usize, title: Option<[u8; 16]>, prints: usize) -> u64 {
    // Rows that come in the order of their ids fill the pages
    let in_order = [record.len(), SEEN_ROW, list.len()]
        .map(row)
        .iter()
        .sum::<usize>();
    // Others leave a third of each free
    let anywhere = 28 * hashes + 24 * usize::from(title.is_some()) + 26 * prints;
    (in_order + anywhere * 3 / 2) as u64
}

const SEEN_ROW: usize = 20;
const PAGE: usize = 4096;

/// A row by an id: its share of a page that holds as many of its length as fit. One that does not fit beside another has
/// pages of its own, in powers of two.
fn row(len: usize) -> usize {
    let len = len + 16;
    if len > PAGE / 2 {
        len.next_power_of_two().max(PAGE)
    } else {
        PAGE / (PAGE / len)
    }
}

#[cfg(test)]
mod tests;
