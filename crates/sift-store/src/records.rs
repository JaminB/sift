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
//! **Ids** count up and are never used again, but for the last ones when the next number was damaged ([`Numbers`]). The index learns of new torrents by the id it has come to.
//!
//! **What is read back is not believed.** Each value has a short seal over its id and its bytes, and a record is held to
//! everything that one from the pipe is held to. What does not fit is [`Fault::Damaged`], and never half a record.
//!
//! **Damage does not hold up the rest.** A torrent whose rows cannot be read can still be deleted. When it
//! is met again it is stored anew, and a new file leaves it out. redb itself trusts a file that was closed well and can
//! panic at one that was changed since. That panic is caught ([`survived`]) and is damage like any other, after which
//! the file is closed and has to be opened again. When it runs out of stack, which it can too, the process ends.
//!
//! Nothing here opens a file. The keeper hands over something that can be read and written ([`Backend`]).

pub(crate) mod crowd;
mod pack;
mod read;
mod renew;
mod tally;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use read::{Claim, Shelf, Snapshot};
pub use redb::{BackendError, StorageBackend as Backend, backends::FileBackend};
pub use renew::{Left, make, renew};

use crowd::{CROWD, Key, Others};
use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, Table, TableDefinition, Value,
    WriteTransaction,
};
use sha2::{Digest, Sha256};
use sift_core::{
    caught::caught,
    crowd::Row,
    identity::Print,
    record::{Hashes, Record, Stored},
};
use sift_wire::id::InfoHash;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};
use tally::TALLY;

/// The form of all that is below, `Record::to_store`, the title key and how lists are packed. Any change to one of them that an
/// older Sift could not read, or that makes other bytes of the same torrent, needs the next number and a step in `renew`.
/// So does one of [`sift_core::crowd::rows`], or a torrent that goes would leave some of its rows behind.
pub const SCHEMA: u64 = 3;

/// The numbers of the store itself, by the names below.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Both hashes of a hybrid lead to it. Whoever changes a row changes the sum beside it too (`tally.rs`).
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
/// Bytes in use, as [`in_order`] and [`Rows::room`] count them.
const META_USED: &str = "used";
/// Over the store's number and the two next ones ([`check`]). They have no other seal, and a wrong one would lose something.
const META_CHECK: &str = "check of the numbers";
/// The change up to which the rows of `changed` were given away, since an index said that it has them. Not there when none
/// were. An index with an older mark than that cannot be told what it missed.
const META_FORGOTTEN: &str = "changes forgotten";
/// How far the round is in which an index is told of all torrents (`crowd.rs`). Not there when there is none.
const META_ROUND: &str = "round";
/// What was left out of this file when it was written, until that was told. Not there when it is nothing.
const META_LEFT: [&str; 2] = ["left out: torrents", "left out: sightings"];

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
    /// In how many answers it was a sample. One answer counts once, however often it says it.
    pub times: u16,
    /// How many different nodes those were of. The crawler tells them apart while it has the torrent in memory, and up to 16.
    /// Of one that is stored already it cannot, and says 0 (SPEC 7).
    pub nodes: u16,
    /// How many peers one node named, if it was asked. A claim, and no count of the swarm.
    pub peers: Option<u16>,
}

/// What was seen of a torrent. Times in seconds since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub first: u64,
    pub last: u64,
    pub times: u32,
    /// At least so many different nodes: the most that were told apart at one time. A sum would count some twice.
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
        self.nodes = self.nodes.max(s.nodes.into());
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

/// Runs what works with redb. `None` if that panicked: what it worked with is then in no known state and is not used again.
/// Only what is redb's may be in here, and all of the store's work with it is.
fn survived<T>(work: impl FnOnce() -> T) -> Option<T> {
    caught(work)
}

fn guarded<T>(work: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
    survived(work).unwrap_or(Err(Fault::Damaged))
}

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

    /// For an index that has as many changes as this, and only the torrents before this id.
    pub fn before(self, next: Id) -> Self {
        Self {
            next: next.0.min(self.next),
            ..self
        }
    }

    /// For an index that has the torrents of this one, but only the changes of that one.
    pub fn with_changes_of(self, older: &Self) -> Self {
        Self {
            change: older.change.min(self.change),
            ..self
        }
    }
}

/// A record on its way in, already in the form it is stored in.
struct New {
    hashes: Hashes,
    head: Vec<u8>,
    list: Vec<u8>,
    title: Option<[u8; 16]>,
    prints: Vec<([u8; 17], bool)>,
    crowd: Vec<Row>,
    sighting: Sighting,
    at: u64,
}

enum Change {
    Add(Box<New>),
    Sight(InfoHash, Sighting, u64),
    Delete(InfoHash),
    /// The same by its id.
    Drop(Id),
    /// Somebody heard what was left out of this file.
    LeftIsTold,
    Indexed(Mark),
}

impl Change {
    fn bytes(&self) -> usize {
        EACH + match self {
            Change::Add(new) => {
                new.head.len()
                    + new.list.len()
                    + size_of_val(&new.prints[..])
                    + size_of_val(&new.crowd[..])
            }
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
    /// Hashes and ids to delete that led to nothing. For an id that means it is not there. For a hash it does not in a
    /// damaged file: the row that led to a torrent can be lost together with its sum, or the torrent cannot be read and its
    /// row is lost. Then only its id reaches it.
    pub missing: u32,
    /// Records that share one of their hashes with a stored torrent and not the other. Both cannot be true, and the one
    /// that was first stays.
    pub clashes: u32,
    /// Torrents and numbers of sightings that could not be read any more. A torrent goes when it is deleted or met again,
    /// and its numbers begin anew.
    pub damaged: u32,
    /// How often all rows that lead from hashes to torrents were made anew, since some were damaged. For the log.
    pub mended: u32,
}

impl Done {
    /// Both together.
    pub fn and(self, more: Done) -> Done {
        Done {
            added: self.added + more.added,
            sighted: self.sighted + more.sighted,
            unknown: self.unknown + more.unknown,
            deleted: self.deleted + more.deleted,
            missing: self.missing + more.missing,
            clashes: self.clashes + more.clashes,
            damaged: self.damaged + more.damaged,
            mended: self.mended + more.mended,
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
    /// The index was not yet told of all torrents whose marks changed.
    behind: bool,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Store")
    }
}

impl Store {
    /// Opens a store that is there. [`make`] makes one, and [`renew`] one out of an older.
    pub fn open(opener: Opener) -> Result<Self, Fault> {
        guarded(|| Self::opened(opener))
    }

    fn opened(mut opener: Opener) -> Result<Self, Fault> {
        let db = open(opener()?)?;
        let (batch, behind) = {
            // Only reads: a table that is missing would else be made, and a newer Sift's store written to
            let tx = db.begin_read()?;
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
            tx.open_table(CROWD)?;
            tx.open_table(TALLY)?;
            let behind = meta.get(META_ROUND)?.is_some();
            for name in [META_STORE, META_NEXT, META_CHANGE, META_USED] {
                number(&meta, name)?;
            }
            (number(&meta, META_BATCH)? + 1, behind)
        };
        Ok(Self {
            shelf: Shelf::new(db),
            opener,
            waiting: Vec::new(),
            bytes: 0,
            tried: 0,
            perhaps: Done::default(),
            untold: Done::default(),
            batch,
            behind,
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
            list: pack::pack(&stored.list),
            title: record.derived.guesses.title_key(),
            prints: prints(record),
            crowd: sift_core::crowd::rows(record),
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

    /// Takes a torrent out, under either of its hashes. There is always room for this. Rows that lead to it and got lost are
    /// noticed, but **not all damage is: it can miss one, or take out one of two copies** ([`Done::missing`]). What must go
    /// for certain goes by its id.
    ///
    /// **Its bytes can stay in the file** until redb uses their pages for something else. Only [`renew`] leaves nothing.
    pub fn delete(&mut self, hash: InfoHash) {
        self.push(Change::Delete(hash));
    }

    /// The same by its id: for whoever goes through all torrents and meets one that cannot be read, so has no hash of it.
    pub fn delete_id(&mut self, id: Id) {
        self.push(Change::Drop(id));
    }

    /// For after somebody was told of [`Snapshot::left`]. Until this is committed it is said again after each start.
    pub fn left_is_told(&mut self) {
        self.push(Change::LeftIsTold);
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

    /// Whether there is something to do for a commit: something waits, the index is to hear of more torrents whose marks
    /// changed, or the file was closed after trouble.
    pub fn waits(&self) -> bool {
        !self.waiting.is_empty() || self.behind || !self.shelf.is_open()
    }

    /// Makes all that waits durable, or nothing of it.
    ///
    /// After an error it still waits here, and the next call opens the file and tries again. Until then nobody can read.
    /// The numbers are of all that became durable since the last call that went well.
    pub fn commit(&mut self) -> Result<Done, Fault> {
        if !self.waits() {
            return Ok(Done::default());
        }
        let done = self.try_commit();
        match done {
            Ok((_, behind)) => {
                self.behind = behind;
                self.waiting = Vec::new();
                self.bytes = 0;
                self.tried = 0;
                self.untold = Done::default();
                self.batch += 1;
            }
            Err(_) => self.shelf.close(),
        }
        done.map(|(done, _)| done)
    }

    /// Also whether the index is still to hear of more.
    fn try_commit(&mut self) -> Result<(Done, bool), Fault> {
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
                let (done, behind) = Writing::new(&tx)?.all(waiting, *batch)?;
                (*tried, *perhaps) = (waiting.len(), done);
                tx.commit()?;
                Ok((untold.and(done), behind))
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

/// Has no seal of its own. When it is wrong an index is built anew for nothing, or, if it is too low and a copy of the
/// index from before was put back as well, that index keeps torrents that were deleted.
fn forgotten(meta: &impl ReadableTable<&'static str, u64>) -> Result<u64, Fault> {
    Ok(meta.get(META_FORGOTTEN)?.map_or(0, |n| n.value()))
}

fn number(meta: &impl ReadableTable<&'static str, u64>, name: &str) -> Result<u64, Fault> {
    Ok(meta.get(name)?.ok_or(Fault::Damaged)?.value())
}

/// The numbers by which ids and changes are counted.
struct Numbers {
    store: u64,
    next: u64,
    change: u64,
    /// Those in the file were damaged. Nothing goes wrong with these.
    anew: bool,
}

impl Numbers {
    /// A next id that is too low would give a torrent the place of another, and a next change that is too low would let
    /// the index miss something. So when they do not fit their check, or there is an id they have not come to, it goes on
    /// behind the last id there is, and the store counts as another one: the index is then built anew.
    ///
    /// `free` is behind the last id of all tables ([`behind`]).
    fn of(meta: &impl ReadableTable<&'static str, u64>, free: [u64; 4]) -> Result<Self, Fault> {
        let store = number(meta, META_STORE)?;
        let (next, change) = (number(meta, META_NEXT)?, number(meta, META_CHANGE)?);
        let free = free.into_iter().fold(0, u64::max);
        let fits = meta.get(META_CHECK)?.map(|n| n.value()) == Some(check(store, next, change));
        let mut numbers = Self {
            store,
            next,
            change,
            anew: false,
        };
        if !fits || next < free {
            numbers.next = free;
            numbers.start_anew();
        }
        Ok(numbers)
    }

    /// The store counts as another one from here on, and an index of it is built anew.
    fn start_anew(&mut self) {
        self.store = self.store.wrapping_add(1);
        self.change = 0;
        self.anew = true;
    }

    fn read(tx: &ReadTransaction) -> Result<Self, Fault> {
        let free = [
            behind(&tx.open_table(RECORDS)?)?,
            behind(&tx.open_table(LISTS)?)?,
            behind(&tx.open_table(SEEN)?)?,
            behind(&tx.open_table(CHANGED)?)?,
        ];
        Self::of(&tx.open_table(META)?, free)
    }
}

/// The first id behind all that are in this table.
fn behind<V: Value + 'static>(table: &impl ReadableTable<u64, V>) -> Result<u64, Fault> {
    match table.last()? {
        Some((id, _)) => id.value().checked_add(1).ok_or(Fault::Damaged),
        None => Ok(0),
    }
}

fn check(store: u64, next: u64, change: u64) -> u64 {
    let mut all = Sha256::new();
    for n in [store, next, change] {
        all.update(n.to_le_bytes());
    }
    u64::from_le_bytes(*all.finalize().first_chunk().expect("8 of 32 bytes"))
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
    crowd: Table<'t, &'static Key, ()>,
    tally: Table<'t, u16, u128>,
    /// Whose marks may be others, for the index.
    others: Others,
    store: u64,
    next: u64,
    change: u64,
    used: u64,
    /// Torrents that could not be read and are gone. Which rows of `hashes`, `titles`, `prints` and `crowd` lead to them nobody
    /// knows, so these tables are looked through once at the end, for all of them together.
    gone: BTreeSet<u64>,
    /// The parts of `hashes` whose rows were held to their sum in this commit.
    checked: BTreeSet<u16>,
    /// All of them were made anew in this commit.
    mended: bool,
}

/// What a hash leads to.
enum Found {
    Nothing,
    /// A record that has this hash.
    Torrent(u64),
    /// One that cannot be read, or none.
    Unreadable(u64),
}

impl<'t> Writing<'t> {
    fn new(tx: &'t WriteTransaction) -> Result<Self, Fault> {
        let mut meta = tx.open_table(META)?;
        let (records, lists) = (tx.open_table(RECORDS)?, tx.open_table(LISTS)?);
        let (seen, mut changed) = (tx.open_table(SEEN)?, tx.open_table(CHANGED)?);
        let free = [
            behind(&records)?,
            behind(&lists)?,
            behind(&seen)?,
            behind(&changed)?,
        ];
        let numbers = Numbers::of(&meta, free)?;
        if numbers.anew {
            // An index that is built anew needs none of it
            changed.retain(|_, _| false)?;
            meta.remove(META_FORGOTTEN)?;
            meta.remove(META_ROUND)?;
        }
        Ok(Self {
            store: numbers.store,
            next: numbers.next,
            change: numbers.change,
            used: number(&meta, META_USED)?,
            meta,
            hashes: tx.open_table(HASHES)?,
            records,
            lists,
            seen,
            titles: tx.open_table(TITLES)?,
            prints: tx.open_table(PRINTS)?,
            changed,
            crowd: tx.open_table(CROWD)?,
            tally: tx.open_table(TALLY)?,
            others: Others::default(),
            gone: BTreeSet::new(),
            checked: BTreeSet::new(),
            mended: false,
        })
    }

    fn all(mut self, waiting: &[Change], batch: u64) -> Result<(Done, bool), Fault> {
        let mut done = Done::default();
        for change in waiting {
            match change {
                Change::Add(new) => self.add(new, &mut done)?,
                Change::Sight(hash, sighting, at) => {
                    match self.find(hash, false)? {
                        Found::Torrent(id) => self.sight(id, *sighting, *at, &mut done)?,
                        Found::Nothing => done.unknown += 1,
                        // It goes when it is met again or a new file is written
                        Found::Unreadable(_) => done.damaged += 1,
                    }
                }
                Change::Delete(hash) => self.delete(hash, &mut done)?,
                Change::Drop(id) => self.delete_id(id.0, &mut done)?,
                Change::LeftIsTold => {
                    for name in META_LEFT {
                        self.meta.remove(name)?;
                    }
                }
                Change::Indexed(mark) => {
                    if mark.store == self.store {
                        self.changed.retain(|_, change| change >= mark.change)?;
                        // One that is higher than any change is damage, and would have an index made anew each time
                        let before = Some(forgotten(&self.meta)?).filter(|b| *b <= self.change);
                        let now = mark.change.min(self.change).max(before.unwrap_or(0));
                        self.meta.insert(META_FORGOTTEN, now)?;
                    }
                }
            }
        }
        done.mended = self.mended.into();
        self.sweep()?;
        let behind = self.tell()?;
        self.numbers(batch)?;
        Ok((done, behind))
    }

    /// Takes these torrents out of a file that is being written.
    fn without(mut self, ids: &BTreeSet<u64>) -> Result<(), Fault> {
        for id in ids {
            let record = self.record(*id)?.ok_or(Fault::Damaged)?;
            self.remove(*id, &record)?;
        }
        self.tell()?;
        let batch = number(&self.meta, META_BATCH)?;
        self.numbers(batch)
    }

    fn numbers(&mut self, batch: u64) -> Result<(), Fault> {
        for (name, n) in [
            (META_STORE, self.store),
            (META_NEXT, self.next),
            (META_CHANGE, self.change),
            (META_CHECK, check(self.store, self.next, self.change)),
            (META_USED, self.used),
            (META_BATCH, batch),
        ] {
            self.meta.insert(name, n)?;
        }
        Ok(())
    }

    /// Follows a hash to its torrent, and looks whether that one has it. If there is no row, or a wrong one, or the torrent
    /// cannot be read, then the right row may have got lost. So (`whole`) the rows around it are held to their sum, and when
    /// they do not fit it, all rows are made anew, which takes long.
    ///
    /// For a row that leads to another's that is always done.
    ///
    /// **Not found is no proof** that no torrent has it ([`Done::missing`]).
    fn find(&mut self, hash: &InfoHash, whole: bool) -> Result<Found, Fault> {
        let row = self.hashes.get(&hash.0)?.map(|id| id.value());
        let theirs = match row {
            Some(id) => read::hashes(&self.records, id)?,
            None => None,
        };
        if let (Some(id), Some(theirs)) = (row, &theirs)
            && has(theirs, hash)
        {
            return Ok(Found::Torrent(id));
        }
        if (whole || theirs.is_some()) && !self.sound(hash)? {
            // After this all rows are sound
            self.mend()?;
            return self.find(hash, whole);
        }
        let Some(id) = row else {
            return Ok(Found::Nothing);
        };
        // Out since a step before this one: the sweep takes the row
        if self.gone.contains(&id) {
            return Ok(Found::Nothing);
        }
        if theirs.is_some() || whole && !self.has_rows(id)? {
            self.unlead(hash)?;
            return Ok(Found::Nothing);
        }
        Ok(Found::Unreadable(id))
    }

    /// Whether anything is there of this torrent, if only its list.
    fn has_rows(&self, id: u64) -> Result<bool, Fault> {
        Ok(self.records.get(id)?.is_some()
            || self.lists.get(id)?.is_some()
            || self.seen.get(id)?.is_some())
    }

    fn add(&mut self, new: &New, done: &mut Done) -> Result<(), Fault> {
        // What has to be mended is so before one is chosen: the rows can lead to another copy after it
        for hash in both(&new.hashes) {
            self.find(&hash, true)?;
        }
        for hash in both(&new.hashes) {
            let id = match self.find(&hash, true)? {
                Found::Nothing => continue,
                Found::Torrent(id) | Found::Unreadable(id) => id,
            };
            match self.record(id)? {
                Some(there) if there.hashes == new.hashes => {
                    // The row of the other hash can be lost, also together with its sum. One that leads to another torrent
                    // with that hash stays, or that one would not be found any more
                    for hash in both(&new.hashes) {
                        if !matches!(self.find(&hash, true)?, Found::Torrent(_)) {
                            self.lead(&hash, id)?;
                        }
                    }
                    return self.sight(id, new.sighting, new.at, done);
                }
                Some(_) => {
                    done.clashes += 1;
                    return Ok(());
                }
                None => self.remove_unread(id, done)?,
            }
        }
        let id = self.next;
        self.next = id.checked_add(1).ok_or(Fault::Damaged)?;
        let record = pack::record(id, new.title, &new.head);
        let list = pack::list(id, &new.list);
        let seen = pack::seen(id, &Seen::new(new.sighting, new.at));
        let rows = Rows {
            hashes: both(&new.hashes).count(),
            titles: new.title.iter().count(),
            prints: new.prints.len(),
            crowd: new.crowd.len(),
        };
        self.used += in_order(record.len(), list.len()) + rows.room();
        for hash in both(&new.hashes) {
            self.lead(&hash, id)?;
        }
        // Whatever the numbers say, no torrent is written over another
        let taken = self.records.insert(id, &record[..])?.is_some()
            || self.lists.insert(id, &list[..])?.is_some()
            || self.seen.insert(id, &seen[..])?.is_some();
        if taken {
            return Err(Fault::Damaged);
        }
        if let Some(title) = &new.title {
            self.titles.insert(&with_id(title, id), ())?;
        }
        for (identity, main) in &new.prints {
            self.prints.insert(&with_id(identity, id), main)?;
        }
        self.count(&new.crowd, id, true)?;
        done.added += 1;
        Ok(())
    }

    /// `None` for one that cannot be read, or is not there.
    fn record(&self, id: u64) -> Result<Option<Record>, Fault> {
        readable(read::record(&self.records, &self.lists, id)).map(Option::flatten)
    }

    fn sight(&mut self, id: u64, s: Sighting, at: u64, done: &mut Done) -> Result<(), Fault> {
        let seen = match readable(read::seen(&self.seen, id))? {
            Some(Some(mut seen)) => {
                seen.add(s, at);
                seen
            }
            // Numbers are no reason to hold up what else waits. They begin anew
            other => {
                done.damaged += u32::from(other.is_none());
                Seen::new(s, at)
            }
        };
        self.seen.insert(id, &pack::seen(id, &seen)[..])?;
        self.note(id)?;
        done.sighted += 1;
        Ok(())
    }

    fn delete(&mut self, hash: &InfoHash, done: &mut Done) -> Result<(), Fault> {
        let id = match self.find(hash, true)? {
            Found::Nothing => {
                done.missing += 1;
                return Ok(());
            }
            Found::Torrent(id) | Found::Unreadable(id) => id,
        };
        self.take_out(id, done)
    }

    fn delete_id(&mut self, id: u64, done: &mut Done) -> Result<(), Fault> {
        if self.has_rows(id)? {
            return self.take_out(id, done);
        }
        done.missing += 1;
        Ok(())
    }

    fn take_out(&mut self, id: u64, done: &mut Done) -> Result<(), Fault> {
        match self.record(id)? {
            Some(record) => self.remove(id, &record)?,
            None => self.remove_unread(id, done)?,
        }
        done.deleted += 1;
        Ok(())
    }

    /// Takes a torrent out of every table.
    fn remove(&mut self, id: u64, record: &Record) -> Result<(), Fault> {
        let title = self.remove_rows(id)?;
        let mut rows = Rows::default();
        for hash in both(&record.hashes) {
            // Only its own: another can have the hash as well in a file that was damaged
            let own = self.hashes.get(&hash.0)?.is_some_and(|h| h.value() == id);
            if own {
                self.unlead(&hash)?;
            } else if !self.sound(&hash)? {
                // Its row was lost before, and is not made again: the torrent is out already
                self.mend()?;
            }
            rows.hashes += 1;
        }
        if let Some(title) = &title {
            self.titles.remove(&with_id(title, id))?;
            rows.titles += 1;
        }
        for (identity, _) in &prints(record) {
            self.prints.remove(&with_id(identity, id))?;
            rows.prints += 1;
        }
        let crowd = sift_core::crowd::rows(record);
        self.count(&crowd, id, false)?;
        rows.crowd += crowd.len();
        self.used = self.used.saturating_sub(rows.room());
        self.note(id)
    }

    /// The same for one that cannot be read. A torrent that has to go must go, sound or not.
    fn remove_unread(&mut self, id: u64, done: &mut Done) -> Result<(), Fault> {
        self.remove_rows(id)?;
        self.gone.insert(id);
        done.damaged += 1;
        self.note(id)
    }

    /// The rows by the id. Gives the key of the title, if that can still be read.
    fn remove_rows(&mut self, id: u64) -> Result<Option<[u8; 16]>, Fault> {
        let mut len = [0, 0];
        let mut title = None;
        if let Some(row) = self.records.remove(id)? {
            len[0] = row.value().len();
            title = pack::open_record(id, row.value()).and_then(|(title, _)| title);
        }
        if let Some(row) = self.lists.remove(id)? {
            len[1] = row.value().len();
        }
        self.seen.remove(id)?;
        self.used = self.used.saturating_sub(in_order(len[0], len[1]));
        Ok(title)
    }

    fn sweep(&mut self) -> Result<(), Fault> {
        let gone = &std::mem::take(&mut self.gone);
        if gone.is_empty() {
            return Ok(());
        }
        let mut rows = Rows {
            hashes: self.unlead_all(gone)?,
            ..Rows::default()
        };
        let stays = |id: u64, n: &mut usize| {
            let goes = gone.contains(&id);
            *n += usize::from(goes);
            !goes
        };
        self.titles
            .retain(|key, ()| stays(read::id_of(key), &mut rows.titles))?;
        self.prints
            .retain(|key, _| stays(read::id_of(key), &mut rows.prints))?;
        // Whether a verdict changed by it nobody looked. Those that stay are noted in any case
        let mut groups = BTreeSet::new();
        self.crowd.retain(|key, ()| {
            let stays = stays(read::id_of(key), &mut rows.crowd);
            if !stays {
                groups.extend(key.first_chunk().copied());
            }
            stays
        })?;
        groups.iter().for_each(|group| self.lost(group));
        self.used = self.used.saturating_sub(rows.room());
        Ok(())
    }

    /// For the index. New torrents are not noted: it finds them by their ids.
    fn note(&mut self, id: u64) -> Result<(), Fault> {
        self.changed.insert(id, self.change)?;
        self.change = self.change.checked_add(1).ok_or(Fault::Damaged)?;
        Ok(())
    }
}

/// What a read gave, with `None` for a row that is damaged. Trouble with the disk stays trouble.
fn readable<T>(read: Result<T, Fault>) -> Result<Option<T>, Fault> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(Fault::Damaged) => Ok(None),
        Err(fault) => Err(fault),
    }
}

/// What a torrent is found under, each once: a crawler that was taken over can send two that are the same.
fn both(hashes: &Hashes) -> impl Iterator<Item = InfoHash> + use<> {
    let key = hashes.key();
    [Some(key), hashes.other().filter(|other| *other != key)]
        .into_iter()
        .flatten()
}

fn has(hashes: &Hashes, hash: &InfoHash) -> bool {
    both(hashes).any(|own| own == *hash)
}

/// About how many bytes of the file a torrent takes, free places within pages included. redb can only say what is in use
/// by reading the whole file. Held to what it says then by a test.
///
/// These are the rows that come in the order of their ids, which fill the pages.
fn in_order(record: usize, list: usize) -> u64 {
    [record, SEEN_ROW, list].map(row).iter().sum::<usize>() as u64
}

/// Rows by something else than an id.
#[derive(Default)]
struct Rows {
    hashes: usize,
    titles: usize,
    prints: usize,
    crowd: usize,
}

impl Rows {
    /// They leave a third of each page free.
    fn room(&self) -> u64 {
        let all = 28 * self.hashes + 24 * self.titles + 26 * self.prints + 34 * self.crowd;
        (all * 3 / 2) as u64
    }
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
pub(crate) mod tests;
