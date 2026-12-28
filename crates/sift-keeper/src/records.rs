//! `store.redb` on the disk (SPEC 8.6, 11). What is in the file is decided in `sift_store::records`.
//!
//! It is in the data directory, or in the folder that `store.dir` names. Beside it can be `store.redb.new`, which is being
//! written and is worth nothing, and `store.redb.old`, the file of an older Sift, which stays until the next start that goes
//! well. A torrent that is deleted takes that one along: the old file has it too.

mod disk;

use crate::{
    deny::Now,
    files::{self, Data, Error},
    index::Indexer,
    log::Event,
    saving,
};
use disk::{Ahead, Disk, PATIENT, SOON};
use sift_core::record::Record;
pub use sift_store::records::{Done, Not, Sighting};
use sift_store::{
    known::Known,
    records::{Backend, Fault, FileBackend, Id, Left, Mark, Opener, Shelf, Store, make, renew},
};
use sift_sys::owner_only;
use sift_wire::id::InfoHash;
use std::{
    fmt,
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How long records wait to be written together. A crash loses this much, and those torrents are met again.
const TOGETHER: Duration = Duration::from_secs(10);
const NAME: &str = "store.redb";
/// Zeros written behind the store at each look, about every second. After it doubles to 1 GiB that takes two minutes, and at
/// 5 torrents a second redb writes far behind for the first time some hours later.
const ZEROS: usize = 4 << 20;

/// The files of a store.
#[derive(Clone)]
struct Paths {
    now: PathBuf,
    new: PathBuf,
    old: PathBuf,
}

impl Paths {
    fn of(dir: &Path) -> Self {
        Self {
            now: dir.join(NAME),
            new: dir.join("store.redb.new"),
            old: dir.join("store.redb.old"),
        }
    }

    /// The store itself, as it is there and only if it is the owner's alone.
    fn open(&self, tries: u32) -> Result<Disk, Error> {
        let file = files::patient(|| {
            // Asked first, since opening a named pipe would wait for ever
            let what = fs::metadata(&self.now).map_err(files::io(NAME))?;
            if !what.is_file() {
                return Err(Error::Unreadable(NAME));
            }
            let mut open = OpenOptions::new();
            let file = open.read(true).write(true).open(&self.now);
            let file = file.map_err(files::io(NAME))?;
            files::owners_alone(owner_only::is(&file), NAME)?;
            Ok(file)
        })?;
        Disk::open(file, tries).map_err(|e| error(e.into()))
    }

    /// `ahead` is for the file that is open.
    fn opener(&self, ahead: &Arc<Mutex<Ahead>>) -> Opener {
        let (paths, ahead) = (self.clone(), ahead.clone());
        Box::new(move || {
            let disk = paths.open(SOON).map_err(|e| match e {
                Error::Io(_, kind) => kind.into(),
                Error::Loose(_) => io::ErrorKind::PermissionDenied.into(),
                Error::Held(_) => io::ErrorKind::ResourceBusy.into(),
                _ => io::Error::from(io::ErrorKind::InvalidData),
            })?;
            *ahead.lock().unwrap_or_else(PoisonError::into_inner) = disk.ahead();
            Ok(Box::new(disk) as Box<dyn Backend>)
        })
    }

    /// Has `fill` write a new file, whole or not at all, and leaves it under its own name.
    fn write_new<T>(
        &self,
        fill: impl FnOnce(Box<dyn Backend>) -> Result<T, Fault>,
    ) -> Result<T, Error> {
        remove(&self.new)?;
        let written = (|| {
            let file = files::create_owned(&self.new, NAME)?;
            let said = fill(Box::new(FileBackend::new(file))).map_err(error)?;
            // The length of the file too, which redb leaves to the system
            let mut open = OpenOptions::new();
            let file = open.write(true).open(&self.new);
            file.and_then(|f| f.sync_all()).map_err(files::io(NAME))?;
            Ok(said)
        })();
        if written.is_err() {
            let _ = remove(&self.new);
        }
        written
    }

    /// Puts a new name in place, for good.
    fn rename(&self, from: &Path, to: &Path) -> Result<(), Error> {
        files::rename(from, to, NAME)?;
        self.sync()
    }

    fn sync(&self) -> Result<(), Error> {
        let dir = self.now.parent().unwrap_or(Path::new("."));
        files::sync_folder(dir).map_err(files::io(NAME))
    }
}

fn remove(path: &Path) -> Result<(), Error> {
    files::patient(|| files::remove(path).map_err(files::io(NAME)))
}

fn error(fault: Fault) -> Error {
    match fault {
        Fault::Io(io::ErrorKind::ResourceBusy) | Fault::InUse => Error::Held(NAME),
        Fault::Io(kind) => Error::Io(NAME, kind),
        Fault::Newer => Error::Newer(NAME),
        Fault::Damaged | Fault::Older => Error::Unreadable(NAME),
    }
}

/// The record store and its files. The keeper alone has one.
pub struct Records {
    store: Store,
    ahead: Arc<Mutex<Ahead>>,
    paths: Paths,
    /// The folder is held for as long as this lives.
    place: Arc<Data>,
    /// Running time of the last commit, and whether it went wrong.
    tried: Duration,
    failed: bool,
    /// So many commits will fail, as with a disk that is full.
    #[cfg(test)]
    pub(crate) breaks: u32,
    /// What was committed and not told yet, since something after it went wrong.
    untold: Done,
    /// A torrent was deleted that the old file may have too.
    forget_old: bool,
}

impl fmt::Debug for Records {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Records")
    }
}

impl Records {
    /// Opens the store, begins one when there is none, and writes one of an older Sift anew. `dir` is `store.dir`.
    ///
    /// Any error means that the crawler does not start, and the store is left as it is.
    pub fn open(
        data: &Arc<Data>,
        dir: Option<&Path>,
        now: Now,
    ) -> Result<(Records, Vec<Event>), Error> {
        let place = place(data, dir)?;
        let paths = Paths::of(place.dir());
        let mut events = Vec::new();
        remove(&paths.new)?;
        if !files::there(&paths.now) {
            if files::there(&paths.old) {
                // Cut off between the two renames of an upgrade
                paths.rename(&paths.old, &paths.now)?;
            } else {
                paths.write_new(|new| make(new, nanos(now.wall)))?;
                paths.rename(&paths.new, &paths.now)?;
                events.push(Event::StoreMade);
            }
        }
        // What is wrong with the file itself is said better here than by the store
        drop(paths.open(PATIENT)?);
        let ahead = Arc::default();
        let store = match Store::open(paths.opener(&ahead)) {
            Err(Fault::Older) => {
                let old = paths.open(PATIENT)?;
                paths.write_new(|new| renew(Box::new(old), new))?;
                paths.rename(&paths.now, &paths.old)?;
                paths.rename(&paths.new, &paths.now)?;
                events.push(Event::StoreUpgraded);
                Store::open(paths.opener(&ahead))
            }
            opened => {
                if opened.is_ok() {
                    remove(&paths.old)?;
                }
                opened
            }
        };
        let mut records = Records {
            store: store.map_err(error)?,
            ahead,
            paths,
            place,
            tried: now.running,
            failed: false,
            #[cfg(test)]
            breaks: 0,
            forget_old: false,
            untold: Done::default(),
        };
        let left = records.tell_left()?;
        if left != Left::default() {
            events.push(Event::StoreLeftOut(left.torrents, left.sightings));
        }
        Ok((records, events))
    }

    /// Takes in a torrent, durable after the next [`commit`](Records::commit). `Not::Full` says that it has to be given
    /// again after that.
    pub fn add(&mut self, record: &Record, sighting: Sighting, now: SystemTime) -> Result<(), Not> {
        self.store.add(record, sighting, secs(now))
    }

    pub fn sight(
        &mut self,
        hash: InfoHash,
        sighting: Sighting,
        now: SystemTime,
    ) -> Result<(), Not> {
        self.store.sight(hash, sighting, secs(now))
    }

    /// Takes a torrent out with the next commit. Its bytes can stay in the file until [`compact`](Records::compact).
    pub fn delete(&mut self, hash: InfoHash) {
        self.store.delete(hash);
        self.forget_old = true;
    }

    /// The same by its id, for a torrent that cannot be read.
    pub fn delete_id(&mut self, id: Id) {
        self.store.delete_id(id);
        self.forget_old = true;
    }

    /// The index has everything up to there.
    pub fn indexed(&mut self, mark: Mark) {
        self.store.indexed(mark);
    }

    /// Begins the search index beside the store, with a thread of its own.
    pub fn index(&self) -> io::Result<Indexer> {
        Indexer::start(self.place.clone(), self.shelf())
    }

    /// For those who read.
    pub fn shelf(&self) -> Shelf {
        self.store.shelf()
    }

    /// Which torrents are stored, for the crawler. Reads the hash of each.
    pub fn known(&self, salt: [u64; 2]) -> Result<Known, Error> {
        let known = self.shelf().snapshot().and_then(|s| s.known(salt));
        known.map_err(error)
    }

    /// Whether something waits for a commit.
    pub fn waits(&self) -> bool {
        self.store.waits()
    }

    /// To be called every second or so: a [`commit`](Records::commit) when the last one is 10 s old, or 5 s if it went
    /// wrong. `None` if it is not time yet or nothing waits.
    ///
    /// Between commits it writes zeros ahead on Windows. Elsewhere a file has room only for what was written, so this would
    /// take it for nothing.
    pub fn tick(&mut self, now: Now) -> Result<Option<Done>, Error> {
        if cfg!(windows) && !self.failed {
            // What is wrong with the disk the next commit finds as well
            let _ = self.write_ahead();
        }
        let since = now.running.saturating_sub(self.tried);
        let idle = !self.failed && !self.store.waits();
        if idle || !saving::due(self.failed, since, TOGETHER) {
            return Ok(None);
        }
        self.commit(now).map(Some)
    }

    fn write_ahead(&self) -> Result<usize, Fault> {
        let ahead = self.ahead.lock().unwrap_or_else(PoisonError::into_inner);
        let done = ahead.fill(ZEROS);
        done.map_err(|_| Fault::Io(io::ErrorKind::Other))
    }

    /// Makes all that waits durable. For the end of a run, after a report, and when something was `Not::Full`.
    ///
    /// After an error everything still waits here and the next call tries again. [`saving::Failing`] says how long that may
    /// go on.
    pub fn commit(&mut self, now: Now) -> Result<Done, Error> {
        (self.tried, self.failed) = (now.running, true);
        #[cfg(test)]
        if self.breaks > 0 {
            self.breaks -= 1;
            return Err(Error::Io("store.redb", io::ErrorKind::StorageFull));
        }
        let done = self.store.commit().map_err(error)?;
        self.untold = self.untold.and(done);
        if self.forget_old {
            remove(&self.paths.old)?;
            self.forget_old = false;
        }
        self.failed = false;
        Ok(std::mem::take(&mut self.untold))
    }

    /// Writes the store anew, with nothing left of what was deleted, and gives the room back to the disk. Needs as much room
    /// again as is in use. Until it is done nobody can read, and what is added waits. Torrents that cannot be read are left
    /// out, and it says how many.
    pub fn compact(&mut self, now: Now) -> Result<(Done, Left), Error> {
        self.untold = self.commit(now)?;
        let paths = &self.paths;
        let written = self.store.closed_for(|| {
            let old = paths.open(PATIENT)?;
            paths.write_new(|new| renew(Box::new(old), new))?;
            paths.rename(&paths.new, &paths.now)?;
            remove(&paths.old)
        });
        // Also when that went wrong: the store is then the one it was
        self.failed = true;
        self.store.commit().map_err(error)?;
        self.failed = false;
        written?;
        let left = self.tell_left()?;
        Ok((std::mem::take(&mut self.untold), left))
    }

    /// What a new file does not have. It stands in that file until the commit after this, so an error or a kill in
    /// between does not lose it: the next start or the next compaction tells it.
    fn tell_left(&mut self) -> Result<Left, Error> {
        let left = self.shelf().snapshot().and_then(|s| s.left());
        let left = left.map_err(error)?;
        if left != Left::default() {
            self.store.left_is_told();
        }
        Ok(left)
    }

    /// Bytes in use, which `store.max_gb` limits. The file is longer.
    pub fn used(&self) -> Result<u64, Error> {
        self.shelf()
            .snapshot()
            .and_then(|s| s.used())
            .map_err(error)
    }
}

/// The data directory, or the other one, which this Sift then holds as well.
fn place(data: &Arc<Data>, dir: Option<&Path>) -> Result<Arc<Data>, Error> {
    let same = |dir: &Path| {
        let (a, b) = (fs::canonicalize(dir), fs::canonicalize(data.dir()));
        matches!((a, b), (Ok(a), Ok(b)) if a == b)
    };
    match dir {
        Some(dir) if !same(dir) => Data::open(dir).map(Arc::new),
        _ => Ok(data.clone()),
    }
}

fn secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Tells this store from others. Nothing depends on the clock being right.
fn nanos(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

#[cfg(test)]
pub(crate) mod tests;
