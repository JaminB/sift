//! A checksum for the two files that Tantivy writes without one: `meta.json`, which says what the index consists of, and
//! `.managed.json`, which says what else is there. A wrong number in the first would have it read past the end of a column.
//!
//! And who may do what at the same time:
//!
//! * **Locks.** Whoever opens the files of a commit holds one, so that none is removed before it is open. Tantivy makes files
//!   for that. All that use an index are in one process, so here it is a list in memory.
//! * **A gate for each writer.** Tantivy does not wait for its threads when a writer is dropped, and one can still be at
//!   work. When the gate is closed they change nothing any more, so the next writer, or a new index, has the files alone.

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError, RwLock, RwLockReadGuard},
};
use tantivy::directory::{
    Directory, DirectoryLock, FileHandle, Lock, WatchCallback, WatchHandle, WritePtr,
    error::{DeleteError, LockError, OpenReadError, OpenWriteError},
};

const SUM: usize = 4;

#[derive(Debug, Default)]
struct Locks {
    held: Mutex<BTreeSet<PathBuf>>,
    less: Condvar,
}

struct Holds(Arc<Locks>, PathBuf);

impl Drop for Holds {
    fn drop(&mut self) {
        let mut held = self.0.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.remove(&self.1);
        self.0.less.notify_all();
    }
}

/// The other files pass through as they are: they have their own checksum.
#[derive(Debug, Clone)]
pub(super) struct Sealed {
    dir: Box<dyn Directory>,
    locks: Arc<Locks>,
    closed: Arc<RwLock<bool>>,
}

impl Sealed {
    pub fn new(dir: Box<dyn Directory>) -> Self {
        Self {
            dir,
            locks: Arc::default(),
            closed: Arc::default(),
        }
    }

    /// The same files and locks behind another gate.
    pub fn another(&self) -> Self {
        Self {
            closed: Arc::default(),
            ..self.clone()
        }
    }

    /// Waits for what is being changed. After that nothing is, by this one and its clones.
    pub fn close(&self) {
        *self.closed.write().unwrap_or_else(PoisonError::into_inner) = true;
    }

    /// To be held while something is changed.
    fn pass(&self) -> io::Result<RwLockReadGuard<'_, bool>> {
        let closed = self.closed.read().unwrap_or_else(PoisonError::into_inner);
        if *closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(closed)
    }
}

impl Directory for Sealed {
    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let _pass = self.pass()?;
        let sealed = [data, &crc32fast::hash(data).to_le_bytes()].concat();
        self.dir.atomic_write(path, &sealed)?;
        // The files that the list before this one had go next. After a power cut that list could be back without them
        if path == Path::new("meta.json") {
            self.dir.sync_directory()?;
        }
        Ok(())
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        let mut data = self.dir.atomic_read(path)?;
        let sum = data.last_chunk::<SUM>().copied();
        data.truncate(data.len().saturating_sub(SUM));
        if sum != Some(crc32fast::hash(&data).to_le_bytes()) {
            let e = io::ErrorKind::InvalidData.into();
            return Err(OpenReadError::wrap_io_error(e, path.to_owned()));
        }
        Ok(data)
    }

    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.dir.get_file_handle(path)
    }
    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        let _pass = self.pass().map_err(|e| DeleteError::IoError {
            io_error: Arc::new(e),
            filepath: path.to_owned(),
        })?;
        self.dir.delete(path)
    }
    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        self.dir.exists(path)
    }
    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        let pass = self.pass();
        let _pass = pass.map_err(|e| OpenWriteError::wrap_io_error(e, path.to_owned()))?;
        self.dir.open_write(path)
    }
    fn sync_directory(&self) -> io::Result<()> {
        self.dir.sync_directory()
    }
    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        let held = self.locks.held.lock();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        while held.contains(&lock.filepath) {
            if !lock.is_blocking {
                return Err(LockError::LockBusy);
            }
            let less = self.locks.less.wait(held);
            held = less.unwrap_or_else(PoisonError::into_inner);
        }
        held.insert(lock.filepath.clone());
        let holds = Holds(self.locks.clone(), lock.filepath.clone());
        Ok(DirectoryLock::from(Box::new(holds)))
    }
    fn watch(&self, callback: WatchCallback) -> tantivy::Result<WatchHandle> {
        self.dir.watch(callback)
    }
}

#[cfg(test)]
mod tests;
