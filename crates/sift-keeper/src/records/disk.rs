//! The open file of the store, between redb and the system.
//!
//! **Waiting for a lock has an end.** redb waits for the file for as long as another program holds it, on Windows even
//! where it only asks whether it could have it. So the whole file is asked for first, and given back.
//!
//! **Zeros are written ahead on Windows.** When a file has grown there and something is written far behind the last byte
//! that was ever written, the system fills all of what lies between with zeros before a sync returns. redb writes so, once
//! after each time the file has doubled. So the zeros are written a little at a time before it gets there.

use sift_store::records::{Backend, BackendError, FileBackend};
use std::{
    fs::{File, TryLockError},
    io,
    ops::Bound,
    sync::{Arc, Mutex, PoisonError, Weak},
    thread,
    time::Duration,
};

type Out<T> = Result<T, BackendError>;

/// How often it is looked whether another program still holds the file. For whoever waits for Sift to start, that is 5 s.
pub const PATIENT: u32 = 50;
/// While Sift runs, the next commit asks again anyway, and nothing should stand still for this one.
pub const SOON: u32 = 3;
const BETWEEN: Duration = Duration::from_millis(100);

#[derive(Debug)]
struct Inside {
    file: Box<dyn Backend>,
    tries: u32,
    /// From here on nothing was written since the file was opened or grew, and it reads as zeros. What was there when it was
    /// opened counts as written, since the system does not say.
    empty_from: Mutex<u64>,
}

#[derive(Debug, Clone)]
pub struct Disk(Arc<Inside>);

/// Writes the zeros. It does not hold the file open.
#[derive(Debug, Clone, Default)]
pub struct Ahead(Weak<Inside>);

impl Disk {
    pub fn open(file: File, tries: u32) -> io::Result<Self> {
        let free = || match file.try_lock() {
            Ok(()) => file.unlock().map(|()| true),
            Err(TryLockError::WouldBlock) => Ok(false),
            // Where there are no such locks nobody holds one
            Err(TryLockError::Error(_)) => Ok(true),
        };
        with_an_end(tries, || Ok(free()?), thread::sleep)
            .and_then(|()| Self::new(Box::new(FileBackend::new(file)), tries))
            .map_err(|e| match e {
                BackendError::Io(e) => e,
                _ => io::ErrorKind::Other.into(),
            })
    }

    fn new(file: Box<dyn Backend>, tries: u32) -> Out<Self> {
        let empty_from = Mutex::new(file.len()?);
        Ok(Self(Arc::new(Inside {
            file,
            tries,
            empty_from,
        })))
    }

    pub fn ahead(&self) -> Ahead {
        Ahead(Arc::downgrade(&self.0))
    }
}

impl Inside {
    /// Under the lock, so that zeros never go over something that was written meanwhile.
    fn write(&self, at: u64, data: &[u8]) -> Out<()> {
        let mut empty = self
            .empty_from
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Also when it goes wrong: some of it can be there
        *empty = (*empty).max(at + data.len() as u64);
        self.file.write(at, data)
    }
}

impl Ahead {
    /// Writes at most so many zeros behind what was written, and says how many. None when the file is closed or full.
    pub fn fill(&self, most: usize) -> Out<usize> {
        let Some(inside) = self.0.upgrade() else {
            return Ok(0);
        };
        let mut empty = inside
            .empty_from
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let left = inside.file.len()?.saturating_sub(*empty);
        let n = usize::try_from(left).unwrap_or(most).min(most);
        if n > 0 {
            inside.file.write(*empty, &vec![0; n])?;
            *empty += n as u64;
        }
        Ok(n)
    }
}

/// Tries so often instead of for ever.
fn with_an_end(
    tries: u32,
    mut attempt: impl FnMut() -> Out<bool>,
    wait: impl Fn(Duration),
) -> Out<()> {
    for _ in 0..tries {
        if attempt()? {
            return Ok(());
        }
        wait(BETWEEN);
    }
    Err(BackendError::Io(io::ErrorKind::ResourceBusy.into()))
}

impl Backend for Disk {
    fn len(&self) -> Out<u64> {
        self.0.file.len()
    }
    fn read(&self, at: u64, out: &mut [u8]) -> Out<()> {
        self.0.file.read(at, out)
    }
    fn set_len(&self, len: u64) -> Out<()> {
        let mut empty = self
            .0
            .empty_from
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Only then: zeros must not go over what a failure left there
        self.0.file.set_len(len)?;
        *empty = (*empty).min(len);
        Ok(())
    }
    fn sync_data(&self) -> Out<()> {
        self.0.file.sync_data()
    }
    fn write(&self, at: u64, data: &[u8]) -> Out<()> {
        self.0.write(at, data)
    }
    fn close(&self) -> Out<()> {
        self.0.file.close()
    }
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<bool> {
        self.0.file.try_lock_range(start, end)
    }
    fn try_lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<bool> {
        self.0.file.try_lock_shared_range(start, end)
    }
    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<()> {
        with_an_end(
            self.0.tries,
            || self.0.file.try_lock_range(start, end),
            thread::sleep,
        )
    }
    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<()> {
        with_an_end(
            self.0.tries,
            || self.0.file.try_lock_shared_range(start, end),
            thread::sleep,
        )
    }
    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<()> {
        self.0.file.unlock_range(start, end)
    }
    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Out<bool> {
        self.0.file.query_lock_range(start, end)
    }
}

#[cfg(test)]
mod tests;
