//! A checksum for the two files that Tantivy writes without one: `meta.json`, which says what the index consists of, and
//! `.managed.json`, which says what else is there. A wrong number in the first would have it read past the end of a column.

use std::{io, path::Path, sync::Arc};
use tantivy::directory::{
    Directory, DirectoryLock, FileHandle, Lock, WatchCallback, WatchHandle, WritePtr,
    error::{DeleteError, LockError, OpenReadError, OpenWriteError},
};

const SUM: usize = 4;

/// The other files pass through as they are: they have their own.
#[derive(Debug, Clone)]
pub(super) struct Sealed(pub Box<dyn Directory>);

impl Directory for Sealed {
    fn atomic_write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let sealed = [data, &crc32fast::hash(data).to_le_bytes()].concat();
        self.0.atomic_write(path, &sealed)?;
        // The files that the list before this one had go next. After a power cut that list could be back without them
        if path == Path::new("meta.json") {
            self.0.sync_directory()?;
        }
        Ok(())
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        let mut data = self.0.atomic_read(path)?;
        let sum = data.last_chunk::<SUM>().copied();
        data.truncate(data.len().saturating_sub(SUM));
        if sum != Some(crc32fast::hash(&data).to_le_bytes()) {
            let e = io::ErrorKind::InvalidData.into();
            return Err(OpenReadError::wrap_io_error(e, path.to_owned()));
        }
        Ok(data)
    }

    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.0.get_file_handle(path)
    }
    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        self.0.delete(path)
    }
    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        self.0.exists(path)
    }
    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        self.0.open_write(path)
    }
    fn sync_directory(&self) -> io::Result<()> {
        self.0.sync_directory()
    }
    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        self.0.acquire_lock(lock)
    }
    fn watch(&self, callback: WatchCallback) -> tantivy::Result<WatchHandle> {
        self.0.watch(callback)
    }
}
