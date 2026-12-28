//! The folder `index/` and its files, as Tantivy asks for them (SPEC 8.6, 11).
//!
//! Tantivy's own `MmapDirectory` makes files that every account can read, puts temporary ones beside them under names of
//! its own, and starts a thread that looks for changes. So it is used for one thing: it maps files into memory. That needs
//! `unsafe`, which this crate has none of. Mapped, the words of the index are the system's to keep in memory or not. Read
//! instead, all of them would have to fit into the keeper's: 1.4 GB with 10 M torrents (SPEC 8.6).
//!
//! **A mapped page that the disk cannot give ends the process**, with no word about why. So the files are read once with
//! calls that can fail before they are mapped, at each start ([`Folder::plain`]).
//!
//! **Nothing goes that Sift did not make.** Somebody can have a folder of this name already, or a link to one. So Sift puts a
//! file of its own into the folder that it makes ([`OURS`]), and removes something only where that is, only what has the
//! name of a file of an index, and never what is behind a link.

use crate::files;
use sift_store::index;
use sift_sys::owner_only;
use std::{
    fmt,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};
use tantivy::{
    HasLen,
    directory::{
        AntiCallToken, Directory, DirectoryLock, FileHandle, Lock, MmapDirectory, OwnedBytes,
        TerminatingWrite, WatchCallback, WatchHandle, WritePtr,
        error::{DeleteError, LockError, OpenReadError, OpenWriteError},
    },
};

const NAME: &str = "index/";
/// That it is there says that Sift made the folder, or found it empty.
pub(super) const OURS: &str = "sift";
const SAID: &[u8] =
    b"Sift made this folder for its search index, and removes the files of that index from it.\n";

#[derive(Clone)]
pub(super) struct Folder {
    dir: Arc<Path>,
    /// Without it, files are read.
    maps: Option<MmapDirectory>,
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(NAME)
    }
}

impl Folder {
    /// For [`check`](sift_store::index::check): every read can fail.
    pub fn plain(dir: &Path) -> Self {
        Self {
            dir: dir.into(),
            maps: None,
        }
    }

    pub fn mapped(dir: &Path) -> io::Result<Self> {
        let maps = MmapDirectory::open(dir).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
        Ok(Self {
            maps: Some(maps),
            ..Self::plain(dir)
        })
    }

    /// Tantivy says which file it means, and takes some of the names from a list that is a file itself. None leads out of
    /// the folder.
    fn at(&self, path: &Path) -> io::Result<PathBuf> {
        if !index::is_name(path) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self.dir.join(path))
    }

    fn open(&self, path: &Path) -> io::Result<File> {
        let file = File::open(self.at(path)?)?;
        // What others could read or put there is not gone on with. Nor is anything but a file
        if !file.metadata()?.is_file() || !owner_only::is(&file)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    fn handle(&self, path: &Path) -> io::Result<Arc<dyn FileHandle>> {
        let file = self.open(path)?;
        let len = file.metadata()?.len() as usize;
        Ok(Arc::new(Plain(Mutex::new(file), len)))
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open(path)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Beside the file, durable, and then under its name.
    fn replace(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let path = self.at(path)?;
        let new = files::temporary(&path);
        files::remove(&new)?;
        let mut file = owner_only::create(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        files::rename(&new, &path, NAME).map_err(|e| match e {
            files::Error::Io(_, kind) => kind.into(),
            _ => io::ErrorKind::Other.into(),
        })
    }
}

/// A file that is read piece by piece.
struct Plain(Mutex<File>, usize);

impl fmt::Debug for Plain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Plain")
    }
}

impl HasLen for Plain {
    fn len(&self) -> usize {
        self.1
    }
}

impl FileHandle for Plain {
    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        let mut bytes = vec![0; range.len()];
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        file.seek(SeekFrom::Start(range.start as u64))?;
        file.read_exact(&mut bytes)?;
        Ok(OwnedBytes::new(bytes))
    }
}

/// A file on its way, and how it gets onto the disk.
struct Writing<F>(F, fn(&F) -> io::Result<()>);

impl<F: Write> Write for Writing<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<F: Write + Send + Sync> TerminatingWrite for Writing<F> {
    fn terminate_ref(&mut self, _: AntiCallToken) -> io::Result<()> {
        self.0.flush()?;
        (self.1)(&self.0)
    }
}

impl Directory for Folder {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.at(path).map_err(|e| unread(e, path))?;
        match &self.maps {
            Some(maps) => maps.get_file_handle(path),
            None => self.handle(path).map_err(|e| unread(e, path)),
        }
    }

    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        let gone = self.at(path).and_then(fs::remove_file);
        gone.map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => DeleteError::FileDoesNotExist(path.to_owned()),
            _ => DeleteError::IoError {
                io_error: Arc::new(e),
                filepath: path.to_owned(),
            },
        })
    }

    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        Ok(self.at(path).is_ok_and(|at| files::there(&at)))
    }

    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        let file = self.at(path).and_then(|at| owner_only::create(&at));
        let file = file.map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => OpenWriteError::FileAlreadyExists(path.to_owned()),
            _ => OpenWriteError::wrap_io_error(e, path.to_owned()),
        })?;
        Ok(io::BufWriter::new(Box::new(Writing(file, File::sync_all))))
    }

    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        self.read(path).map_err(|e| unread(e, path))
    }

    fn atomic_write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.replace(path, bytes)
    }

    fn sync_directory(&self) -> io::Result<()> {
        files::sync_folder(&self.dir)
    }

    /// `sift.lock` holds the folder that this one is in, and there is one writer in this process.
    fn acquire_lock(&self, _: &Lock) -> Result<DirectoryLock, LockError> {
        Ok(DirectoryLock::from(Box::new(())))
    }

    /// Readers are told after each commit.
    fn watch(&self, _: WatchCallback) -> tantivy::Result<WatchHandle> {
        Ok(WatchHandle::empty())
    }
}

fn unread(e: io::Error, path: &Path) -> OpenReadError {
    match e.kind() {
        io::ErrorKind::NotFound => OpenReadError::FileDoesNotExist(path.to_owned()),
        _ => OpenReadError::wrap_io_error(e, path.to_owned()),
    }
}

/// Makes the folder, for its owner alone where a folder can be, and marks it as Sift's. `false` when there is one that Sift
/// did not make: a link, or a folder with something in it and without that mark. It is then left as it is.
pub(super) fn make(dir: &Path) -> io::Result<bool> {
    #[cfg(not(unix))]
    let make = fs::DirBuilder::new();
    #[cfg(unix)]
    let make = {
        let mut make = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
        make
    };
    match make.create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        // A file in its place is no folder that anybody could mean
        Err(e) if fs::symlink_metadata(dir)?.is_file() => return Err(e),
        _ => {}
    }
    if ours(dir)? {
        return Ok(true);
    }
    if !fs::symlink_metadata(dir)?.is_dir() || !names(dir)?.0.is_empty() {
        return Ok(false);
    }
    let mut mark = owner_only::create(&dir.join(OURS))?;
    mark.write_all(SAID)?;
    mark.sync_all()?;
    // Before any other file, or after a power cut the folder would look like somebody else's
    files::sync_folder(dir)?;
    Ok(true)
}

/// Whether this is a folder, and not a link to one (on Windows a junction is one too), and has the mark.
fn ours(dir: &Path) -> io::Result<bool> {
    Ok(fs::symlink_metadata(dir)?.is_dir() && is_file(&dir.join(OURS))?)
}

fn is_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        what => Ok(what?.is_file()),
    }
}

/// The names in the folder, and their bytes together.
fn names(dir: &Path) -> io::Result<(Vec<PathBuf>, u64)> {
    let (mut names, mut bytes) = (Vec::new(), 0);
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.push(PathBuf::from(entry.file_name()));
        // One that goes in this moment takes no room
        bytes += entry.metadata().map_or(0, |m| m.len());
    }
    Ok((names, bytes))
}

pub(super) fn bytes(dir: &Path) -> io::Result<u64> {
    Ok(names(dir)?.1)
}

/// Whether an index makes a file of this name, or [`Folder::replace`] on the way to one.
fn is_own(name: &Path) -> bool {
    let whole = match name.extension() {
        Some(end) if end == "tmp" => name.with_extension(""),
        _ => name.to_owned(),
    };
    index::is_own(&whole)
}

/// Removes every file of an index but these. The first that cannot be removed is an error, after all others were tried. What
/// is not a file, or has another name, is not Sift's and stays. `false`, and nothing is removed, when the folder is not.
pub(super) fn keep_only(dir: &Path, needed: impl Fn(&Path) -> bool) -> io::Result<bool> {
    if !ours(dir)? {
        return Ok(false);
    }
    let mut done = Ok(());
    for name in names(dir)?.0 {
        let path = dir.join(&name);
        if is_own(&name) && !needed(&name) && is_file(&path)? {
            done = done.and(files::remove(&path));
        }
    }
    done.map(|()| true)
}

#[cfg(test)]
mod tests;
