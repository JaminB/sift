//! The files of the data directory (SPEC 4.9, 11): one instance, whole writes, and what happens to a file that cannot be
//! read.

use sift_sys::owner_only;
use std::{
    fmt, fs,
    fs::{File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// The files Sift replaces whole. The store, the index and the log look after themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// The signed rule set.
    Rules,
    /// The key behind every mark in `Deny`. Without it they mean nothing, so it is made once and never replaced.
    InstallKey,
    /// The do-not-fetch set.
    Deny,
    /// Marked file identities.
    Files,
    /// The API's port and token.
    Endpoint,
    /// DHT nodes and when each may be asked again.
    Nodes,
}

impl Kept {
    pub const ALL: [Kept; 6] = [
        Kept::Rules,
        Kept::InstallKey,
        Kept::Deny,
        Kept::Files,
        Kept::Endpoint,
        Kept::Nodes,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kept::Rules => "rules/rules.bin",
            Kept::InstallKey => "install.key",
            Kept::Deny => "deny.bin",
            Kept::Files => "files.bin",
            Kept::Endpoint => "endpoint.json",
            Kept::Nodes => "nodes.bin",
        }
    }

    fn owner_only(self) -> bool {
        matches!(self, Kept::InstallKey | Kept::Endpoint)
    }

    /// Whether Sift can go on without what was in it. Of the others an unreadable one stays where it is and the crawler
    /// does not start (SPEC 4.9): started afresh, it would fetch again what was refused.
    fn replaceable(self) -> bool {
        matches!(self, Kept::Endpoint | Kept::Nodes)
    }

    /// The most that is read into memory. Room over the sizes in SPEC 4.4, 6.5 and 13.
    fn max(self) -> u64 {
        match self {
            Kept::InstallKey | Kept::Endpoint => 4 << 10,
            Kept::Rules => 4 << 20,
            Kept::Nodes => 64 << 20,
            Kept::Deny | Kept::Files => 1 << 30,
        }
    }
}

/// What a file held.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded<T> {
    Fine(T),
    /// There is none. For a file that is not replaceable this is still something to think about: a missing key beside a
    /// `deny.bin` is not a first start.
    Missing,
    /// It could not be read and now has another name; go on as if there were none.
    SetAside,
}

/// What went wrong, with the name of a file of Sift's own and never a path or what was in it.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Another Sift uses this data directory.
    Busy,
    /// Others can open a file that holds a secret, so the secret may be known.
    Loose(&'static str),
    /// Damaged, and left as it is.
    Unreadable(&'static str),
    /// It is there already and is never replaced.
    Exists(&'static str),
    Io(&'static str, io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Busy => f.write_str("Sift is already running with this data directory"),
            Error::Loose(name) => write!(
                f,
                "other accounts on this machine can open {name}: what it holds may be known. Replace it, or make it \
                 yours alone"
            ),
            Error::Unreadable(name) => write!(f, "{name} is damaged; it was left as it is"),
            Error::Exists(name) => write!(f, "{name} is there already and is never replaced"),
            Error::Io(name, kind) => write!(f, "{name}: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

fn io(name: &'static str) -> impl Fn(io::Error) -> Error {
    move |e| Error::Io(name, e.kind())
}

/// The data directory, held for as long as this lives.
#[derive(Debug)]
pub struct Data {
    dir: PathBuf,
    /// The system lets go of it when the process ends, however it ends. The file itself stays: removing it would let two
    /// instances hold two different files of one name.
    _lock: File,
}

impl Data {
    /// Makes the directory when it is not there, and takes it.
    pub fn open(dir: &Path) -> Result<Data, Error> {
        let mut make = fs::DirBuilder::new();
        make.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
        make.create(dir).map_err(io("the data directory"))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("sift.lock"))
            .map_err(io("sift.lock"))?;
        match lock.try_lock() {
            Ok(()) => Ok(Data {
                dir: dir.to_owned(),
                _lock: lock,
            }),
            Err(TryLockError::WouldBlock) => Err(Error::Busy),
            Err(TryLockError::Error(e)) => Err(io("sift.lock")(e)),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads a file and hands it to `parse`, which says `None` to anything it did not write itself.
    pub fn load<T>(
        &self,
        file: Kept,
        now: SystemTime,
        parse: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<Loaded<T>, Error> {
        let path = self.dir.join(file.name());
        match read(&path, file.max(), file.owner_only()) {
            Ok(bytes) => {
                if let Some(value) = parse(&bytes) {
                    return Ok(Loaded::Fine(value));
                }
            }
            Err(No::Missing) => return Ok(Loaded::Missing),
            // Not set aside: it is not damaged, and the owner has to know
            Err(No::Loose) => return Err(Error::Loose(file.name())),
            Err(No::TooLarge | No::Io(_)) => {}
        }
        if !file.replaceable() {
            return Err(Error::Unreadable(file.name()));
        }
        fs::rename(&path, self.unused(file, now)).map_err(io(file.name()))?;
        Ok(Loaded::SetAside)
    }

    /// `<name>.unusable-<seconds>`, with a number behind it when that is taken: an older one is never written over.
    fn unused(&self, file: Kept, now: SystemTime) -> PathBuf {
        let time = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let name = format!("{}.unusable-{time}", file.name());
        let mut path = self.dir.join(&name);
        for n in 2.. {
            if fs::symlink_metadata(&path).is_err() {
                break;
            }
            path = self.dir.join(format!("{name}-{n}"));
        }
        path
    }

    /// Replaces a file with what `fill` writes, all of it or nothing.
    pub fn save(
        &self,
        file: Kept,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), Error> {
        let path = self.dir.join(file.name());
        if file == Kept::InstallKey && fs::symlink_metadata(&path).is_ok() {
            return Err(Error::Exists(file.name()));
        }
        if file == Kept::Rules {
            fs::create_dir_all(self.dir.join("rules")).map_err(io(file.name()))?;
        }
        replace(&path, file.owner_only(), fill).map_err(io(file.name()))
    }
}

const TUNNEL: &str = "the tunnel config";
const TUNNEL_MAX: u64 = 64 << 10;

/// Reads the imported tunnel config, which holds a private key, wherever `egress.wireguard` says it is.
pub fn load_tunnel(path: &Path) -> Result<Vec<u8>, Error> {
    read(path, TUNNEL_MAX, true).map_err(|no| match no {
        No::Missing => Error::Io(TUNNEL, io::ErrorKind::NotFound),
        No::Loose => Error::Loose(TUNNEL),
        No::TooLarge => Error::Io(TUNNEL, io::ErrorKind::FileTooLarge),
        No::Io(kind) => Error::Io(TUNNEL, kind),
    })
}

/// Writes the copy that `sift setup` imports.
pub fn save_tunnel(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    replace(path, true, |f| f.write_all(bytes)).map_err(io(TUNNEL))
}

/// Why there are no bytes.
#[derive(Debug, PartialEq, Eq)]
enum No {
    Missing,
    Loose,
    TooLarge,
    Io(io::ErrorKind),
}

impl From<io::Error> for No {
    fn from(e: io::Error) -> No {
        match e.kind() {
            io::ErrorKind::NotFound => No::Missing,
            kind => No::Io(kind),
        }
    }
}

fn read(path: &Path, max: u64, owner_only: bool) -> Result<Vec<u8>, No> {
    // Asked first, since opening a named pipe would wait for ever
    if !fs::metadata(path)?.is_file() {
        return Err(No::Io(io::ErrorKind::InvalidInput));
    }
    let file = File::open(path)?;
    if owner_only && !owner_only::is(&file)? {
        return Err(No::Loose);
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(No::TooLarge);
    }
    Ok(bytes)
}

/// Writes beside the file, makes that durable, then renames it into place. Cut off at any point, the old file is whole;
/// what is left of the new one is removed by the next write.
fn replace(
    path: &Path,
    owner_only: bool,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let temporary = PathBuf::from(name);
    remove(&temporary)?;
    let written = (|| {
        let mut file = if owner_only {
            let file = owner_only::create(&temporary)?;
            // Some volumes have no permissions to set. A secret does not go there.
            if !owner_only::is(&file)? {
                return Err(io::ErrorKind::Unsupported.into());
            }
            file
        } else {
            File::create_new(&temporary)?
        };
        fill(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = remove(&temporary);
        return written;
    }
    // The rename itself is only durable once the folder is. Windows has no such call.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
