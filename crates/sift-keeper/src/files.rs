//! The files of the data directory (SPEC 4.9, 11): one instance, whole writes, and what happens to a file that cannot be
//! read.

use crate::rules;
use sift_core::nodes;
use sift_store::deny;
use sift_sys::owner_only;
use sift_wire::{
    socks::{self, Login, NoLogin},
    wiped::Wiped,
};
use std::{
    fmt, fs,
    fs::{File, OpenOptions, TryLockError},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The files Sift replaces whole. The store, the index and the log look after themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// The signed rule set.
    Rules,
    /// The version of the newest rule set that was ever in use.
    RulesSeen,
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
    /// That a VPN was seen in `direct` mode. It is empty: that it is there is all it says.
    VpnSeen,
}

impl Kept {
    pub const ALL: [Kept; 8] = [
        Kept::Rules,
        Kept::RulesSeen,
        Kept::InstallKey,
        Kept::Deny,
        Kept::Files,
        Kept::Endpoint,
        Kept::Nodes,
        Kept::VpnSeen,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kept::Rules => "rules/rules.bin",
            Kept::RulesSeen => "rules/seen",
            Kept::InstallKey => "install.key",
            Kept::Deny => "deny.bin",
            Kept::Files => "files.bin",
            Kept::Endpoint => "endpoint.json",
            Kept::Nodes => "nodes.bin",
            Kept::VpnSeen => VPN_SEEN,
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

    fn bit(self) -> u8 {
        1 << self as u8
    }

    /// The most that is read into memory: SPEC 4.4, 6.5 and 13.
    fn max(self) -> u64 {
        match self {
            Kept::InstallKey | Kept::Endpoint | Kept::RulesSeen | Kept::VpnSeen => 4 << 10,
            Kept::Rules => rules::MAX_FILE as u64,
            Kept::Nodes => nodes::LONGEST as u64,
            Kept::Deny | Kept::Files => deny::MAX_BYTES as u64,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The environment does not say where this user's files are.
    NoPlaces,
    /// Another Sift uses this data directory.
    Busy,
    /// Others can open a file that holds a secret, so the secret may be known.
    Loose(&'static str),
    /// Not what Sift writes there, and left as it is.
    Unreadable(&'static str),
    /// Written by a newer Sift, and left as it is.
    Newer(&'static str),
    /// It is there already and is never replaced.
    Exists(&'static str),
    /// This file was made with an `install.key` that is not there. A new key would make every mark in it meaningless.
    KeyGone(&'static str),
    /// This file was made with another `install.key`, so nothing in it can be found.
    OtherKey(&'static str),
    /// Marks would be lost: the file was not read in this run, or could not be.
    NotRead(&'static str),
    /// The file of `egress.proxy_login` holds something else.
    NoLogin(NoLogin),
    /// Another program has it locked.
    Held(&'static str),
    Io(&'static str, io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoPlaces => {
                f.write_str("the environment does not say where this user's files are")
            }
            Error::Busy => f.write_str("Sift is already running with this data directory"),
            Error::Loose(name) => {
                write!(
                    f,
                    "other accounts on this machine can open {name}: what it holds may be known. "
                )?;
                f.write_str(match *name {
                    "endpoint.json" => "Delete it: Sift then makes a new token",
                    "install.key" => {
                        "Make it yours alone, and do not delete it: deny.bin means nothing without it"
                    }
                    _ => "Make it yours alone",
                })
            }
            Error::Unreadable(name @ "store.redb") => write!(
                f,
                "{name} is damaged; it was left as it is. Put a copy of it back if there is one, or move it away: Sift then begins a new store and learns the torrents again"
            ),
            Error::Unreadable(name) => write!(f, "{name} is damaged; it was left as it is"),
            Error::Newer(name) => write!(
                f,
                "{name} was written by a newer Sift, which this one cannot read; it was left as it is"
            ),
            Error::Exists(name) => write!(f, "{name} is there already and is never replaced"),
            Error::KeyGone(name) => write!(
                f,
                "install.key is gone and {name} was made with it. Put the key back: no new one is made"
            ),
            Error::OtherKey(name) => write!(
                f,
                "{name} was made with another install.key. Put that key back; both were left as they are"
            ),
            Error::NotRead(name) => write!(f, "{name} was not read, so it is not replaced"),
            Error::NoLogin(why) => write!(f, "{LOGIN} cannot be used: {why}"),
            Error::Held(name) => write!(
                f,
                "another program holds {name}, perhaps a backup or a virus scanner. Close it or wait until it is done, and start Sift again if it has ended"
            ),
            Error::Io(name, kind) => write!(f, "{name}: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn io(name: &'static str) -> impl Fn(io::Error) -> Error {
    move |e| Error::Io(name, e.kind())
}

/// The data directory, held for as long as this lives.
#[derive(Debug)]
pub struct Data {
    dir: PathBuf,
    /// The system lets go of it when the process ends, however it ends. The file itself stays: removing it would let two
    /// instances hold two different files of one name.
    lock: File,
    /// A bit for each file whose content, or absence, is known in this run.
    known: AtomicU8,
    /// Something keeps the search index in this folder.
    indexer: AtomicBool,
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
                lock,
                known: AtomicU8::new(0),
                indexer: AtomicBool::new(false),
            }),
            Err(TryLockError::WouldBlock) => Err(Error::Busy),
            Err(TryLockError::Error(e)) => Err(io("sift.lock")(e)),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// For the one that keeps the search index. `false` when there is one already.
    pub(crate) fn begin_index(&self) -> bool {
        !self.indexer.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn end_index(&self) {
        self.indexer.store(false, Ordering::Release);
    }

    /// Whether there is anything under this name, a link to nothing too. None if that cannot be told, as when the whole
    /// directory is gone.
    pub fn has(&self, file: Kept) -> Option<bool> {
        has(&self.dir, file.name()).ok()
    }

    /// Reads a file and hands it to `parse`, which says `None` to anything it did not write itself.
    pub fn load<T>(
        &self,
        file: Kept,
        now: SystemTime,
        parse: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<Loaded<T>, Error> {
        let (path, name) = (self.dir.join(file.name()), file.name());
        self.known.fetch_and(!file.bit(), Ordering::Relaxed);
        let loaded = match read(&path, name, file.max(), file.owner_only())? {
            Found::Missing => Loaded::Missing,
            Found::Bytes(bytes) if let Some(value) = parse(&bytes) => Loaded::Fine(value),
            _ if !file.replaceable() => return Err(Error::Unreadable(name)),
            _ => {
                rename(&path, &self.unused(file, now), name)?;
                Loaded::SetAside
            }
        };
        self.known.fetch_or(file.bit(), Ordering::Relaxed);
        Ok(loaded)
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

    /// Replaces a file with what `fill` writes, all of it or nothing. The two files of marks only after a `load` that
    /// went well: a damaged one is not written over.
    pub fn save(
        &self,
        file: Kept,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), Error> {
        let (path, name) = (self.dir.join(file.name()), file.name());
        match file {
            Kept::InstallKey => {
                if there(&path) {
                    return Err(Error::Exists(name));
                }
                for marks in [Kept::Deny, Kept::Files].map(Kept::name) {
                    if there(&self.dir.join(marks)) {
                        return Err(Error::KeyGone(marks));
                    }
                }
            }
            Kept::Deny | Kept::Files => self.was_read(file)?,
            Kept::Rules | Kept::RulesSeen => {
                fs::create_dir_all(self.dir.join("rules")).map_err(io(name))?;
                sync_folder(&self.dir).map_err(io(name))?;
            }
            _ => {}
        }
        replace(&path, name, file.owner_only(), fill)
    }

    /// Opens a file of marks to change bytes in the middle of it. Under the same rule as `save`, and it makes no file.
    pub fn reopen(&self, file: Kept) -> Result<File, Error> {
        self.was_read(file)?;
        let path = self.dir.join(file.name());
        patient(|| {
            let mut open = OpenOptions::new();
            open.read(true).write(true);
            open.open(&path).map_err(io(file.name()))
        })
    }

    fn was_read(&self, file: Kept) -> Result<(), Error> {
        if self.known.load(Ordering::Relaxed) & file.bit() == 0 {
            return Err(Error::NotRead(file.name()));
        }
        Ok(())
    }
}

/// Closing the file is not enough: the lock goes only when the last process that has the open file closes it. A crawler
/// that is being started has it until its program runs, and on macOS one that could not be started has it for a moment
/// after the keeper was told so. The next start of Sift would be refused then.
impl Drop for Data {
    fn drop(&mut self) {
        // If this fails, closing the file is what is left
        let _ = self.lock.unlock();
    }
}

/// The imported tunnel config in the data directory.
pub const TUNNEL_NAME: &str = "tunnel.conf";
pub(crate) const TUNNEL: &str = "the tunnel config";
const TUNNEL_MAX: u64 = 64 << 10;

/// Reads the imported tunnel config, which holds a private key, wherever `egress.wireguard` says it is.
pub fn load_tunnel(path: &Path) -> Result<Wiped, Error> {
    match read(path, TUNNEL, TUNNEL_MAX, true)? {
        Found::Bytes(bytes) => Ok(bytes),
        Found::Missing => Err(Error::Io(TUNNEL, io::ErrorKind::NotFound)),
        Found::Damaged => Err(Error::Unreadable(TUNNEL)),
    }
}

const VPN_SEEN: &str = "vpn.seen";

/// Takes away what says that a VPN was seen, also while Sift runs. False if it was not there.
pub(crate) fn forget_vpn(dir: &Path) -> Result<bool, Error> {
    let path = dir.join(VPN_SEEN);
    if !has(dir, VPN_SEEN).map_err(io(VPN_SEEN))? {
        return Ok(false);
    }
    patient(|| remove(&path).map_err(io(VPN_SEEN)))?;
    sync_folder(dir).map_err(io(VPN_SEEN))?;
    Ok(true)
}

const LOGIN: &str = "the file of egress.proxy_login";

/// Reads the user name and password for the proxy, wherever `egress.proxy_login` says they are.
pub fn load_login(path: &Path) -> Result<Login, Error> {
    match read(path, LOGIN, socks::MAX_LOGIN_FILE as u64, true)? {
        Found::Bytes(bytes) => Login::read(&bytes).map_err(Error::NoLogin),
        Found::Missing => Err(Error::Io(LOGIN, io::ErrorKind::NotFound)),
        Found::Damaged => Err(Error::NoLogin(NoLogin::NotTwoLines)),
    }
}

/// Reads the file the owner wants to import, wherever it is and whoever else can open it. `None` when it is no file or
/// over 64 KiB.
pub(crate) fn load_import(path: &Path) -> Result<Option<Wiped>, Error> {
    const NAME: &str = "the file";
    match read(path, NAME, TUNNEL_MAX, false)? {
        Found::Bytes(bytes) => Ok(Some(bytes)),
        Found::Missing => Err(Error::Io(NAME, io::ErrorKind::NotFound)),
        Found::Damaged => Ok(None),
    }
}

/// Writes the copy that `sift setup` imports.
pub fn save_tunnel(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    replace(path, TUNNEL, true, |f| f.write_all(bytes))
}

/// Removes what a write of the copy that was cut off left behind, key and all.
pub(crate) fn drop_tunnel_left(path: &Path) -> Result<(), Error> {
    remove(&temporary(path)).map_err(io(TUNNEL))
}

/// Tries again for a third of a second: a virus scanner or a backup holds a file for a moment, which on Windows stops
/// others from opening or renaming it. What is still wrong then is an error, and never a reason to call a file damaged.
pub(crate) fn patient<T>(mut attempt: impl FnMut() -> Result<T, Error>) -> Result<T, Error> {
    for wait in [50, 100, 200] {
        match attempt() {
            Err(Error::Io(_, kind)) if kind != io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(wait));
            }
            done => return done,
        }
    }
    attempt()
}

pub(crate) fn rename(from: &Path, to: &Path, name: &'static str) -> Result<(), Error> {
    patient(|| fs::rename(from, to).map_err(io(name)))
}

/// Takes the answer of [`owner_only::is`]. No answer is not a yes.
pub(crate) fn owners_alone(answer: io::Result<bool>, name: &'static str) -> Result<(), Error> {
    match answer {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::Loose(name)),
        Err(e) => Err(io(name)(e)),
    }
}

/// Whether the name is taken, by a link to nothing too. When that cannot be told, it is.
pub(crate) fn there(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

fn has(dir: &Path, name: &str) -> io::Result<bool> {
    match fs::symlink_metadata(dir.join(name)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound && dir.is_dir() => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Debug)]
enum Found {
    /// Some hold keys, so all are wiped after use.
    Bytes(Wiped),
    Missing,
    /// Too large, or no file.
    Damaged,
}

fn read(path: &Path, name: &'static str, max: u64, owner_only: bool) -> Result<Found, Error> {
    patient(|| {
        // Asked first, since opening a named pipe would wait for ever
        match fs::metadata(path) {
            Ok(m) if !m.is_file() => return Ok(Found::Damaged),
            // A link to a disk that is not mounted looks like no file at all. The link may also be the folder.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && !there(path)
                    && path.parent().is_none_or(|p| p.exists() || !there(p)) =>
            {
                return Ok(Found::Missing);
            }
            other => other.map_err(io(name))?,
        };
        let file = File::open(path).map_err(io(name))?;
        if owner_only {
            owners_alone(owner_only::is(&file), name)?;
        }
        // A small file gets all its room at once: growing would leave pieces of a key behind. The few bytes over keep
        // std from reading the end into memory of its own.
        let mut bytes = Vec::with_capacity((max as usize).min(TUNNEL_MAX as usize) + 64);
        let read = file.take(max + 1).read_to_end(&mut bytes);
        let bytes = Wiped::from(bytes);
        read.map_err(io(name))?;
        Ok(if bytes.len() as u64 > max {
            Found::Damaged
        } else {
            Found::Bytes(bytes)
        })
    })
}

pub(crate) fn temporary(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    name.into()
}

/// Makes a file that only the owner can open.
pub(crate) fn create_owned(path: &Path, name: &'static str) -> Result<File, Error> {
    let file = owner_only::create(path).map_err(io(name))?;
    // Some volumes have no permissions to set. A secret does not go there.
    owners_alone(owner_only::is(&file), name).map_err(|e| match e {
        Error::Loose(_) => Error::Io(name, io::ErrorKind::Unsupported),
        other => other,
    })?;
    Ok(file)
}

/// Writes beside the file, makes that durable, then renames it into place. Cut off at any point, the old file or the new
/// one is whole; what is left of a new one is removed by the next write.
fn replace(
    path: &Path,
    name: &'static str,
    owner_only: bool,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), Error> {
    let temporary = temporary(path);
    remove(&temporary).map_err(io(name))?;
    let written = (|| {
        let mut file = if owner_only {
            create_owned(&temporary, name)?
        } else {
            File::create_new(&temporary).map_err(io(name))?
        };
        fill(&mut file).map_err(io(name))?;
        file.sync_all().map_err(io(name))?;
        drop(file);
        rename(&temporary, path, name)
    })();
    if written.is_err() {
        let _ = remove(&temporary);
        return written;
    }
    path.parent().map_or(Ok(()), sync_folder).map_err(io(name))
}

/// Makes a new name in this folder durable. On Windows std has no way to (a rename there would need
/// `MOVEFILE_WRITE_THROUGH`), so a power cut just after a write can bring the old file back, whole.
pub(crate) fn sync_folder(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
