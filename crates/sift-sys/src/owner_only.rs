//! Files only their owner may open: keys, the token, the tunnel config and the log (SPEC 11).
//!
//! Such a file is made owner-only in the call that creates it. Tightening it afterwards would leave a moment in which
//! another account can open it and keep reading through that handle.

use std::{fs::File, io, path::Path};

#[cfg(unix)]
#[path = "owner_only/unix.rs"]
mod system;
#[cfg(windows)]
#[path = "owner_only/windows.rs"]
mod system;

/// Makes a file that was not there, open for reading and writing. Fails when anything has that name already, a
/// dangling link too.
pub fn create(path: &Path) -> io::Result<File> {
    system::create(path)
}

/// Whether only the account Sift runs as, and the system's administrators (who can read everything anyway), may open
/// this file. Asked of the open file, not of its name, so it is the file that is then read.
///
/// Not seen: the extended access lists of macOS, which can let another account in while the mode says 0600.
pub fn is(file: &File) -> io::Result<bool> {
    system::is(file)
}

#[cfg(test)]
mod tests;
