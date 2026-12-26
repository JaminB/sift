use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub fn is(file: &File) -> io::Result<bool> {
    let m = file.metadata()?;
    // SAFETY: takes no argument, touches no memory of ours and cannot fail.
    let me = unsafe { libc::geteuid() };
    Ok(tight(m.mode(), m.uid(), me))
}

/// A Linux access list shows in the group bits, so it is caught here too.
pub(super) fn tight(mode: u32, owner: u32, me: u32) -> bool {
    mode & 0o077 == 0 && (owner == me || owner == 0)
}
