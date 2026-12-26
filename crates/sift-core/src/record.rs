//! An accepted torrent as it goes into the store.
//!
//! Only what the pipe needs to be built and tested: the fields of SPEC 7 come with issue #27. They go in here, with
//! `write` and `read` beside them; the framing does not know what a record holds.

use crate::pipe::frame::{Reader, TooLong, Writer};
use sift_wire::{id::InfoHash, wiped::Wiped};
use std::fmt;

/// The longest name (SPEC 13). One over it is refused before there is a record.
pub const MAX_NAME: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub hash: InfoHash,
    /// Cleaned, and still a stranger's words.
    pub name: String,
    pub size: u64,
}

impl Record {
    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), TooLong> {
        w.raw(&self.hash.0);
        w.bytes(self.name.as_bytes(), MAX_NAME)?;
        w.u64(self.size);
        Ok(())
    }

    /// For one that is refused after all: its words must not linger (SPEC 4.1). The hash is a value that is copied
    /// about, out of reach.
    pub fn wipe(self) {
        // Taken apart, so that a new field has to be thought of here
        let Self {
            hash: _,
            name,
            size: _,
        } = self;
        drop(Wiped::from(name.into_bytes()));
    }

    pub(crate) fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            hash: InfoHash(r.array()?),
            name: r.text(MAX_NAME)?,
            size: r.u64()?,
        })
    }
}

impl fmt::Debug for Record {
    /// Without what it holds: neither names nor hashes belong in a log (SPEC 11).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Record")
    }
}

#[cfg(test)]
mod tests;
