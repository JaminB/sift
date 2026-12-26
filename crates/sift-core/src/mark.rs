//! What is left of a refused torrent: `HMAC(install_key, info-hash)` (SPEC 4.4).
//!
//! Outside this crate a [`Mark`] can only be computed. There is no way to make one of 32 bytes at hand, which could be a
//! hash as it is. A mark is made of a key and a hash:
//!
//! ```
//! use sift_core::mark::{InstallKey, Mark};
//! use sift_wire::id::InfoHash;
//! let _ = Mark::of(&InstallKey::new([7; 32]), &InfoHash([1; 20]));
//! ```
//!
//! and never of bytes:
//!
//! ```compile_fail,E0423
//! let _ = sift_core::mark::Mark([1; 32]);
//! ```
//!
//! ```compile_fail,E0277
//! let _: sift_core::mark::Mark = [1u8; 32].into();
//! ```

use crate::info;
use sha2::{Digest, Sha256};
use sift_wire::{id::InfoHash, peer::Verified};
use std::fmt;

/// The key of `install.key`.
#[derive(Clone, PartialEq, Eq)]
pub struct InstallKey([u8; 32]);

impl InstallKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// The same function over the parts of a file, to tell damage and another key. `label` keeps it apart from a mark, so
    /// it has to be longer than the 20 bytes of a hash.
    pub fn seal(&self, label: &'static str, parts: &[&[u8]]) -> [u8; 32] {
        let mut sealing = self.sealing(label);
        parts.iter().for_each(|part| sealing.add(part));
        sealing.done()
    }

    /// The same for parts that come one after the other.
    pub fn sealing(&self, label: &'static str) -> Sealing {
        assert!(label.len() > 20);
        let mut sealing = Sealing::new(&self.0);
        sealing.add(label.as_bytes());
        sealing
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for InstallKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstallKey")
    }
}

/// A refused torrent. Without the key it says nothing, and with it only whether a hash already known is the one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Mark([u8; 32]);

impl Mark {
    pub fn of(key: &InstallKey, hash: &InfoHash) -> Self {
        let mut hmac = Sealing::new(&key.0);
        hmac.add(&hash.0);
        Self(hmac.done())
    }

    /// The marks of a refused torrent: always two, since a hybrid is found under two hashes and a dict that could not be
    /// read does not say what it is.
    pub fn both(key: &InstallKey, refused: &Verified) -> [Self; 2] {
        info::both_hashes(refused).map(|hash| Self::of(key, &hash))
    }

    /// As the other process computed it.
    pub(crate) fn from_pipe(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// For the do-not-fetch set.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Mark {
    /// Without the bytes: a log with marks in it would be a list of refusals.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mark")
    }
}

/// HMAC-SHA256 (RFC 2104) under way.
pub struct Sealing {
    inner: Sha256,
    outer: Sha256,
}

impl Sealing {
    /// The key is shorter than a block, so it is never hashed itself.
    fn new(key: &[u8; 32]) -> Self {
        let pad = |with: u8| {
            let mut block = [with; 64];
            block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
            Sha256::new_with_prefix(block)
        };
        Self {
            inner: pad(0x36),
            outer: pad(0x5c),
        }
    }

    pub fn add(&mut self, part: &[u8]) {
        self.inner.update(part);
    }

    pub fn done(self) -> [u8; 32] {
        self.outer
            .chain_update(self.inner.finalize())
            .finalize()
            .into()
    }
}

#[cfg(test)]
mod tests;
