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
#[derive(PartialEq, Eq)]
pub struct InstallKey([u8; 32]);

impl InstallKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self(key)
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
        Self(hmac(&key.0, &hash.0))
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

/// HMAC-SHA256 (RFC 2104). The key is shorter than a block, so it is never hashed itself.
fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let pad = |with: u8| {
        let mut block = [with; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests;
