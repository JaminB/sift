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

use sha2::{Digest, Sha256};
use sift_wire::id::InfoHash;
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
        assert!(label.len() > 20);
        hmac(&self.0, [label.as_bytes()].iter().chain(parts))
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
        Self(hmac(&key.0, [&hash.0[..]].iter()))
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
fn hmac<'a>(key: &[u8; 32], data: impl Iterator<Item = &'a &'a [u8]>) -> [u8; 32] {
    let pad = |with: u8| {
        let mut block = [with; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        Sha256::new_with_prefix(block)
    };
    let mut inner = pad(0x36);
    data.for_each(|part| inner.update(part));
    pad(0x5c).chain_update(inner.finalize()).finalize().into()
}

#[cfg(test)]
mod tests;
