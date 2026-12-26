//! The two kinds of 20-byte names in the DHT. They share one key space but are never the same thing, so they are two
//! types.

use std::fmt;

/// A DHT node's id, or a random target in the same space.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 20]);

/// A torrent's info-hash: SHA-1 for v1, the first 20 bytes of SHA-256 for v2.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfoHash(pub [u8; 20]);

impl fmt::Debug for NodeId {
    /// Without the id: with one, a log could tell which node was asked.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeId")
    }
}

impl fmt::Debug for InfoHash {
    /// Without the hash: before the filter ran, none may reach a log (SPEC 4.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InfoHash")
    }
}

#[cfg(test)]
mod tests;
