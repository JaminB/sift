//! A hash with a key, for the tables that a stranger could otherwise fill or aim at.
//!
//! The key is passed in like all randomness, so that a run in the simulator repeats exactly (issue #130). `RandomState` asks
//! the system for its own.

use std::hash::{DefaultHasher, Hash, Hasher};

/// From the system's generator, new in every run. Never shown or sent.
pub type Key = [u8; 20];

pub struct Keyed(Key);

impl Keyed {
    pub fn new(key: Key) -> Self {
        Self(key)
    }

    /// The key goes in first, so what it makes of `what` cannot be known without it.
    pub fn hash(&self, what: impl Hash) -> u64 {
        let mut hasher = DefaultHasher::new();
        hasher.write(&self.0);
        what.hash(&mut hasher);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests;
