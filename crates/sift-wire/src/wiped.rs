//! Memory that is set to zero before it is given back. An info dict may turn out to be one the filter refuses, and then
//! nothing of it may linger (SPEC 4.1), but nobody knows that while its pieces are still coming in. Keys, and files that
//! hold them, use it too.

use std::{
    fmt,
    hint::black_box,
    ops::{Deref, DerefMut},
};

/// Bytes that are wiped when dropped, and wiped where they were when they have to move to grow.
///
/// `black_box` keeps the compiler from leaving the writes out. That is its practice, not a promise of the language, and
/// copies the operating system made are out of reach. So is the last block of a dict, up to 63 bytes, which each hasher
/// leaves on the stack.
#[derive(Default, PartialEq, Eq)]
pub struct Wiped(Vec<u8>);

impl Wiped {
    pub fn with_capacity(n: usize) -> Wiped {
        Wiped(Vec::with_capacity(n))
    }

    /// Adds bytes. The room held is never more than twice what was put in, or what was asked for at the start.
    pub fn push(&mut self, bytes: &[u8]) {
        let len = self.0.len() + bytes.len();
        if len > self.0.capacity() {
            let mut bigger = Wiped::with_capacity(len.max(2 * self.0.len()));
            bigger.0.extend_from_slice(&self.0);
            *self = bigger;
        }
        self.0.extend_from_slice(bytes);
    }

    /// The memory in use, filled or not.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

/// Takes the memory over without a copy.
impl From<Vec<u8>> for Wiped {
    fn from(bytes: Vec<u8>) -> Wiped {
        Wiped(bytes)
    }
}

impl Deref for Wiped {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// What is there may be changed in place, but not grow this way.
impl DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for Wiped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// For memory that is somebody else's, or used again.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    #[cfg(test)]
    tests::wiped(bytes);
    black_box(bytes);
}

#[cfg(test)]
mod tests;
