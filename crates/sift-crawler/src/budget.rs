//! The budgets of SPEC 8.4, which are the owner's to lower, and the two of them that are counted here: memory for info
//! dicts, and the questions of a lookup.

use std::sync::{Arc, Mutex, MutexGuard};

/// The most each budget may be. The config refuses more, and [`Budgets::new`] does so again: what comes through the pipe
/// is not believed to have been checked.
pub const MAX_QUERIES: u32 = 400;
pub const MAX_CONNECTIONS: u32 = 512;
pub const MAX_METADATA: u64 = 256 << 20;
pub const MAX_LOOKUPS: u32 = 16;
pub const MAX_INFO_DICT: u64 = 16 << 20;

/// A dict over this is large: more than what is asked for at once (32 pieces, SPEC 8.1). Few torrents have one.
const LARGE: u64 = 512 << 10;

/// Budgets within their bounds: there is no other way to make one.
///
/// ```compile_fail,E0451
/// use sift_crawler::budget::Budgets;
/// let _ = Budgets { queries: 100_000, ..Budgets::default() };
/// ```
///
/// Nothing in here is a courtesy limit (see [`courtesy`](crate::courtesy)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budgets {
    queries: u32,
    connections: u32,
    metadata: u64,
    lookups: u32,
    info_dict: u64,
}

impl Budgets {
    /// `None` when one is over its hard maximum, or 0 where nothing would work, or a dict could never fit. Nothing is
    /// rounded into place: a number like that means that something is wrong.
    pub fn new(
        queries: u32,
        connections: u32,
        metadata_bytes: u64,
        lookups: u32,
        info_dict_bytes: u64,
    ) -> Option<Self> {
        let ok = (1..=MAX_QUERIES).contains(&queries)
            && (1..=MAX_CONNECTIONS).contains(&connections)
            && metadata_bytes <= MAX_METADATA
            && lookups <= MAX_LOOKUPS
            && (1..=MAX_INFO_DICT.min(metadata_bytes)).contains(&info_dict_bytes);
        ok.then_some(Self {
            queries,
            connections,
            metadata: metadata_bytes,
            lookups,
            info_dict: info_dict_bytes,
        })
    }

    /// Queries a second, once risen.
    pub fn queries(&self) -> u32 {
        self.queries
    }

    /// Connections at once.
    pub fn connections(&self) -> u32 {
        self.connections
    }

    /// The largest info dict that is asked for.
    pub fn info_dict_bytes(&self) -> u64 {
        self.info_dict
    }

    /// For one hash whose sampling node knew no peers.
    pub fn lookup(&self) -> Lookup {
        Lookup(self.lookups)
    }
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            queries: 200,
            connections: 128,
            metadata: 64 << 20,
            lookups: 8,
            info_dict: 4 << 20,
        }
    }
}

/// The questions one hash may still cost beyond the node that named it.
#[derive(Debug)]
pub struct Lookup(u32);

impl Lookup {
    /// Counts one more question, or says that there may be none.
    pub fn take(&mut self) -> bool {
        let left = self.0.checked_sub(1);
        self.0 = left.unwrap_or(0);
        left.is_some()
    }
}

/// Memory for info dicts between the peer's word for its size and the record. Clones share it.
///
/// What is counted is the size promised, before the first piece is asked for: were it the bytes that arrived, a
/// hundred fetches could each begin and none have room to end. A promise costs a peer nothing, so 16 of them with 4 MiB
/// each could hold everything for as long as a fetch may take. That is why large dicts together get half of it at
/// most, and the others always have the rest.
#[derive(Clone)]
pub struct Metadata {
    most: u64,
    one: u64,
    used: Arc<Mutex<Used>>,
}

#[derive(Default)]
struct Used {
    all: u64,
    large: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NoRoom {
    /// Not now. Whoever waits keeps its connection and its timers.
    Now,
    /// Larger than any dict may be. Close the connection (H6).
    Ever,
}

impl Metadata {
    pub fn new(b: &Budgets) -> Self {
        Self {
            most: b.metadata,
            one: b.info_dict,
            used: Arc::default(),
        }
    }

    /// Room for a dict of this size.
    pub fn hold(&self, bytes: u64) -> Result<Held, NoRoom> {
        if bytes > self.one {
            return Err(NoRoom::Ever);
        }
        let large = if bytes > LARGE { bytes } else { 0 };
        let mut used = lock(&self.used);
        // One large dict alone may take more than half, or a small budget would have no room for it, ever
        let crowded = large > 0 && used.large > 0 && used.large + large > self.most / 2;
        if crowded || used.all + bytes > self.most {
            return Err(NoRoom::Now);
        }
        used.all += bytes;
        used.large += large;
        Ok(Held {
            bytes,
            large,
            used: self.used.clone(),
        })
    }

    /// Bytes promised or held.
    pub fn used(&self) -> u64 {
        lock(&self.used).all
    }
}

/// Room for one dict. It goes along with the dict, also through a queue, and is given back when it is dropped: at the end,
/// on an error, when a task is given up or panics.
#[must_use = "the room is given back when this is dropped"]
pub struct Held {
    bytes: u64,
    large: u64,
    used: Arc<Mutex<Used>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut used = lock(&self.used);
        used.all -= self.bytes;
        used.large -= self.large;
    }
}

/// Nothing panics while one of these is held. If it did, the numbers would still be whole.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests;
