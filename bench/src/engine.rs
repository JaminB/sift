//! What both engines must do, so that the measuring code cannot treat one differently.

use crate::{
    R,
    corpus::{Dictionary, Item, Query},
};
use std::{collections::BTreeMap, path::Path};

/// A torrent met again.
#[derive(Clone, Copy)]
pub struct Sighting {
    pub id: u64,
    pub seen: u64,
    pub swarm: u64,
}

pub const PAGE: usize = 25;
/// How much a match in the name counts above one in a path (SPEC 8.7; the weight itself is not decided).
pub const NAME_WEIGHT: f32 = 4.0;

/// The order of SPEC 8.7: the score of the text, raised by at most a quarter for seeders and for being seen lately. The
/// SQL of the other engine says the same.
pub fn boost(seen: u64, swarm: u64) -> f32 {
    let days = crate::generate::NOW.saturating_sub(seen) / crate::generate::DAY;
    1.0 + 0.01 * swarm.min(15) as f32 + 0.01 * 10_u64.saturating_sub(days) as f32
}

/// What one table or kind of file takes: its name, the bytes put into it (0 if the engine does not say), and its bytes on
/// the disk.
pub type Room = (String, u64, u64);

pub trait Engine {
    /// The next id: everything below was added.
    fn next(&self) -> R<u64>;
    /// Stores these. On the disk for good when it returns.
    fn add(&mut self, items: &[Item]) -> R<()>;
    /// Makes everything stored so far searchable, on the disk for good. Nothing to do where the index is part of the store.
    fn index(&mut self) -> R<()>;
    /// Finishes work in the background, so that the disk holds what it will go on holding.
    fn settle(&mut self) -> R<()>;
    /// Makes it as small as the engine can.
    fn compact(&mut self) -> R<()>;
    fn sight(&mut self, these: &[Sighting]) -> R<()>;
    fn delete(&mut self, ids: &[u64]) -> R<()>;
    /// Drops what deleted torrents left in the index (SPEC 4.5).
    fn purge(&mut self) -> R<()>;
    /// Another view of it, for another thread.
    fn searcher(&self) -> R<Box<dyn Search + Send>>;
    /// Where the bytes on the disk are.
    fn rooms(&self) -> R<Vec<Room>>;
    /// Of each torrent from this id on: when it was last seen, and its swarm, as the store has it.
    fn numbers(&self, from: u64) -> R<BTreeMap<u64, (u64, u64)>>;
    /// Looks for damage, for torrents that a table or the index lacks or has beyond the others, and for numbers in the
    /// index that are not the store's.
    fn check(&mut self) -> R<()>;
}

pub trait Search {
    /// The first page, with its records read from the store. Relevance first, but for prefixes and filters: last seen first.
    fn page(&mut self, query: &Query) -> R<Vec<u64>>;
    /// The same page by the score of the text alone.
    fn plain(&mut self, query: &Query) -> R<Vec<u64>>;
    /// Every match, in any order.
    fn all(&mut self, query: &Query) -> R<Vec<u64>>;
    /// One torrent by its hash, its file list unpacked: how many files.
    fn fetch(&mut self, hash: &[u8; 20]) -> R<Option<u64>>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Sqlite,
    Tantivy,
}

impl Kind {
    pub const ALL: [Self; 2] = [Self::Sqlite, Self::Tantivy];

    pub fn name(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Tantivy => "tantivy",
        }
    }

    pub fn open(self, dir: &Path, dictionary: Dictionary) -> R<Box<dyn Engine>> {
        std::fs::create_dir_all(dir)?;
        Ok(match self {
            Self::Sqlite => Box::new(crate::sqlite::Sqlite::open(dir, dictionary)?),
            Self::Tantivy => Box::new(crate::tantive::Tantive::open(dir, dictionary)?),
        })
    }
}

#[cfg(test)]
mod tests;
