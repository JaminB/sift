//! What Sift keeps of a torrent (SPEC 7). Plain owned data: nothing in it borrows from the info dict.
//!
//! No `Debug` here shows a name, a path or a hash: a record passed the filter, but a log is still no place for it.

use crate::{
    guess::{self, Content, Guesses},
    text::Oddities,
};
use sift_wire::id::InfoHash;
use std::{cmp::Reverse, collections::HashMap, fmt};

/// Kinds of file kept in [`Derived::extensions`], the most frequent first.
pub const MAX_EXTENSIONS: usize = 32;
/// A longer ending is no kind of file but part of a name.
const LONGEST_EXTENSION: usize = 8;

#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub hashes: Hashes,
    /// `name.utf-8` if there is one, else `name`.
    pub name: String,
    /// One file that is the torrent, not a directory with one file in it.
    pub single: bool,
    pub files: Vec<File>,
    /// How many padding files were left out of `files` and of every count.
    pub padding: u32,
    pub piece_length: u64,
    pub piece_count: u64,
    pub private: bool,
    pub source: Option<String>,
    pub publisher: Option<String>,
    pub publisher_url: Option<String>,
    /// The names of keys Sift does not know. Never their values.
    pub other_keys: Vec<String>,
    /// How many torrents and collections it names as related (BEP 38).
    pub similar: u32,
    pub collections: u32,
    pub dict_size: u32,
    pub oddities: Oddities,
    pub derived: Derived,
}

/// The SHA-256 of an info dict (BEP 52).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct V2Hash(pub [u8; 32]);

impl V2Hash {
    /// As the DHT has it: the first 20 bytes.
    pub fn short(&self) -> InfoHash {
        let (short, _) = self.0.split_first_chunk().expect("20 of 32 bytes");
        InfoHash(*short)
    }
}

/// The hashes a torrent has, which also say what kind it is. The same whichever of them it was found under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashes {
    V1(InfoHash),
    V2(V2Hash),
    Hybrid(InfoHash, V2Hash),
}

impl Hashes {
    /// The hash a record is stored under: SHA-1 where there is one.
    pub fn key(&self) -> InfoHash {
        match self {
            Hashes::V1(h) | Hashes::Hybrid(h, _) => *h,
            Hashes::V2(h) => h.short(),
        }
    }

    /// The other hash a hybrid is found under. Whoever remembers what is stored must remember both.
    pub fn other(&self) -> Option<InfoHash> {
        match self {
            Hashes::Hybrid(_, h) => Some(h.short()),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct File {
    /// Its parts with `/` between them, without the torrent's name in front. A name, never a place on this machine:
    /// `..` and the like stand in it as the stranger wrote them.
    pub path: String,
    pub length: u64,
    pub attributes: Attributes,
}

/// What BEP 47 lets a torrent say about a file. A claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attributes {
    pub executable: bool,
    pub hidden: bool,
    pub symlink: bool,
    /// Said to be padding, by its mark or its name, and kept all the same because it may be something else. Programs
    /// that do not know the mark download it like any file.
    pub padding: bool,
}

/// What follows from the names and lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct Derived {
    pub total: u64,
    /// The place of the largest file in [`Record::files`], the first of them if there are several.
    pub largest: u32,
    /// Parts of the longest path.
    pub depth: u32,
    pub extensions: Vec<Extension>,
    pub guesses: Guesses,
}

/// How much of the torrent ends in this. Files without an ending are not listed.
#[derive(Clone, PartialEq, Eq)]
pub struct Extension {
    /// Small letters and digits, without the dot.
    pub name: String,
    pub files: u32,
    pub bytes: u64,
}

impl fmt::Debug for V2Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V2Hash")
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a record of {} files", self.files.len())
    }
}

impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a file of {} bytes", self.length)
    }
}

impl fmt::Debug for Derived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "derived from {} bytes", self.total)
    }
}

impl fmt::Debug for Extension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an extension of {} files", self.files)
    }
}

/// The ending of a file's name in small letters, if it looks like one.
pub fn extension(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    let (stem, end) = name.rsplit_once('.')?;
    let plain = (1..=LONGEST_EXTENSION).contains(&end.len())
        && end.bytes().all(|b| b.is_ascii_alphanumeric());
    (plain && !stem.is_empty()).then(|| end.to_ascii_lowercase())
}

/// Takes only text the filter has read: the finished name and paths of a record.
pub(crate) fn describe(name: &str, files: &[File]) -> Derived {
    let mut endings: HashMap<String, (u32, u64)> = HashMap::new();
    let mut content = Content::default();
    let (mut total, mut largest, mut depth) = (0, 0, 0);
    for (n, f) in files.iter().enumerate() {
        total += f.length;
        if f.length > files[largest].length {
            largest = n;
        }
        depth = depth.max(1 + f.path.matches('/').count());
        let ending = extension(&f.path);
        content.add(ending.as_deref(), f.length);
        if let Some(ending) = ending {
            let e = endings.entry(ending).or_default();
            e.0 += 1;
            e.1 += f.length;
        }
    }
    let mut extensions: Vec<_> = endings
        .into_iter()
        .map(|(name, (files, bytes))| Extension { name, files, bytes })
        .collect();
    extensions.sort_unstable_by(|a, b| {
        (Reverse((a.files, a.bytes)), &a.name).cmp(&(Reverse((b.files, b.bytes)), &b.name))
    });
    extensions.truncate(MAX_EXTENSIONS);
    let main = files.get(largest).map_or("", |f| &f.path);
    Derived {
        total,
        largest: largest as u32,
        depth: depth as u32,
        extensions,
        guesses: guess::guess(name, main, &content),
    }
}

#[cfg(test)]
mod tests;
