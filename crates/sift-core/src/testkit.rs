//! For tests, here and in other crates: a record without a torrent and without a filter. Never in the program: a scan in
//! `workspace.rs` keeps the feature out of it.

use crate::{
    code::Beside,
    record::{Attributes, File, Hashes, Record, describe},
    text::Oddities,
};
use sift_wire::id::InfoHash;
use std::cell::Cell;

thread_local! {
    static WIPED: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn count_a_wipe() {
    WIPED.set(WIPED.get() + 1);
}

/// How many records this thread wiped. Nobody may look at memory once it was given back.
pub fn wiped() -> usize {
    WIPED.get()
}

/// A torrent of one file. `size` also tells it from another.
pub fn record(name: &str, size: u32) -> Record {
    let files = vec![File {
        path: name.to_owned(),
        length: size.into(),
        attributes: Attributes::default(),
        oddities: Oddities::default(),
        beside: Beside::Same,
    }];
    let mut r = torrent(name, files);
    r.single = true;
    r
}

/// A torrent of these files, with what follows from them worked out as for a real one.
pub fn torrent(name: &str, files: Vec<File>) -> Record {
    Record {
        hashes: Hashes::V1(InfoHash([1; 20])),
        name: name.to_owned(),
        single: false,
        padding: 0,
        piece_length: 1 << 32,
        piece_count: u64::from(files.iter().any(|f| f.length > 0)),
        private: false,
        source: None,
        publisher: None,
        publisher_url: None,
        other_keys: Vec::new(),
        similar: 0,
        collections: 0,
        dict_size: 100,
        oddities: Oddities::default(),
        derived: describe(name, &files),
        identities: Vec::new(),
        halves_differ: false,
        files,
    }
}
