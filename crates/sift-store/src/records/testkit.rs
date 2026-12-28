//! For tests, here and of the keeper: a store of an older Sift, and one that is damaged.

use super::{Backend, HASHES, Id, LISTS, Peers, Seen, open, renew::make_as};
use sift_wire::id::InfoHash;

#[cfg(not(any(test, debug_assertions)))]
compile_error!("`testkit` is for tests");

/// A schema that never was: the numbers of a sighting stood there as text. It shows that an old file can be read and
/// becomes a new one, until there is a second schema to do it with.
pub(super) const BEFORE: u64 = 0;

pub(super) fn seen_before(row: &[u8]) -> Option<Seen> {
    let numbers: Vec<u64> = std::str::from_utf8(row)
        .ok()?
        .split(' ')
        .map(|n| n.parse().ok())
        .collect::<Option<_>>()?;
    let [first, last, times, nodes, count, at] = numbers[..] else {
        return None;
    };
    Some(Seen {
        first,
        last,
        times: times as u32,
        nodes: nodes as u32,
        peers: (at > 0).then_some(Peers {
            count: count as u16,
            at,
        }),
    })
}

/// Makes an empty one.
pub fn make_older(backend: Box<dyn Backend>) {
    make_as(backend, 5, BEFORE).expect("a file that can be written");
}

/// Writes something else over the list of a torrent. Only its seal shows that: for redb the file is whole.
pub fn spoil(backend: Box<dyn Backend>, id: Id) {
    let db = open(backend).expect("a store");
    let tx = db.begin_write().expect("a file that can be written");
    {
        let mut lists = tx.open_table(LISTS).expect("a store");
        let row = &b"no list"[..];
        lists.insert(id.0, row).expect("a file that can be written");
    }
    tx.commit().expect("a file that can be written");
    db.close().expect("a file that can be written");
}

/// Takes the row away that leads from this hash to its torrent. The sum beside it stays, so the store can notice.
pub fn lose(backend: Box<dyn Backend>, hash: InfoHash) {
    let db = open(backend).expect("a store");
    let tx = db.begin_write().expect("a file that can be written");
    {
        let mut hashes = tx.open_table(HASHES).expect("a store");
        let row = hashes.remove(&hash.0).expect("a file that can be written");
        assert!(row.is_some(), "a hash that is stored");
    }
    tx.commit().expect("a file that can be written");
    db.close().expect("a file that can be written");
}
