//! For tests, here and of the keeper: a store of an older Sift.

use super::{Backend, Peers, Seen, renew::make_as};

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
