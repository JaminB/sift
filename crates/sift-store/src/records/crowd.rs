//! The rows by which torrents are looked at together (SPEC 5.3). What they mean is decided in [`sift_core::crowd`]; here
//! they are found, counted and kept.
//!
//! Nothing here says of a torrent that it is marked: that is worked out from the rows whenever somebody asks. But an index
//! has a copy of it, so it has to hear when the marks of stored torrents become others. One new torrent can change those of
//! a million, so it is not told at once: the group is noted in `moved`, and with each commit a bounded number of its
//! torrents are put on the list for the index ([`Writing::catch_up`]).

use super::{Fault, META_TURN, Writing, read::id_of, with_id};
use redb::{ReadableTable, TableDefinition};
use sift_core::crowd::{self, Crowd, Group, Row, Verdict, group_of, touched, verdict};

/// A row of [`crowd::rows`] and an id.
pub(super) type Key = [u8; 34];
/// How far a group has been gone through: [`BEGUN`] and [`AGAIN`], and behind the group's part the key of the last row.
pub(super) type Way = [u8; 18];

pub(super) const CROWD: TableDefinition<&Key, ()> = TableDefinition::new("crowd");
/// The groups whose marks changed and whose torrents the index has not all been told of.
pub(super) const MOVED: TableDefinition<&Group, &Way> = TableDefinition::new("moved");

const BEGUN: u8 = 1;
/// It changed once more after some of its torrents were noted, so it has to be gone through again.
const AGAIN: u8 = 2;
pub(super) const FROM_THE_START: Way = [0; 18];

/// Rows gone through in one commit, for all groups together. An index takes a torrent anew in about 0.2 ms, so this is
/// about half a second of its time. A million copies are through in 500 commits, about an hour and a half.
///
/// Few in the tests, which would else never see a second commit of it.
pub(super) const AT_ONCE: usize = if cfg!(test) { 24 } else { 2_000 };
/// And of one group before it is the turn of the next, so that a long one holds up no other.
const OF_ONE: usize = if cfg!(test) { 7 } else { 250 };
/// What looking at a group counts at least, or many empty ones would cost more than a long one.
const A_LOOK: usize = 5;

/// The table, for [`verdict`].
pub(super) struct Rows<'a, T>(pub &'a T);

fn first(group: &Group, class: u8, title: u64) -> Key {
    let mut out = [class; 34];
    out[..17].copy_from_slice(group);
    out[18..26].copy_from_slice(&title.to_be_bytes());
    out[26..].fill(0);
    out
}

fn last(group: &Group, class: u8) -> Key {
    let mut out = [u8::MAX; 34];
    out[..17].copy_from_slice(group);
    out[17] = class;
    out
}

impl<T: ReadableTable<&'static Key, ()>> Crowd for Rows<'_, T> {
    type Error = Fault;

    /// From title to title, whatever number of rows each has.
    fn titles(&self, group: &Group, class: u8, most: usize) -> Result<usize, Fault> {
        let mut next = Some(0);
        for n in 0..most {
            let Some(from) = next else { return Ok(n) };
            let mut rows = self
                .0
                .range(&first(group, class, from)..=&last(group, class))?;
            let Some(row) = rows.next() else {
                return Ok(n);
            };
            let title = row?.0.value()[18..26].try_into().expect("8 bytes");
            next = u64::from_be_bytes(title).checked_add(1);
        }
        Ok(most)
    }

    fn count(&self, group: &Group, class: u8, most: usize) -> Result<usize, Fault> {
        let rows = self
            .0
            .range(&first(group, class, 0)..=&last(group, class))?;
        let mut n = 0;
        for row in rows.take(most) {
            row?;
            n += 1;
        }
        Ok(n)
    }
}

impl Writing<'_> {
    /// Counts a torrent in, or out when it goes, and notes each group that has another verdict by it.
    pub(super) fn count(&mut self, rows: &[Row], id: u64, there: bool) -> Result<(), Fault> {
        for row in rows {
            let group = group_of(row);
            let key: Key = with_id(row, id);
            // Usually the first row of its group, or one that cannot matter
            let before = self.judged(row, &group)?;
            if there {
                self.crowd.insert(&key, ())?;
            } else {
                self.crowd.remove(&key)?;
            }
            if self.judged(row, &group)? != before {
                self.moves(&group)?;
            }
        }
        Ok(())
    }

    fn judged(&self, row: &Row, group: &Group) -> Result<Option<Verdict>, Fault> {
        crowd::counts(row)
            .then(|| verdict(&Rows(&self.crowd), group))
            .transpose()
    }

    /// The marks of all its torrents may be others now.
    pub(super) fn moves(&mut self, group: &Group) -> Result<(), Fault> {
        let (group, _) = touched(group);
        let mut way = match self.moved.get(&group)? {
            Some(way) => *way.value(),
            None => FROM_THE_START,
        };
        if way[0] & BEGUN > 0 {
            way[0] |= AGAIN;
        }
        self.moved.insert(&group, &way)?;
        Ok(())
    }

    /// Goes on with the groups that moved, one after the other in turns, and notes their torrents for the index.
    pub(super) fn catch_up(&mut self) -> Result<(), Fault> {
        let mut turn = self.meta.get(META_TURN)?.map_or(0, |n| n.value());
        let mut left = AT_ONCE;
        while left > 0 {
            let Some((group, way)) = self.after(turn)? else {
                break;
            };
            turn = turn_of(&group);
            let seen = self.go_on(&group, way, left.min(OF_ONE))?;
            left = left.saturating_sub(seen.max(A_LOOK));
        }
        if left < AT_ONCE {
            self.meta.insert(META_TURN, turn)?;
        }
        Ok(())
    }

    /// The next group behind this turn, or the first of all.
    fn after(&self, turn: u64) -> Result<Option<(Group, Way)>, Fault> {
        let mut from = [0; 17];
        if let Some(next) = turn.checked_add(1) {
            from[..8].copy_from_slice(&next.to_be_bytes());
        }
        let there = self.moved.range(&from..)?.next();
        let there = match there {
            Some(row) => Some(row),
            None => self.moved.first().transpose(),
        };
        let row = there.transpose()?;
        Ok(row.map(|(group, way)| (*group.value(), *way.value())))
    }

    /// How many rows were looked at.
    fn go_on(&mut self, group: &Group, mut way: Way, most: usize) -> Result<usize, Fault> {
        let (_, class) = touched(group);
        let mut from = first(group, 0, 0);
        let end = last(group, class);
        let mut found = Vec::with_capacity(most);
        let begun = way[0] & BEGUN > 0;
        if begun {
            from[17..].copy_from_slice(&way[1..]);
        }
        // A damaged way could be behind the end
        if from <= end {
            let rows = self.crowd.range(&from..=&end)?;
            for row in rows.take(most + usize::from(begun)) {
                let key = *row?.0.value();
                // The last one of the time before was noted then, and may be gone since
                if !begun || key != from {
                    found.push(key);
                }
            }
        }
        found.truncate(most);
        for key in &found {
            self.note(id_of(key))?;
        }
        match found.last() {
            Some(key) if found.len() == most => {
                way[0] |= BEGUN;
                way[1..].copy_from_slice(&key[17..]);
                self.moved.insert(group, &way)?;
            }
            _ if way[0] & AGAIN > 0 => {
                self.moved.insert(group, &FROM_THE_START)?;
            }
            _ => {
                self.moved.remove(group)?;
            }
        }
        Ok(found.len())
    }
}

/// Where a group is in the turns. Two groups with the same are not told apart, which takes 56 equal bits.
fn turn_of(group: &Group) -> u64 {
    u64::from_be_bytes(*group.first_chunk().expect("8 of 17 bytes"))
}

#[cfg(test)]
mod tests;
