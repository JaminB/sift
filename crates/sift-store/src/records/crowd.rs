//! The rows by which torrents are looked at together (SPEC 5.3). What they mean is decided in [`sift_core::crowd`]; here
//! they are found, counted and kept.
//!
//! Nothing here says of a torrent that it is marked: that is worked out from the rows whenever somebody asks. But an index
//! has a copy of it, so it has to hear when the marks of stored torrents become others ([`Writing::tell`]). One new torrent
//! can change those of a million. So a commit puts the torrents of the groups that changed on the list for the index as
//! long as they are few, and otherwise begins a round over all torrents of the store, a bounded number with each commit.
//!
//! No list of groups is kept from one commit to the next. It would grow as fast as strangers make groups change, somebody
//! would have to go last, and it would hold digests of programs and titles whose torrents are gone (SPEC 4.5). A round is
//! one number.

use super::{Fault, META_ROUND, Writing, read::id_of, with_id};
use redb::{ReadableTable, TableDefinition};
use sift_core::crowd::{self, Crowd, Group, Row, Verdict, group_of, listeners, touched, verdict};
use std::{collections::BTreeSet, ops::RangeInclusive};

/// A row of [`crowd::rows`] and an id.
pub(super) type Key = [u8; 34];

pub(super) const CROWD: TableDefinition<&Key, ()> = TableDefinition::new("crowd");

/// The rows of `crowd` looked at in one commit to tell an index of the groups that changed, and as many places in it where
/// there may be none. With more it is a round.
pub(super) const AT_ONCE: usize = if cfg!(test) { 20 } else { 1_000 };
/// The torrents of one step of a round. An index takes a torrent anew in about 0.25 ms, so with [`AT_ONCE`] this is about 0.8 s
/// of its time with each commit, and a third of that where the marks are as they were. A round over a million torrents takes
/// 500 commits, about an hour and a half.
///
/// Few in the tests, which would else never see a second step.
pub(super) const A_STEP: usize = if cfg!(test) { 24 } else { 2_000 };

/// Whose marks may be others after this commit.
#[derive(Default)]
pub(super) struct Others {
    /// The rows to go through, each part once.
    parts: BTreeSet<[Row; 2]>,
    /// There are too many of them.
    all: bool,
}

impl Others {
    pub fn add(&mut self, part: RangeInclusive<Row>) {
        self.parts.insert([*part.start(), *part.end()]);
        if self.parts.len() > AT_ONCE {
            self.parts.clear();
            self.all = true;
        }
    }
}

/// How far a round is: the id it goes on with, and whether marks changed since it began, so that those it has been at need
/// another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Round {
    at: u64,
    again: bool,
}

/// The last one that has room beside the mark in the number of a round.
const LAST_ID: u64 = u64::MAX >> 1;

impl Round {
    fn read(n: u64) -> Self {
        Self {
            at: n >> 1,
            again: n & 1 > 0,
        }
    }

    fn write(self) -> u64 {
        self.at << 1 | u64::from(self.again)
    }

    /// The round of this commit, if there is one: `more` marks changed than could be told one by one.
    fn now(before: Option<Self>, more: bool) -> Option<Self> {
        match before {
            // Where it has not begun there is nobody to go back for
            Some(r) => Some(Self {
                at: r.at,
                again: r.at > 0 && (r.again || more),
            }),
            None => more.then_some(Self {
                at: 0,
                again: false,
            }),
        }
    }

    /// After these torrents, of which there would be [`A_STEP`] if any were left.
    fn after(self, ids: &[u64]) -> Option<Self> {
        match ids.last() {
            Some(last) if ids.len() == A_STEP && *last < LAST_ID => Some(Self {
                at: last + 1,
                again: self.again,
            }),
            _ => self.again.then_some(Self {
                at: 0,
                again: false,
            }),
        }
    }
}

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
    /// Counts a torrent in, or out when it goes, and notes whose marks can be others by it.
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
            if let (Some(before), Some(after)) = (before, self.judged(row, &group)?) {
                touched(&group, before, after)
                    .into_iter()
                    .for_each(|part| self.others.add(part));
            }
        }
        Ok(())
    }

    fn judged(&self, row: &Row, group: &Group) -> Result<Option<Verdict>, Fault> {
        crowd::counts(row)
            .then(|| verdict(&Rows(&self.crowd), group))
            .transpose()
    }

    /// A torrent of this group went, and what its verdict was before nobody knows.
    pub(super) fn lost(&mut self, group: &Group) {
        self.others.add(listeners(group));
    }

    /// Puts the torrents whose marks can be others on the list for the index, or those of the next step of a round. Whether
    /// there is more to do in the next commit.
    ///
    /// Whatever changes meanwhile, a round goes on from where it is, so each torrent is told of before two of them are over.
    pub(super) fn tell(&mut self) -> Result<bool, Fault> {
        let Others { parts, mut all } = std::mem::take(&mut self.others);
        let mut left = AT_ONCE;
        for [from, to] in &parts {
            let from: Key = with_id(from, 0);
            let rows = self.crowd.range(&from..=&with_id(to, u64::MAX))?;
            let ids = rows.take(left + 1).map(|row| Ok(id_of(row?.0.value())));
            let ids: Vec<_> = ids.collect::<Result<_, Fault>>()?;
            if ids.len() > left {
                all = true;
                break;
            }
            left -= ids.len();
            for id in ids {
                self.note(id)?;
            }
        }
        let before = self.meta.get(META_ROUND)?.map(|n| Round::read(n.value()));
        let Some(round) = Round::now(before, all) else {
            return Ok(false);
        };
        let ids = self.records.range(round.at..)?.take(A_STEP);
        let ids = ids.map(|row| Ok(row?.0.value()));
        let ids: Vec<_> = ids.collect::<Result<_, Fault>>()?;
        for id in &ids {
            self.note(*id)?;
        }
        let next = round.after(&ids);
        match next {
            Some(next) => self.meta.insert(META_ROUND, next.write())?,
            None => self.meta.remove(META_ROUND)?,
        };
        Ok(next.is_some())
    }
}

#[cfg(test)]
pub(crate) mod tests;
