//! Stage B (SPEC 8.2): what is already known of a hash that was heard. A torrent that is stored, was refused or failed not
//! long ago is not asked about.
//!
//! What waits, is asked about or is being fetched is with [`Peers`](crate::peers::Peers), which looks there first.

use crate::retry::Retry;
use sift_core::mark::{InstallKey, Mark};
use sift_store::deny::View;
use sift_wire::id::InfoHash;
use std::time::Duration;

/// The crawler's copy of which hashes are in the store. It may be wrong for a few others, as a filter is.
pub trait Stored {
    fn holds(&self, hash: &InfoHash) -> bool;
    /// One that was handed to the keeper just now.
    fn add(&mut self, hash: &InfoHash);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    New,
    /// It is in the store, and was met again (SPEC 7: last seen, times sampled).
    Stored,
    /// It was refused, or nobody gave it to us lately. Which of the two is nobody's business.
    Never,
}

/// What became of a torrent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It passed the filter and went to the keeper.
    Kept,
    /// The filter, or a cap, refused the verified dict: [`Mark::both`].
    Refused([Mark; 2]),
    /// No peer gave the dict.
    Failed,
    /// Sift stopped, or the way out was lost. That says nothing about the torrent.
    GivenUp,
    /// It was not to be had from the peers that were named, and nothing is known against it: one rests because of another
    /// torrent or cannot be reached from here, or Sift had no room.
    Unreached,
    /// No peer gave it, but one was silent in a wait that was cut short (SPEC 8.3, H12). That can be the first failed round of
    /// a torrent, which bars nothing, and never the second: see [`Past::tried`].
    Late,
}

pub struct Past<S> {
    key: InstallKey,
    stored: S,
    denied: View,
    retry: Retry,
}

impl<S: Stored> Past<S> {
    pub fn new(key: &InstallKey, stored: S, denied: View) -> Self {
        Self {
            key: key.clone(),
            stored,
            denied,
            retry: Retry::default(),
        }
    }

    pub fn look(&self, hash: &InfoHash, now: Duration) -> Look {
        let mark = Mark::of(&self.key, hash);
        // Refused first: nothing may be said about such a hash, not even that it was met
        if self.denied.holds(&mark) {
            Look::Never
        } else if self.stored.holds(hash) {
            Look::Stored
        } else if self.retry.may_try(&mark, now) {
            Look::New
        } else {
            Look::Never
        }
    }

    /// Whether a round of it failed before. Then its peers get the longest wait: a torrent is barred only when it failed with
    /// that too.
    pub fn tried(&self, hash: &InfoHash, now: Duration) -> bool {
        self.retry.knows(&Mark::of(&self.key, hash), now)
    }

    /// `asked` says that nodes were asked that did not sample it. Then a round that was given up counts as well, or
    /// more than two rounds a day could tell strangers of the hash (SPEC 8.4).
    pub fn ended(&mut self, hash: &InfoHash, end: End, asked: bool, now: Duration) {
        match end {
            End::Kept => self.stored.add(hash),
            End::Refused(marks) => {
                for mark in marks {
                    if !self.denied.refused(&mark) {
                        self.retry.refused(&mark, now);
                    }
                }
            }
            End::GivenUp | End::Unreached if !asked => {}
            // In the round after a failed one nobody is cut short, so this was a peer that still rests
            End::Late if self.tried(hash, now) => {}
            End::Failed | End::GivenUp | End::Unreached | End::Late => {
                self.retry.failed(&Mark::of(&self.key, hash), now)
            }
        }
    }

    /// A mark that only the keeper knew of: a report, an operator's list, a new rule set.
    pub fn learn(&mut self, mark: &Mark) {
        self.denied.learn(mark);
    }
}

#[cfg(test)]
mod tests;
