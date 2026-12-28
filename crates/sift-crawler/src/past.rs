//! Stage B (SPEC 8.2): what is already known of a hash that was heard. A torrent that is stored, was refused or failed not
//! long ago is not asked about.
//!
//! What waits, is asked about or is being fetched is with [`Peers`](crate::peers::Peers), which looks there first.

use crate::{
    discover::Found,
    panel::{Figures, Panel},
    retry::Retry,
};
use sift_core::{
    info::both_hashes,
    mark::{InstallKey, Mark},
};
use sift_store::{deny::View, known::Known};
use sift_wire::{id::InfoHash, peer::Verified};
use std::time::Duration;

/// The crawler's copy of which hashes are in the store. It may be wrong for a few others, as a filter is.
pub trait Stored {
    fn holds(&self, hash: &InfoHash) -> bool;
    /// One that was handed to the keeper just now.
    fn add(&mut self, hash: &InfoHash);
}

impl Stored for Known {
    fn holds(&self, hash: &InfoHash) -> bool {
        Known::holds(self, hash)
    }

    fn add(&mut self, hash: &InfoHash) {
        // Without room it is fetched again when it is met again, and the keeper finds that it has it
        let _ = self.insert(hash);
    }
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
    /// It passed the filter and went to the keeper: [`End::kept`]. Both hashes, whatever kind of torrent it is, as with a refused one.
    /// With one of them only, the panel would tell the two apart by the other.
    Kept([InfoHash; 2]),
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

impl End {
    pub fn kept(dict: &Verified) -> Self {
        Self::Kept(both_hashes(dict))
    }
}

pub struct Past<S> {
    key: InstallKey,
    stored: S,
    denied: View,
    retry: Retry,
    /// Here, because every hash that is met and every end comes by: nobody can crawl and leave the panel out.
    panel: Panel,
}

impl<S: Stored> Past<S> {
    pub fn new(key: &InstallKey, stored: S, denied: View, panel: Panel) -> Self {
        Self {
            key: key.clone(),
            stored,
            denied,
            retry: Retry::default(),
            panel,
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

    /// Shows the panel all that a node sampled, the stored and the refused ones too.
    ///
    /// Whether a hash was kept or refused before it learns as one answer. While the do-not-fetch set is full, one that was refused
    /// is with the retry filter, which does not say whether it was refused or failed. It then counts as not decided when the panel
    /// meets it anew. A mark for that would be a list of refusals.
    pub fn met(&mut self, f: &Found, now: Duration) {
        let (key, stored, denied) = (&self.key, &self.stored, &self.denied);
        let decided = |h: &InfoHash| stored.holds(h) || denied.holds(&Mark::of(key, h));
        self.panel.sampled(f, now, decided);
    }

    #[cfg(test)]
    pub(crate) fn panel(&mut self) -> &mut Panel {
        &mut self.panel
    }

    /// What may be told of the crawl's coverage (SPEC 8.5).
    pub fn figures(&mut self, now: Duration) -> Option<Figures> {
        self.panel.figures(now)
    }

    /// `asked` says that nodes were asked that did not sample it. Then a round that was given up counts as well, or
    /// more than two rounds a day could tell strangers of the hash (SPEC 8.4).
    pub fn ended(&mut self, hash: &InfoHash, end: End, asked: bool, now: Duration) {
        if matches!(end, End::Kept(_) | End::Refused(_)) {
            self.panel.decided(hash, now);
        }
        match end {
            End::Kept(hashes) => hashes.iter().for_each(|h| self.stored.add(h)),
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
