//! The filter as the crawler has it in its path: the [`Engine`], and what happens when it panics (SPEC 4.9).
//!
//! There is one way through, [`Sieve::filter`], and nothing to set. A torrent whose reading panicked is refused like any
//! other. The engine it happened in is thrown away, which wipes it, and the next torrent gets a new one.

use crate::{engine::Engine, rules::RuleSet};
use sift_core::{
    caught::caught,
    info::{Cleared, Refused, Unfiltered},
};
use std::{fmt, sync::Arc};

/// Each thread that filters needs one of its own.
pub struct Sieve {
    rules: Arc<RuleSet>,
    engine: Engine,
    panics: u64,
    /// Of the engines that are gone.
    unreadable: u64,
}

impl Sieve {
    pub fn new(rules: Arc<RuleSet>) -> Sieve {
        Sieve {
            engine: Engine::new(rules.clone()),
            rules,
            panics: 0,
            unreadable: 0,
        }
    }

    /// Has every string of the torrent read, and gives it back only if it passes.
    ///
    /// A process that calls this needs a panic hook that asks [`sift_core::caught::excused`].
    pub fn filter<'a>(&mut self, torrent: Unfiltered<'a>) -> Result<Cleared<'a>, Refused> {
        let engine = &mut self.engine;
        caught(|| torrent.filter(engine)).unwrap_or_else(|| {
            self.panics += 1;
            self.unreadable += self.engine.unreadable();
            self.engine = Engine::new(self.rules.clone());
            Err(Refused)
        })
    }

    /// How many torrents were refused because reading them panicked. A number for the whole run: it belongs to no torrent
    /// and must not be written beside one (SPEC 4.4).
    pub fn panics(&self) -> u64 {
        self.panics
    }

    /// See [`Engine::unreadable`]. The same goes for it.
    pub fn unreadable(&self) -> u64 {
        self.unreadable + self.engine.unreadable()
    }
}

impl fmt::Debug for Sieve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sieve")
    }
}

#[cfg(test)]
mod tests;
