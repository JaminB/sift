//! What the keeper hears of beside torrents (SPEC 3): how often stored ones were met again, a few counts, those for the
//! plates (SPEC 10.2), and the next `nodes.bin`.
//!
//! The stages that send packets must not wait for the keeper. So they add up in a [`Batch`] and offer it once a minute; while
//! the keeper is behind, it goes on growing up to its limits.

use crate::pipe::{NotSent, Outbox};
use sift_core::{
    pipe::{Again, Counter},
    shape::{Figures, Kinds, Snapshot},
};
use sift_wire::id::InfoHash;
use std::collections::BTreeMap;
use tokio::sync::mpsc;

/// Stored torrents that wait to be told of. More that are met meanwhile are not counted. At 100 answers a second a minute
/// brings 120,000 at most.
const MOST: usize = 1 << 17;

const COUNTERS: &[Counter] = Counter::ALL;

#[derive(Default)]
pub struct Batch {
    /// Sorted, so that what is sent does not follow from the order of a map.
    again: BTreeMap<InfoHash, u16>,
    counts: [u32; COUNTERS.len()],
    nodes: Option<Vec<u8>>,
    figures: Option<Figures>,
    kinds: Option<Kinds>,
    /// One for each day, of two days at most: one that ended and the one that began.
    shapes: Vec<Snapshot>,
}

impl Batch {
    /// This stored torrent was a sample once more.
    pub fn met(&mut self, hash: InfoHash) {
        if let Some(times) = self.again.get_mut(&hash) {
            *times = times.saturating_add(1);
        } else if self.again.len() < MOST {
            self.again.insert(hash, 1);
        }
    }

    pub fn count(&mut self, counter: Counter, more: u32) {
        for (counted, sum) in COUNTERS.iter().zip(&mut self.counts) {
            if *counted == counter {
                *sum = sum.saturating_add(more);
            }
        }
    }

    /// Takes the place of an older one that was not sent yet.
    pub fn nodes(&mut self, cache: Vec<u8>) {
        self.nodes = Some(cache);
    }

    pub fn figures(&mut self, figures: Figures) {
        self.figures = Some(figures);
    }

    pub fn kinds(&mut self, kinds: Kinds) {
        self.kinds = Some(kinds);
    }

    /// Joined with an older one of its day: when the clock was put back over midnight, the day was begun again.
    pub fn shape(&mut self, mut snapshot: Snapshot) {
        if let Some(at) = self.shapes.iter().position(|s| s.day == snapshot.day) {
            snapshot.join(&self.shapes.remove(at));
        }
        self.shapes.push(snapshot);
        if self.shapes.len() > 2 {
            self.shapes.remove(0);
        }
    }

    /// `nodes.bin` comes last: at the end the keeper writes it last (SPEC 8.2).
    async fn send(self, out: &Outbox) -> Result<(), NotSent> {
        let mut again = self.again.into_iter().peekable();
        while again.peek().is_some() {
            let lot = Again::new(again.by_ref().take(Again::MOST).collect());
            out.again(lot.expect("some, and none too many")).await?;
        }
        for (counter, sum) in COUNTERS.iter().zip(self.counts) {
            if sum > 0 {
                out.count(*counter, sum).await?;
            }
        }
        if let Some(figures) = self.figures {
            out.figures(figures).await?;
        }
        if let Some(kinds) = self.kinds {
            out.kinds(kinds).await?;
        }
        for shape in self.shapes {
            out.shape(shape).await?;
        }
        match self.nodes {
            Some(cache) => out.nodes(&cache).await,
            None => Ok(()),
        }
    }
}

/// Sends one batch after the other until nobody can bring another.
pub async fn run(mut batches: mpsc::Receiver<Batch>, out: Outbox) {
    while let Some(batch) = batches.recv().await {
        // Without a keeper there is nobody to tell
        if batch.send(&out).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
