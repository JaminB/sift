//! How long connections usually take to come about, and how long to wait for one (SPEC 8.3, H12). Most peers that are named
//! are gone and never say so, and each of them holds a place for as long as Sift waits.
//!
//! **Who is believed.** Whoever connects quickly shortens the wait for everybody, and a gang can have as many peers as it
//! likes. So every /16 network has one voice, its latest, and the median of the voices counts. The wait never gets below
//! [`LEAST`]: whoever has more than half of the voices can bring it down to that, which costs the peers that need longer.
//!
//! **What is not seen.** A peer that would have connected after the wait leaves no voice. If the whole way out became slow
//! at once, nobody would connect in time any more, and nothing would make the wait longer. So one attempt in [`LOOK`] waits
//! as long as ever.

use std::{collections::VecDeque, time::Duration};

/// The longest wait (SPEC 13), and the only one until enough is known.
pub const MOST: Duration = Duration::from_secs(2);
const LEAST: Duration = Duration::from_millis(400);
/// So many times the median.
const TIMES: u32 = 4;
/// Networks that have a voice, those heard last, and how many it takes.
const VOICES: usize = 256;
const ENOUGH: usize = 32;
const LOOK: u32 = 16;

#[derive(Debug, Default)]
pub struct Usual {
    /// The /16 and how long it took, the latest last.
    voices: VecDeque<(u16, Duration)>,
    attempts: u32,
}

impl Usual {
    /// Somebody in this /16 connected.
    pub fn heard(&mut self, net: u16, took: Duration) {
        self.voices.retain(|(n, _)| *n != net);
        if self.voices.len() == VOICES {
            self.voices.pop_front();
        }
        self.voices.push_back((net, took));
    }

    /// How long to wait for a connection.
    pub fn wait(&self) -> Duration {
        if self.voices.len() < ENOUGH {
            return MOST;
        }
        let mut all: Vec<_> = self.voices.iter().map(|(_, took)| *took).collect();
        all.sort_unstable();
        (all[all.len() / 2] * TIMES).clamp(LEAST, MOST)
    }

    /// The same for the attempt that begins now, which it counts.
    pub fn begin(&mut self) -> Duration {
        self.attempts = self.attempts.wrapping_add(1);
        match self.attempts.is_multiple_of(LOOK) {
            true => MOST,
            false => self.wait(),
        }
    }

    /// The way out was lost, and the next one can be longer.
    pub fn forget(&mut self) {
        self.voices.clear();
    }
}

#[cfg(test)]
mod tests;
