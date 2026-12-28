//! How long connections usually take to come about, and how long to wait for one (SPEC 8.3, H12). Most peers that are named
//! are gone and never say so, and each of them holds a place for as long as Sift waits.
//!
//! **Who is believed.** Whoever connects quickly shortens the wait for everybody, and a gang can have as many peers as it
//! likes. So every /16 network has one voice, its latest, and the median of the voices counts. The wait never gets below
//! [`LEAST`]: whoever has more than half of the voices can bring it down to that, which costs the peers that need longer.
//!
//! **What is not seen.** A peer that would have connected after the wait leaves no voice. If the whole way out became slow
//! at once, nobody would connect in time any more, and nothing would make the wait longer. So one attempt in [`LOOK`] waits
//! as long as ever. Those that connect in it are a fair sample, late ones included, so they have a median of their own: of
//! the last [`FAIR`] networks. The longer of the two medians counts. So a few slow answers are enough to make the wait
//! longer, and only half of all voices make it shorter. Whoever has most of the fair ones can take away what the short wait
//! saves, and no more: the wait is then what it was without all this.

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
/// Networks of which the latest attempt that waited in full and came about is known.
const FAIR: usize = 17;

type Voice = (u16, Duration);

#[derive(Debug, Default)]
pub struct Usual {
    /// The /16 and how long it took, the latest last.
    voices: VecDeque<Voice>,
    /// The same of those attempts alone that waited in full.
    fair: VecDeque<Voice>,
    attempts: u32,
}

impl Usual {
    /// Somebody in this /16 connected, in an attempt that would have waited for so long.
    pub fn heard(&mut self, net: u16, took: Duration, wait: Duration) {
        say(&mut self.voices, VOICES, net, took);
        if wait >= MOST {
            say(&mut self.fair, FAIR, net, took);
        }
    }

    /// How long to wait for a connection.
    pub fn wait(&self) -> Duration {
        if self.voices.len() < ENOUGH {
            return MOST;
        }
        let usual = median(&self.voices).max(median(&self.fair));
        (usual * TIMES).clamp(LEAST, MOST)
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
        self.fair.clear();
    }
}

fn say(voices: &mut VecDeque<Voice>, most: usize, net: u16, took: Duration) {
    voices.retain(|(n, _)| *n != net);
    if voices.len() == most {
        voices.pop_front();
    }
    voices.push_back((net, took));
}

fn median(voices: &VecDeque<Voice>) -> Duration {
    let mut all: Vec<_> = voices.iter().map(|(_, took)| *took).collect();
    all.sort_unstable();
    all.get(all.len() / 2).copied().unwrap_or_default()
}

#[cfg(test)]
mod tests;
