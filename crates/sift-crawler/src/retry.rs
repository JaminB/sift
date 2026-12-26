//! Torrents nobody gave us, and when each may be tried again (SPEC 4.4). In memory only. None of them was refused.
//!
//! A failed round is one in which no peer handed over the info dict: none was found, none answered, or one claimed a size
//! over the limit, which is only its word.
//!
//! A table of fixed size, by the torrent's mark. A stranger cannot tell where a hash lands, so he cannot aim another at it.

use sift_core::mark::Mark;
use std::{fmt, time::Duration};

/// Places that share a row. With 2^19 rows there are 4.2 million in 16 MiB.
const ROW: usize = 8;
const ROWS: usize = 1 << 19;

/// After the first failed round, the second, and every later one.
const WAIT_HOURS: [u32; 3] = [0, 24, 7 * 24];
/// Counted from the last failed round. A torrent forgotten starts over with two rounds.
const FORGET_HOURS: u32 = 14 * 24;
/// The last hour there are bits for. After 22 months the table starts empty.
const LAST_HOUR: u32 = (1 << 14) - 1;

/// An entry: 16 bits of the mark, 14 for the hour of the last failed round, 2 for how many there were (3 for more; 0 is an
/// empty place).
#[derive(Clone, Copy)]
struct Failed(u32);

impl Failed {
    fn new(print: u32, hour: u32, rounds: u32) -> Self {
        Self(print << 16 | hour << 2 | rounds)
    }

    fn print(self) -> u32 {
        self.0 >> 16
    }

    fn hour(self) -> u32 {
        self.0 >> 2 & LAST_HOUR
    }

    fn rounds(self) -> u32 {
        self.0 & 3
    }

    /// The first hour in which it may be tried.
    fn until(self) -> u32 {
        match self.rounds() {
            0 => 0,
            n => match WAIT_HOURS[n as usize - 1] {
                0 => self.hour(),
                // A failure late in its hour must not shorten the wait
                wait => self.hour() + wait + 1,
            },
        }
    }

    fn is(self, print: u32, hour: u32) -> bool {
        self.rounds() > 0 && self.print() == print && hour < self.hour() + FORGET_HOURS
    }
}

/// Every time given is the time since the crawler started, from a clock that never goes back.
///
/// With the table full, another torrent is taken for one in here once in 8,192 times. It then waits up to a week, or
/// counts as having failed before. When a row is full, the entry whose wait ends first makes room: that torrent may be
/// tried sooner than it should be.
pub struct Retry {
    rows: Vec<[Failed; ROW]>,
    /// The hour that counts as 0.
    from: u64,
}

impl fmt::Debug for Retry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Retry")
    }
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            rows: vec![[Failed(0); ROW]; ROWS],
            from: 0,
        }
    }
}

impl Retry {
    /// Whether another round may be made for this torrent.
    pub fn may_try(&self, mark: &Mark, now: Duration) -> bool {
        self.may(place(mark), now)
    }

    /// Counts a failed round.
    pub fn failed(&mut self, mark: &Mark, now: Duration) {
        self.count(place(mark), now);
    }

    fn may(&self, (row, print): (usize, u32), now: Duration) -> bool {
        let Some(hour) = self.hour(now) else {
            return true;
        };
        !self.rows[row]
            .iter()
            .any(|f| f.is(print, hour) && hour < f.until())
    }

    fn count(&mut self, (row, print): (usize, u32), now: Duration) {
        let hour = self.hour(now).unwrap_or_else(|| {
            self.rows.fill([Failed(0); ROW]);
            self.from = hours(now);
            0
        });
        let row = &mut self.rows[row];
        if let Some(f) = row.iter_mut().find(|f| f.is(print, hour)) {
            *f = Failed::new(print, hour, (f.rounds() + 1).min(3));
        } else if let Some(f) = row.iter_mut().min_by_key(|f| f.until()) {
            *f = Failed::new(print, hour, 1);
        }
    }

    /// `None` once the bits for it run out.
    fn hour(&self, now: Duration) -> Option<u32> {
        let hour = hours(now).saturating_sub(self.from);
        u32::try_from(hour).ok().filter(|h| *h <= LAST_HOUR)
    }
}

/// The row and the print, from a part of the mark that the do-not-fetch set does not use.
fn place(mark: &Mark) -> (usize, u32) {
    let mut tail = [0; 8];
    tail.copy_from_slice(&mark.bytes()[24..]);
    let n = u64::from_le_bytes(tail);
    ((n >> 16) as usize % ROWS, n as u32 & 0xffff)
}

fn hours(now: Duration) -> u64 {
    now.as_secs() / 3600
}

#[cfg(test)]
mod tests;
