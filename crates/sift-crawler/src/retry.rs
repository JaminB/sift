//! Torrents nobody gave us, and when each may be tried again (SPEC 4.4). In memory only.
//!
//! Refused torrents are here only while the do-not-fetch set is full, so that they are not fetched at every sighting.
//!
//! A failed round is one in which no peer handed over the info dict: none was found, none answered, or one claimed a size
//! over the limit, which is only its word.
//!
//! A table of fixed size, by the torrent's mark. A stranger cannot tell where a hash lands, so he cannot aim another at it.

use sift_core::mark::Mark;
use std::{fmt, time::Duration};

/// Places that share a row. With 2^19 rows there are 4.2 million in 16 MiB. Each torrent has two rows to go to, and takes the
/// emptier one: with one, many rows would be full long before the table is.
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
    fn new(tag: u32, hour: u32, rounds: u32) -> Self {
        Self(tag << 16 | hour << 2 | rounds)
    }

    fn tag(self) -> u32 {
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

    /// Nothing, or nothing any more.
    fn free(self, hour: u32) -> bool {
        self.rounds() == 0 || hour >= self.hour() + FORGET_HOURS
    }

    fn is(self, tag: u32, hour: u32) -> bool {
        !self.free(hour) && self.tag() == tag
    }
}

/// Every time given is the time since the crawler started, from a clock that never goes back.
///
/// With the table full, another torrent is taken for one in here once in 4,096 times. It then waits up to a week, or
/// counts as having failed before.
///
/// It works for up to 4 million torrents that nobody gives us. With more, the entry whose wait ends first makes room for
/// each new one, so many are forgotten before their second round, and are tried at every sighting.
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

    /// Whether a failed round of it is remembered.
    pub fn knows(&self, mark: &Mark, now: Duration) -> bool {
        let (rows, tag) = place(mark);
        let hour = self.hour(now);
        let mut all = rows.iter().flat_map(|r| &self.rows[*r]);
        hour.is_some_and(|hour| all.any(|f| f.is(tag, hour)))
    }

    /// Counts a failed round.
    pub fn failed(&mut self, mark: &Mark, now: Duration) {
        self.count(place(mark), now);
    }

    /// For a torrent the filter refused when the do-not-fetch set had no room: not again for a week.
    pub fn refused(&mut self, mark: &Mark, now: Duration) {
        (0..3).for_each(|_| self.failed(mark, now));
    }

    fn may(&self, (rows, tag): Place, now: Duration) -> bool {
        let Some(hour) = self.hour(now) else {
            return true;
        };
        !rows
            .iter()
            .flat_map(|r| &self.rows[*r])
            .any(|f| f.is(tag, hour) && hour < f.until())
    }

    fn count(&mut self, (rows, tag): Place, now: Duration) {
        let hour = self.hour(now).unwrap_or_else(|| {
            self.rows.fill([Failed(0); ROW]);
            self.from = hours(now);
            0
        });
        for row in rows {
            if let Some(f) = self.rows[row].iter_mut().find(|f| f.is(tag, hour)) {
                *f = Failed::new(tag, hour, (f.rounds() + 1).min(3));
                return;
            }
        }
        // The more free places the better; with none, the wait that ends first
        let free = |row: usize| self.rows[row].iter().filter(|f| f.free(hour)).count();
        let first = |row: usize| self.rows[row].iter().map(|f| f.until()).min();
        let [a, b] = rows;
        let row = match (free(a), free(b)) {
            (0, 0) if first(b) < first(a) => b,
            (in_a, in_b) if in_b > in_a => b,
            _ => a,
        };
        let place = self.rows[row]
            .iter_mut()
            .min_by_key(|f| (!f.free(hour), f.until()));
        if let Some(f) = place {
            *f = Failed::new(tag, hour, 1);
        }
    }

    /// `None` once the bits for it run out.
    fn hour(&self, now: Duration) -> Option<u32> {
        let hour = hours(now).saturating_sub(self.from);
        u32::try_from(hour).ok().filter(|h| *h <= LAST_HOUR)
    }
}

/// The two rows and the tag.
type Place = ([usize; 2], u32);

/// From a part of the mark that the do-not-fetch set does not use, so that being wrong there says nothing here.
fn place(mark: &Mark) -> Place {
    let mut tail = [0; 8];
    tail.copy_from_slice(&mark.bytes()[24..]);
    let n = u64::from_le_bytes(tail);
    let row = |shift: u32| (n >> shift) as usize % ROWS;
    ([row(16), row(40)], n as u32 & 0xffff)
}

fn hours(now: Duration) -> u64 {
    now.as_secs() / 3600
}

#[cfg(test)]
mod tests;
