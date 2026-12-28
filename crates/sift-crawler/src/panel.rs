//! The coverage panel (SPEC 8.5): how much Sift has not seen. One hash in 64, picked by a key that is made anew for each
//! run, is followed: when it was first sampled, its latest three sightings, and whether it was decided. In memory only.
//!
//! **What comes out** is [`Figures`], numbers of all followed hashes together, made once an hour. A torrent that was kept
//! and one that was refused are the same here from the start: [`Panel::decided`] is not told which it was. Whoever takes
//! the number of stored torrents from what is said here must not find the refused ones either, so the share of decided
//! ones is only said roughly, and off by a factor that nobody is told ([`Panel::rough`]).
//!
//! **What counts as a sighting.** Chao's estimate takes each for a draw of its own. So one answer counts once for a hash, and
//! only the first [`FIRST`] hashes of it, and a node counts once in six hours, as in the walk: until then it gives the same
//! ones again. A hash that nobody else has seen costs its inventor nothing, and the estimate goes by the square of those,
//! so a /16 has [`NET_HOUR`] answers an hour that count.

use crate::{courtesy::net, discover::Found, peers::FIRST};
use sift_core::mark::InstallKey;
use sift_wire::id::InfoHash;
use std::{fmt, time::Duration};

/// Of 2^6 hashes one is followed, as long as there is room.
const SHARE: u32 = 6;
/// Places that share a row. A hash has two rows to go to, and takes the emptier one. In all 416,640 places in 5 MB. With rows of 8
/// the first was full before 312,500 hashes were in, which is 20 million.
const ROW: usize = 32;
const ROWS: usize = 13_020;
/// Answers of one /16 that count in an hour.
const NET_HOUR: u16 = 32;

const HOUR: u64 = 3600;
/// Hours of a day, and in what parts of it the lower estimate is made.
const DAY: u8 = 24;
const WINDOWS: [u8; 3] = [6, 12, DAY];

/// What is said of the decided ones is off by a factor between these.
const OFF: [f64; 2] = [0.8, 1.25];
/// With fewer than 50 decided ones nothing is said of them. A single one must not be seen to come, and that there are just as many
/// neither, so the limit is held against the number that is off. That can take up to 79.
const FEW: f64 = 50.0 * OFF[1];
/// What is taken of Chao's number for the unseen ones. It is made for hashes that very many nodes could show. A hash is announced to
/// eight, and then it is 8/7 of the truth. This stays under it down to four.
const FEW_HOLD_IT: f64 = 0.75;
/// The first digits in which rough numbers are said.
const ROUGH: [u32; 3] = [1, 2, 5];
/// The steps for the time until a hash is decided, in seconds.
const WAITS: [u32; 14] = [
    1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 18_000, 43_200, 90_000,
];
/// It was decided before it was first sampled in this run.
const BEFORE: u8 = u8::MAX;

/// A hash that is followed. 12 bytes, none of which is the hash, or of any use without the key.
#[derive(Clone, Copy, Default)]
struct Followed {
    tag: u32,
    /// When it was first sampled, in seconds.
    first: u32,
    /// How many hours ago its latest three sightings were, the latest first. 1 is the running hour, 0 is none. Three are
    /// enough to know for every part of the day whether there was none, one, two or more.
    ago: [u8; 3],
    /// 0 until it is decided. Then which of [`WAITS`] it took, from 1, or [`BEFORE`].
    decided: u8,
}

const _: () = assert!(size_of::<Followed>() * ROW * ROWS <= 5_000_000);

impl Followed {
    fn free(&self) -> bool {
        self.ago[0] == 0
    }

    /// Sightings in the last `hours`, up to three.
    fn times(&self, hours: u8) -> usize {
        let within = |ago: &&u8| (1..=hours).contains(*ago);
        self.ago.iter().filter(within).count()
    }

    /// An hour has passed. After 25 a sighting is forgotten: by then it is known whether a hash was decided in its first day.
    fn age(&mut self) {
        for ago in &mut self.ago {
            *ago = if *ago == 0 || *ago > DAY { 0 } else { *ago + 1 };
        }
    }
}

/// Where a hash is in the table, from the keyed hash of it.
#[derive(Clone, Copy)]
struct Place {
    rows: [usize; 2],
    tag: u32,
}

/// Those first sampled in one hour, looked at a day later.
#[derive(Clone, Copy, Default)]
struct Cohort {
    all: u32,
    decided: u32,
    waits: [u32; WAITS.len()],
}

/// How often hashes were seen: all of them, once, twice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Seen {
    all: u64,
    once: u64,
    twice: u64,
}

impl Seen {
    fn add(&mut self, times: usize) {
        self.all += u64::from(times > 0);
        self.once += u64::from(times == 1);
        self.twice += u64::from(times == 2);
    }

    /// How many were not seen, at least: Chao's `once^2 / (2 twice)`. For `twice` stands the most it could have been but for chance,
    /// so that few sightings do not make a large number, and none makes no division by zero.
    fn unseen(&self) -> f64 {
        let twice = ((self.twice as f64).sqrt() + 3f64.sqrt()).powi(2);
        FEW_HOLD_IT * (self.once as f64).powi(2) / (2.0 * twice)
    }
}

/// What may be told of the panel. Nothing in it is about a single hash or a part of the hashes, and nothing says how many torrents
/// were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figures {
    /// The hours it is made of, 24 at most.
    pub hours: u8,
    /// Hashes sampled in them, and of these the ones sampled once. In two digits.
    pub seen: u64,
    pub once: u64,
    /// Hashes that nodes could have shown in these hours, at least. The first is harder to push up by inventing hashes, the
    /// second is Chao's estimate for the whole time. In two digits, rounded down.
    pub live: [u64; 2],
    /// `seen` as a share of the second and of the first of these. In percent.
    pub coverage: [u8; 2],
    /// Of those first sampled a day or two ago, how many of a thousand were decided within a day. Only 1, 2, 5, 10, 20 and so on:
    /// the true one is between half of it and twice as much. None while there are too few.
    pub decided: Option<u32>,
    /// In how many seconds half and 95% of the decided ones were, at most. It ends with the decision and not with the index, which the
    /// crawler does not see.
    pub waits: Option<[u32; 2]>,
}

pub struct Panel {
    key: InstallKey,
    /// How many followed hashes look like more or fewer than they are, in what is said of the decided ones. From 0.8 to 1.25.
    off: f64,
    /// Of 2^share hashes one is followed.
    share: u32,
    rows: Vec<[Followed; ROW]>,
    /// The running hour.
    hour: u64,
    /// Answers of each /16 in it, and how many of them count.
    nets: Vec<u16>,
    net_hour: u16,
    /// Of the last 24 hours, by the hour.
    cohorts: [Cohort; DAY as usize],
    figures: Option<Figures>,
}

impl fmt::Debug for Panel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Panel")
    }
}

impl Panel {
    /// `key` is made for this run by the system's generator, and nobody is told. Whoever knew it could invent hashes that are all
    /// followed.
    pub fn new(key: [u8; 32]) -> Self {
        Self::with(key, SHARE, ROWS)
    }

    fn with(key: [u8; 32], share: u32, rows: usize) -> Self {
        let key = InstallKey::new(key);
        let part = number(&key.seal("sift panel: how rough it is", &[])) >> 32;
        let part = part as f64 / 2f64.powi(32);
        Self {
            key,
            off: OFF[0] * (OFF[1] / OFF[0]).powf(part),
            share,
            rows: vec![[Followed::default(); ROW]; rows],
            hour: 0,
            nets: vec![0; 1 << 16],
            net_hour: NET_HOUR,
            cohorts: Default::default(),
            figures: None,
        }
    }

    /// For the simulator, whose hashes are few and whose nodes are of a few /16.
    #[cfg(test)]
    pub(crate) fn of_every_hash() -> Self {
        let mut panel = Self::with([3; 32], 0, ROWS);
        panel.net_hour = u16::MAX;
        panel
    }

    /// What [`Figures::live`] is made of, of the hours up to now.
    #[cfg(test)]
    pub(crate) fn live(&self) -> [f64; 2] {
        live(&self.seen())
    }

    /// Takes the samples of a node, whatever is known of them: the refused and the stored ones too, or the numbers would tell
    /// of them. `decided` says whether a hash was kept or refused before, and not which.
    pub fn sampled(&mut self, f: &Found, now: Duration, decided: impl Fn(&InfoHash) -> bool) {
        self.pass(now);
        let count = &mut self.nets[(net(f.from) >> 8) as usize];
        if !f.counts || *count >= self.net_hour {
            return;
        }
        *count += 1;
        let hashes = &f.samples.hashes[..f.samples.hashes.len().min(FIRST)];
        for (n, hash) in hashes.iter().enumerate() {
            if hashes[..n].contains(hash) {
                continue;
            }
            if let Some(place) = self.place(hash) {
                self.sighting(place, decided(hash), now);
            }
        }
    }

    /// The filter has kept this torrent or refused it. Which of the two is not to be said here.
    pub fn decided(&mut self, hash: &InfoHash, now: Duration) {
        self.pass(now);
        let Some(place) = self.place(hash) else {
            return;
        };
        if let Some(f) = self.find(place) {
            f.decide(now);
        }
    }

    /// What there is to say, as of the last full hour. The same for a whole hour, so that nobody reads it before and after one
    /// torrent. None in the first hour.
    pub fn figures(&mut self, now: Duration) -> Option<Figures> {
        self.pass(now);
        self.figures
    }

    /// None when it is not followed.
    fn place(&self, hash: &InfoHash) -> Option<Place> {
        let seal = self.key.seal("sift panel: which are followed", &[&hash.0]);
        let part = |n: usize| number(&seal[n..]);
        let row = |n: usize| ((u128::from(part(n)) * self.rows.len() as u128) >> 64) as usize;
        let tag = part(0) as u32;
        let rows = [row(8), row(16)];
        follows(tag, self.share).then_some(Place { rows, tag })
    }

    fn find(&mut self, p: Place) -> Option<&mut Followed> {
        let row = |n: usize| {
            self.rows[n]
                .iter()
                .position(|f| !f.free() && f.tag == p.tag)
        };
        let (row, n) = p.rows.iter().find_map(|r| Some((*r, row(*r)?)))?;
        Some(&mut self.rows[row][n])
    }

    fn sighting(&mut self, p: Place, decided: bool, now: Duration) {
        if let Some(f) = self.find(p) {
            f.ago = [1, f.ago[0], f.ago[1]];
            // Nobody said when
            if decided && f.decided == 0 {
                f.decided = BEFORE;
            }
            return;
        }
        let new = Followed {
            tag: p.tag,
            first: seconds(now),
            ago: [1, 0, 0],
            decided: if decided { BEFORE } else { 0 },
        };
        let room = |row: &usize| self.rows[*row].iter().filter(|f| f.free()).count();
        let [a, b] = p.rows;
        let row = if room(&b) > room(&a) { b } else { a };
        match self.rows[row].iter_mut().find(|f| f.free()) {
            Some(place) => *place = new,
            None => {
                self.halve();
                if follows(p.tag, self.share) {
                    self.sighting(p, decided, now);
                }
            }
        }
    }

    /// There is no room for one more. From now on only half as many are followed, of the old ones as of the new, so what is
    /// followed stays a fair part of all. It is not taken back in this run.
    fn halve(&mut self) {
        self.share += 1;
        for f in self.rows.iter_mut().flatten() {
            if !follows(f.tag, self.share) {
                *f = Followed::default();
            }
        }
        for c in &mut self.cohorts {
            c.all /= 2;
            c.decided /= 2;
            c.waits.iter_mut().for_each(|n| *n /= 2);
        }
    }

    /// Ends the hours that are over.
    fn pass(&mut self, now: Duration) {
        let hour = now.as_secs() / HOUR;
        // After so many without a call nothing is left
        self.hour = self.hour.max(hour.saturating_sub(2 * u64::from(DAY) + 2));
        while self.hour < hour {
            self.end_hour();
            self.hour += 1;
        }
    }

    fn end_hour(&mut self) {
        let mut cohort = Cohort::default();
        if let Some(day_ago) = self.hour.checked_sub(DAY.into()) {
            let of = |f: &&Followed| !f.free() && u64::from(f.first) / HOUR == day_ago;
            let its = self.rows.iter().flatten().filter(of);
            its.for_each(|f| cohort.add(f.decided));
        }
        self.cohorts[(self.hour % u64::from(DAY)) as usize] = cohort;
        self.figures = Some(self.tell());
        self.rows.iter_mut().flatten().for_each(Followed::age);
        self.nets.fill(0);
    }

    /// How often the followed hashes were seen in each part of the day.
    fn seen(&self) -> [Seen; WINDOWS.len()] {
        WINDOWS.map(|hours| {
            let mut seen = Seen::default();
            let all = self.rows.iter().flatten();
            all.for_each(|f| seen.add(f.times(hours)));
            seen
        })
    }

    fn tell(&self) -> Figures {
        let seen = self.seen();
        let [.., day] = seen;
        let live = live(&seen);
        let scale = |n: f64| two_digits((n * 2f64.powi(self.share as i32)) as u64);
        let share = |of: f64| (day.all as f64 * 100.0 / of.max(1.0)) as u8;
        let mut cohort = Cohort::default();
        for c in &self.cohorts {
            cohort.all += c.all;
            cohort.decided += c.decided;
            cohort
                .waits
                .iter_mut()
                .zip(c.waits)
                .for_each(|(n, c)| *n += c);
        }
        let decided = self.rough(&cohort);
        Figures {
            hours: (self.hour + 1).min(DAY.into()) as u8,
            seen: scale(day.all as f64),
            once: scale(day.once as f64),
            live: live.map(scale),
            coverage: [share(live[1]), share(live[0])],
            decided,
            waits: decided.and_then(|_| cohort.waits(self.off)),
        }
    }

    /// How many of a thousand were decided, to the nearest 1, 2 or 5 in the first digit.
    ///
    /// Everybody can see how many torrents are stored. With the exact share of the decided ones the rest would be the refused.
    /// Steps alone would not do: when the share goes from one to the next, it is known exactly for an hour. So before that the
    /// number is off by a factor of this run.
    fn rough(&self, day: &Cohort) -> Option<u32> {
        let decided = f64::from(day.decided) * self.off;
        if decided < FEW {
            return None;
        }
        let share = decided * 1000.0 / f64::from(day.all);
        let steps = [1, 10, 100]
            .into_iter()
            .flat_map(|of| ROUGH.map(|d| d * of));
        let steps = steps.chain([1000]);
        // Next to each other they are at most 2.5 times apart, so with the factor it is never as far off as 2
        let far = |step: &u32| (share / f64::from(*step)).ln().abs();
        steps.min_by(|a, b| far(a).total_cmp(&far(b)))
    }
}

/// How many followed hashes there are, at least: held down, and by Chao's estimate for the whole day.
///
/// What a part of the day shows was there in the whole of it. Hashes that were invented and sampled once weigh by their square,
/// but in a short time against far more that were seen twice than in a day, at the end of which most were seen often.
fn live(seen: &[Seen; WINDOWS.len()]) -> [f64; 2] {
    let [.., day] = seen;
    let all = day.all as f64;
    let least = seen.iter().map(|s| s.all as f64 + s.unseen());
    [least.fold(f64::MAX, f64::min).max(all), all + day.unseen()]
}

impl Followed {
    fn decide(&mut self, now: Duration) {
        if self.decided == 0 {
            let took = seconds(now).saturating_sub(self.first);
            let step = WAITS.iter().position(|w| took <= *w);
            self.decided = step.map_or(BEFORE, |n| n as u8 + 1);
        }
    }
}

impl Cohort {
    fn add(&mut self, decided: u8) {
        self.all += 1;
        self.decided += u32::from(decided > 0);
        if let Some(n) = self.waits.get_mut(usize::from(decided).wrapping_sub(1)) {
            *n += 1;
        }
    }

    /// Of the ones that were decided in this run.
    fn waits(&self, off: f64) -> Option<[u32; 2]> {
        let all: u32 = self.waits.iter().sum();
        let within = |percent: u32| {
            let mut sum = 0;
            let step = self.waits.iter().position(|n| {
                sum += n;
                u64::from(sum) * 100 >= u64::from(all) * u64::from(percent)
            });
            WAITS[step.unwrap_or(0)]
        };
        (f64::from(all) * off >= FEW).then(|| [within(50), within(95)])
    }
}

fn follows(tag: u32, share: u32) -> bool {
    tag.trailing_zeros() >= share
}

/// The first eight bytes of it.
fn number(bytes: &[u8]) -> u64 {
    let mut first = [0; 8];
    first.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(first)
}

fn seconds(now: Duration) -> u32 {
    now.as_secs().try_into().unwrap_or(u32::MAX)
}

fn two_digits(n: u64) -> u64 {
    let of = 10u64.pow(n.checked_ilog10().unwrap_or(0).saturating_sub(1));
    n / of * of
}

#[cfg(test)]
mod tests;
