//! The coverage panel (SPEC 8.5): how much Sift has not seen. One hash in 64, picked by a key that is made anew for each
//! run, is followed: when it was first sampled, its latest three sightings, and whether it was decided. In memory only.
//!
//! **What comes out** is [`Figures`], numbers of all followed hashes together, made once an hour. A torrent that was kept
//! and one that was refused are the same here from the start: [`Panel::decided`] is not told which it was. [`Past`](crate::past::Past) calls it, by
//! which every end of a torrent comes. Whoever takes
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
/// Hours of a day, and in what parts of it the lower estimate is made. Of these only the hours count in which something was
/// sampled: an outage is no sign of invented hashes.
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
/// The steps for the time until a hash is decided, in seconds. The last one is all that is longer than a week.
const WAITS: [u32; 15] = [
    1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 18_000, 86_400, 604_800, LONGER,
];
/// Stands for more than a week in [`Figures::waits`].
pub const LONGER: u32 = u32::MAX;

/// A hash that is followed. 12 bytes, none of which is the hash, or of any use without the key.
#[derive(Clone, Copy, Default)]
struct Followed {
    tag: u32,
    /// When it was first sampled, in seconds.
    first: u32,
    /// How many hours ago its latest three sightings were, the latest first. 1 is the running hour, 0 is none. Three are
    /// enough to know for every part of the day whether there was none, one, two or more.
    ago: [u8; 3],
    decided: bool,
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

    /// An hour has passed. After a day a sighting is forgotten, and the hash with its last one.
    fn age(&mut self) {
        for ago in &mut self.ago {
            *ago = if *ago == 0 || *ago >= DAY {
                0
            } else {
                *ago + 1
            };
        }
    }
}

/// Where a hash is in the table, from the keyed hash of it.
#[derive(Clone, Copy)]
struct Place {
    rows: [usize; 2],
    tag: u32,
}

/// Hashes that were sampled in the last day, and were first sampled before that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Old {
    all: u32,
    decided: u32,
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

/// A share that is only roughly told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Share {
    /// Under 2 of a thousand, and nothing more is known.
    LessThan2,
    /// Of a thousand: 2, 5, 10, 20 and so on. The true one is between half of it and twice as much.
    About(u32),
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
    /// Hashes that nodes could have shown in these hours, at least: there can be many times as many, and nothing here shows it (SPEC
    /// 8.5). The first is harder to push up by inventing hashes, the second is Chao's estimate for the whole time. In two digits,
    /// rounded down.
    pub live_at_least: [u64; 2],
    /// `seen` as a share of the second of these, in percent. As there are at least so many, this is what was seen at most. Invented
    /// hashes push it down. None when nothing was seen.
    pub coverage_at_most: Option<u8>,
    /// Of the hashes that were sampled in the last day and first sampled before that, how many are decided by now. So those that come
    /// and are gone within a day are not in it. None while there are too few, and in the first day.
    pub decided: Option<Share>,
    /// In how many seconds from the first sample half and 95% of the torrents were decided that were decided in the last day,
    /// at most, or [`LONGER`]. It ends with the decision and not with the index, which the crawler does not see.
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
    /// In which of the latest hours something was sampled, the running one in the lowest bit.
    busy: u32,
    /// How long those took that were decided in the last 24 hours, by the hour in which they were.
    waits: [[u32; WAITS.len()]; DAY as usize],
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
            busy: 0,
            waits: Default::default(),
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

    /// For tests that are not about it: the end of an hour goes through the whole table, and without optimising that takes long.
    #[cfg(test)]
    pub(crate) fn small() -> Self {
        Self::with([1; 32], SHARE, 1)
    }

    /// Hashes in it, and how many of these are decided.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        let all = || self.rows.iter().flatten().filter(|f| !f.free());
        (all().count(), all().filter(|f| f.decided).count())
    }

    /// What [`Figures::live_at_least`] is made of, of the hours up to now.
    #[cfg(test)]
    pub(crate) fn live(&self) -> [f64; 2] {
        live(&self.seen())
    }

    /// Takes the samples of a node, whatever is known of them: the refused and the stored ones too, or the numbers would tell
    /// of them. `decided` says whether a hash was kept or refused before, and not which.
    pub(crate) fn sampled(
        &mut self,
        f: &Found,
        now: Duration,
        decided: impl Fn(&InfoHash) -> bool,
    ) {
        self.pass(now);
        let hashes = &f.samples.hashes[..f.samples.hashes.len().min(FIRST)];
        let count = &mut self.nets[(net(f.from) >> 8) as usize];
        // One without a hash says nothing, and must not take the place of one that does
        if !f.counts || hashes.is_empty() || *count >= self.net_hour {
            return;
        }
        *count += 1;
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
    pub(crate) fn decided(&mut self, hash: &InfoHash, now: Duration) {
        self.pass(now);
        let Some(place) = self.place(hash) else {
            return;
        };
        let Some(f) = self.find(place) else {
            return;
        };
        if std::mem::replace(&mut f.decided, true) {
            return;
        }
        let took = seconds(now).saturating_sub(f.first);
        let step = WAITS.iter().position(|w| took <= *w).unwrap_or(0);
        self.waits[slot(self.hour)][step] += 1;
    }

    /// What there is to say, as of the last full hour. The same for a whole hour, so that nobody reads it before and after one
    /// torrent. None in the first hour.
    pub(crate) fn figures(&mut self, now: Duration) -> Option<Figures> {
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
        self.busy |= 1;
        if let Some(f) = self.find(p) {
            f.ago = [1, f.ago[0], f.ago[1]];
            // Nobody said when, so it has no part in the times
            f.decided |= decided;
            return;
        }
        let new = Followed {
            tag: p.tag,
            first: seconds(now),
            ago: [1, 0, 0],
            decided,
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
        self.waits.iter_mut().flatten().for_each(|n| *n /= 2);
    }

    /// Ends the hours that are over.
    fn pass(&mut self, now: Duration) {
        let hour = now.as_secs() / HOUR;
        if hour.saturating_sub(self.hour) > DAY.into() {
            // Nothing is left of it, so no hour of it has to be ended by itself
            self.rows.fill([Followed::default(); ROW]);
            self.nets.fill(0);
            self.waits = Default::default();
            self.busy = 0;
            self.hour = hour - 1;
        }
        while self.hour < hour {
            // Nobody can ask for those of the hours before
            if self.hour + 1 == hour {
                self.figures = Some(self.tell());
            }
            self.end_hour();
        }
    }

    fn end_hour(&mut self) {
        self.rows.iter_mut().flatten().for_each(Followed::age);
        self.nets.fill(0);
        self.busy <<= 1;
        self.hour += 1;
        self.waits[slot(self.hour)] = Default::default();
    }

    /// How often the followed hashes were seen in each part of the day.
    fn seen(&self) -> [Seen; WINDOWS.len()] {
        WINDOWS.map(|busy| {
            let hours = self.reach(busy);
            let mut seen = Seen::default();
            let all = self.rows.iter().flatten();
            all.for_each(|f| seen.add(f.times(hours)));
            seen
        })
    }

    /// How many hours back the latest hours lie in which something was sampled, so many of them. A day at most.
    fn reach(&self, busy: u8) -> u8 {
        let enough = |hours: &u8| (self.busy << (32 - hours)).count_ones() >= busy.into();
        (1..DAY).find(enough).unwrap_or(DAY)
    }

    /// Who had a whole day to be decided. All that are still sampled and not only those that came a day ago: from the third day on
    /// these are few, and those among them that hardly anybody holds.
    fn old(&self) -> Old {
        let day_ago = (self.hour + 1).saturating_sub(DAY.into()) * HOUR;
        let mut old = Old::default();
        let all = self.rows.iter().flatten();
        for f in all.filter(|f| !f.free() && u64::from(f.first) < day_ago) {
            old.all += 1;
            old.decided += u32::from(f.decided);
        }
        old
    }

    fn tell(&self) -> Figures {
        let seen = self.seen();
        let [.., day] = seen;
        let live = live(&seen);
        let scale = |n: f64| two_digits((n * 2f64.powi(self.share as i32)) as u64);
        Figures {
            hours: (self.hour + 1).min(DAY.into()) as u8,
            seen: scale(day.all as f64),
            once: scale(day.once as f64),
            live_at_least: live.map(scale),
            coverage_at_most: (day.all > 0).then(|| (day.all as f64 * 100.0 / live[1]) as u8),
            decided: self.rough(self.old()),
            waits: self.waited(),
        }
    }

    /// How many of a thousand were decided, to the nearest 1, 2 or 5 in the first digit.
    ///
    /// Everybody can see how many torrents are stored. With the exact share of the decided ones the rest would be the refused.
    /// Steps alone would not do: when the share goes from one to the next, it is known exactly for an hour. So before that the
    /// number is off by a factor of this run.
    fn rough(&self, old: Old) -> Option<Share> {
        let decided = f64::from(old.decided) * self.off;
        if decided < FEW {
            return None;
        }
        let share = decided * 1000.0 / f64::from(old.all);
        let steps = [1, 10, 100]
            .into_iter()
            .flat_map(|of| ROUGH.map(|d| d * of));
        let steps = steps.chain([1000]);
        // Next to each other they are at most 2.5 times apart, so with the factor it is never as far off as 2
        let far = |step: &u32| (share / f64::from(*step)).ln().abs();
        let step = steps.min_by(|a, b| far(a).total_cmp(&far(b)))?;
        // Nothing lies under the first step, so all that is less is there too
        Some(match step {
            1 => Share::LessThan2,
            step => Share::About(step),
        })
    }

    fn waited(&self) -> Option<[u32; 2]> {
        let sums: [u32; WAITS.len()] =
            std::array::from_fn(|n| self.waits.iter().map(|w| w[n]).sum());
        let all: u32 = sums.iter().sum();
        let within = |percent: u32| {
            let mut sum = 0;
            let step = sums.iter().position(|n| {
                sum += n;
                u64::from(sum) * 100 >= u64::from(all) * u64::from(percent)
            });
            WAITS[step.unwrap_or(0)]
        };
        (f64::from(all) * self.off >= FEW).then(|| [within(50), within(95)])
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

/// Where the times of this hour are.
fn slot(hour: u64) -> usize {
    (hour % u64::from(DAY)) as usize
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
