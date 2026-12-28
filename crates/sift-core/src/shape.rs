//! The numbers behind the plates (SPEC 10.2, 10.4): counts of nodes, and what is told of the coverage panel and of file
//! identities. Numbers only. Nothing in here has room for an address, an id or a hash.
//!
//! **Fewer than five.** A count of nodes is a [`Fives`]: how many full fives there were. So 1 to 4 are the same as none, and the
//! difference of any two of them, of two days, of a day and an hour or of a cell and the sum of others, is a number of
//! fives too. There is no way to get at a count under five from them, whoever subtracts what.
//!
//! **What is left out on purpose** (SPEC 4.4, 8.5). No number here says how many info dicts were fetched, decided or kept.
//! With the number of stored torrents, each would tell how many were refused.

use crate::pipe::frame::{Reader, Writer};
use std::fmt;

/// How many full fives a count has. The largest stands for all that is more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fives(u16);

impl Fives {
    pub fn of(count: u32) -> Self {
        Self(u16::try_from(count / 5).unwrap_or(u16::MAX))
    }

    /// So many at least. `None` is "fewer than 5", and also stands for none at all.
    pub fn at_least(self) -> Option<u32> {
        (self.0 > 0).then(|| u32::from(self.0) * 5)
    }
}

/// What nodes are counted by. Each table counts a node once a day, but [`Hours`](Table::Hours) once an hour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// Nodes that answered, by the first 16 bits of the id they gave.
    Answered,
    /// Nodes that others named and that had not answered by then, the same way. Another node's word is weak evidence, and
    /// some of them answered later, so the two are never added up.
    Named,
    /// Nodes that answered, by their /16.
    Blocks,
    /// Nodes that gave samples, by how many hashes they say they hold: see [`load`].
    Loads,
    /// Nodes that answered, by the program they name: see [`client`].
    Clients,
    /// Nodes that gave samples, by the first bits that the first hash of the answer has in common with their id.
    Reach,
    /// Nodes that answered in an hour of the day (UTC), by their /12: 24 cells for each.
    Hours,
}

/// Numbers of programs that are told apart, by the two letters a node puts into its answers. Which program that is only the
/// letters say, and anybody can write them.
pub const CLIENTS: [&[u8; 2]; 8] = [b"UT", b"BT", b"LT", b"lt", b"TR", b"KT", b"SD", b"XL"];
/// [`load`] up to here.
const LOADS: usize = 24;

impl Table {
    pub const ALL: [Table; 7] = [
        Table::Answered,
        Table::Named,
        Table::Blocks,
        Table::Loads,
        Table::Clients,
        Table::Reach,
        Table::Hours,
    ];

    pub const fn cells(self) -> usize {
        match self {
            Table::Answered | Table::Named | Table::Blocks => 1 << 16,
            Table::Loads => LOADS,
            // And the others, and those that name none
            Table::Clients => CLIENTS.len() + 2,
            Table::Reach => 33,
            Table::Hours => (1 << 12) * 24,
        }
    }

    /// Where it begins in a [`Snapshot`].
    const fn start(self) -> usize {
        let (mut at, mut n) = (0, 0);
        while Self::ALL[n] as usize != self as usize {
            at += Self::ALL[n].cells();
            n += 1;
        }
        at
    }
}

/// The cells of all tables.
pub const CELLS: usize = Table::Hours.start() + Table::Hours.cells();
/// Their bytes.
pub const BYTES: usize = CELLS * 2;

/// The class of a number of hashes: 0 when the node did not say, 1 for none, and then one for each power of two, up to all
/// from four million on.
pub fn load(total: Option<u64>) -> u8 {
    let class = match total {
        None => 0,
        Some(0) => 1,
        Some(n) => 2 + n.ilog2(),
    };
    class.min(LOADS as u32 - 1) as u8
}

/// The cell of a program in [`Table::Clients`].
pub fn client(letters: Option<[u8; 2]>) -> usize {
    match letters {
        None => CLIENTS.len() + 1,
        Some(letters) => {
            let known = CLIENTS.iter().position(|c| **c == letters);
            known.unwrap_or(CLIENTS.len())
        }
    }
}

/// Counts of nodes while they are made. They leave the crawler only as a [`Snapshot`].
pub struct Tally(Vec<u32>);

impl Default for Tally {
    fn default() -> Self {
        Self(vec![0; CELLS])
    }
}

impl Tally {
    /// One more. A cell the table does not have is a mistake of the program.
    pub fn add(&mut self, table: Table, cell: usize) {
        assert!(cell < table.cells());
        let count = &mut self.0[table.start() + cell];
        *count = count.saturating_add(1);
    }

    pub fn snapshot(&self, day: u32) -> Snapshot {
        Snapshot {
            day,
            cells: self.0.iter().map(|n| Fives::of(*n)).collect(),
        }
    }
}

/// All tables of a day, or of the part of it that is over.
#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Since 1970, in UTC.
    pub day: u32,
    cells: Box<[Fives]>,
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the snapshot of day {}", self.day)
    }
}

impl Snapshot {
    pub fn table(&self, table: Table) -> &[Fives] {
        &self.cells[table.start()..][..table.cells()]
    }

    /// Of two parts of one day the larger number of each cell. A node can be in both, since nobody keeps which nodes they were,
    /// so the sum would say too much.
    pub fn join(&mut self, other: &Self) {
        for (own, other) in self.cells.iter_mut().zip(&other.cells) {
            *own = (*own).max(*other);
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.cells.iter().flat_map(|c| c.0.to_le_bytes()).collect()
    }

    /// `None` unless there are as many cells as there have to be.
    pub fn of(day: u32, bytes: &[u8]) -> Option<Self> {
        let (cells, []) = bytes.as_chunks::<2>() else {
            return None;
        };
        let cells = cells.iter().map(|c| Fives(u16::from_le_bytes(*c)));
        (bytes.len() == BYTES).then(|| Self {
            day,
            cells: cells.collect(),
        })
    }
}

/// Stands for more than a week in [`Figures::waits`].
pub const LONGER: u32 = u32::MAX;
/// The steps for the time until a hash is decided, in seconds. The last one is all that is longer than a week.
pub const WAITS: [u32; 15] = [
    1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 18_000, 86_400, 604_800, LONGER,
];
/// The shares that are told, of a thousand.
const SHARES: [u32; 8] = [2, 5, 10, 20, 50, 100, 200, 500];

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

/// Whatever the panel comes to, it is told as no more than this.
const MOST_HASHES: u64 = 1_000_000_000_000_000_000;

impl Figures {
    pub(crate) const BYTES: usize = 1 + 4 * 8 + 1 + 4 + 2 * 4;

    pub(crate) fn write(&self, w: &mut Writer) {
        w.u8(self.hours);
        for n in [self.seen, self.once].into_iter().chain(self.live_at_least) {
            w.u64(n.min(MOST_HASHES));
        }
        w.u8(self.coverage_at_most.unwrap_or(u8::MAX));
        w.u32(match self.decided {
            None => 0,
            Some(Share::LessThan2) => 1,
            Some(Share::About(share)) => share,
        });
        self.waits.unwrap_or([0; 2]).iter().for_each(|n| w.u32(*n));
    }

    /// Only what a panel can say: every number in the digits and steps it has there.
    pub(crate) fn read(r: &mut Reader) -> Option<Self> {
        let hours = r.u8()?;
        let [seen, once, low, high] = [r.u64()?, r.u64()?, r.u64()?, r.u64()?];
        let coverage = r.u8()?;
        let decided = match r.u32()? {
            0 => None,
            1 => Some(Share::LessThan2),
            share if share == 1000 || SHARES.contains(&share) => Some(Share::About(share)),
            _ => return None,
        };
        let waits = match [r.u32()?, r.u32()?] {
            [0, 0] => None,
            waits if waits.is_sorted() && waits.iter().all(|w| WAITS.contains(w)) => Some(waits),
            _ => return None,
        };
        let round = [seen, once, low, high];
        let good = (1..=24).contains(&hours)
            && round
                .iter()
                .all(|n| *n <= MOST_HASHES && two_digits(*n) == *n)
            && once <= seen
            && seen <= low
            && low <= high
            && (coverage <= 100 || coverage == u8::MAX);
        good.then_some(Self {
            hours,
            seen,
            once,
            live_at_least: [low, high],
            coverage_at_most: (coverage <= 100).then_some(coverage),
            decided,
            waits,
        })
    }
}

/// Rounded down to its first two digits.
pub fn two_digits(n: u64) -> u64 {
    let of = 10u64.pow(n.checked_ilog10().unwrap_or(0).saturating_sub(1));
    n / of * of
}

/// Of the torrents with v1 hashes that passed the filter in this run, by their largest file, in percent (issue #42).
/// The rest is another case: a file no longer than one piece, a small one, a link.
///
/// Shares and not counts: how many torrents passed, less those that are stored, is how many the keeper would not have. For the
/// same reason the shares go in steps of five, from which nobody can tell of how many they are, and they do not wait for some
/// number of torrents: that they are there would say that there were as many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kinds {
    /// It has a v1 identity.
    pub own: u8,
    /// It begins a piece, is longer than one, and shares only its last piece: a weaker kind of identity would reach it.
    pub but_the_end: u8,
    /// It does not begin a piece.
    pub inside: u8,
}

impl Kinds {
    /// `counts` are of own, but the end, inside, and of the rest.
    pub fn of(counts: [u64; 4]) -> Option<Self> {
        let all: u128 = counts.into_iter().map(u128::from).sum();
        let share = |n: u64| (u128::from(n) * 20 / all * 5) as u8;
        (all > 0).then(|| Self {
            own: share(counts[0]),
            but_the_end: share(counts[1]),
            inside: share(counts[2]),
        })
    }

    pub fn all(self) -> [u8; 3] {
        [self.own, self.but_the_end, self.inside]
    }

    /// `None` if they are more than the whole, or between two steps.
    pub fn read([own, but_the_end, inside]: [u8; 3]) -> Option<Self> {
        let sum = u32::from(own) + u32::from(but_the_end) + u32::from(inside);
        let steps = [own, but_the_end, inside].iter().all(|n| n % 5 == 0);
        (sum <= 100 && steps).then_some(Self {
            own,
            but_the_end,
            inside,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
