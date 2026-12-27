//! The compiled rule set (SPEC 4.3): one file, read whole and checked whole before any of it is used.
//!
//! **What is in it.** A rule names texts, and each distinct text is there as a SHA-256 hash cut to 64 bits, of a block
//! that holds the set's key and then the text. The key is in the file, so it is a salt and no secret: tables made for
//! one set are of no use for the next. Beside the hashes are only facts about the set as a whole: how long the longest
//! text is, which lengths windows have, and one [`Bitmap`] for all texts together. Never the length of a single text.
//!
//! **What it gives away.** The hashes keep the terms from being read by accident and out of search engines. They do not
//! keep them secret from anyone who tries: every text of up to 8 letters and digits can be read out by trying them all,
//! in hours on one thread, and longer ones with a list of words (SPEC 4.3 has the numbers). And without a guess the file
//! shows for each rule its class and whether it refuses alone; for a chain also how many windows it has, which chains
//! share one, and where in a token they must lie; and for the set how many texts, windows, chains and pairs it has, how
//! long the longest text is, how many tokens sequences have and which lengths windows have.
//!
//! **What it does not say.** Whether a rule is there always or for adult content: the engine treats both alike. And which
//! texts are marked [`APART`], which would say that they consist of two ordinary words, until the text itself is guessed.
//!
//! All numbers are little-endian. In order:
//!
//! | Bytes | |
//! | --- | --- |
//! | 8 | `SIFTRULE` |
//! | 2 | the format: [`FORMAT`] |
//! | 4 | [`normalise::VERSION`] it was made for |
//! | 3 x 2 | the oldest Sift that may use it |
//! | 8 | the version of the set |
//! | 32 | the key |
//! | 1 | bytes of the longest text matched whole, 0 without any |
//! | 1 | bit n: some sequence has n + 1 tokens |
//! | 4 x 8 | bit n: some window has n + 1 bytes; at the start of a token, at its end, anywhere in it, in the run |
//! | 3 x 4 | how many texts matched whole, windows and chains there are |
//! | 2 | how many pairs of classes |
//! | by the number of texts | the bitmap |
//! | 8 each | hashes of the texts matched whole, ascending |
//! | 1 each | what follows from each: a class or 0, and [`APART`], turned around for half of them by a bit of their hash |
//! | 8 each | hashes of the windows, ascending |
//! | 18 each | chains, ascending: four windows by number or `ffffffff`, where they must lie, what follows |
//! | 2 each | pairs of classes, ascending, the smaller first |
//! | 32 | SHA-256 of everything before |
//!
//! The last line finds damage and nothing else: whoever changes a file can make it anew. Who made a file is for the
//! signature to say, which is checked before anything gets here.
//!
//! [`Draft`] writes such a file. The rule compiler builds on it, and so do the tests.

use crate::normalise::{self, Normaliser};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// The file, SPEC 13.
pub const MAX_FILE: usize = 4 << 20;
/// Texts and chains together. With this many, the file still fits.
pub const MAX_RULES: usize = 120_000;
/// Bytes of a text that is matched whole.
pub const MAX_TEXT: usize = 128;
/// Tokens of a sequence.
pub const MAX_SEQUENCE: usize = 8;
/// Bytes of a window.
pub const MAX_WINDOW: usize = 64;
/// Characters of a window: fewer would be found in almost any name.
pub const MIN_WINDOW: usize = 3;
/// How many lengths of windows a set may have. Every name pays for each: one that lies at the start or at the end of a
/// token counts once, one that may lie anywhere three times, since there are so many more places to look.
pub const MAX_LENGTHS: u32 = 48;
/// Windows of a chain.
pub const MAX_CHAIN: usize = 4;
/// Classes are numbered from 1 to this.
pub const MAX_CLASS: u8 = 63;

const MAGIC: &[u8; 8] = b"SIFTRULE";
/// Goes up when a file of an older layout can no longer be read.
pub const FORMAT: u16 = 1;
const HEAD: usize = 8 + 2 + 4 + 6 + 8 + 32 + 1 + 1 + 32 + 12 + 2;
const DIGEST: usize = 32;
/// Bytes of one chain in the file.
const CHAIN: usize = 4 * MAX_CHAIN + 2;

/// Set beside the class of a text that two joined tokens must not make: `car pet` is no `carpet`. In the file it is
/// turned around where the ninth byte of the hash has this bit, which is not in the file: so it says nothing to who does
/// not know the text.
const APART: u8 = 0x80;
const AT_START: u8 = 1;
const AT_END: u8 = 2;
const IN_RUN: u8 = 4;

/// Why a file is no rule set. There is no way to go on without one (SPEC 4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    TooLarge,
    NotRules,
    /// A layout this Sift does not know.
    Format,
    /// Not the bytes that were written.
    Damaged,
    /// Made for another version of the normaliser. Its rules would silently not match.
    Normaliser,
    /// Made for a newer Sift.
    TooNew,
    /// It holds no rule. That would be the off switch that must not exist (SPEC 4.1).
    Empty,
    /// It contradicts itself.
    Invalid,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Unusable::TooLarge => "the rule set is too large",
            Unusable::NotRules => "this is no rule set",
            Unusable::Format => "the rule set has an unknown format",
            Unusable::Damaged => "the rule set is damaged",
            Unusable::Normaliser => "the rule set was made for another version of the filter",
            Unusable::TooNew => "the rule set needs a newer Sift",
            Unusable::Empty => "the rule set is empty",
            Unusable::Invalid => "the rule set is not valid",
        })
    }
}

impl std::error::Error for Unusable {}

/// What follows from a text that was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Then {
    Refuse,
    /// Refuse if a text of a class it is paired with is in the same torrent, wherever.
    Class(u8),
}

impl Then {
    fn byte(self) -> u8 {
        match self {
            Then::Refuse => 0,
            Then::Class(n) => n,
        }
    }

    fn of(byte: u8) -> Then {
        match byte {
            0 => Then::Refuse,
            n => Then::Class(n),
        }
    }
}

/// A text that is matched whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Whole {
    pub then: Then,
    /// Two joined tokens do not make it.
    pub apart: bool,
}

/// One to four windows that lie in this order in one token, or a single one in the run.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Chain {
    steps: [u32; MAX_CHAIN],
    place: u8,
    then: u8,
}

/// Stands where a chain has no more windows.
const NO_STEP: u32 = u32::MAX;

impl Chain {
    pub fn steps(&self) -> impl Iterator<Item = u32> {
        self.steps.into_iter().take_while(|s| *s != NO_STEP)
    }

    pub fn at_start(&self) -> bool {
        self.place & AT_START != 0
    }

    pub fn at_end(&self) -> bool {
        self.place & AT_END != 0
    }

    pub fn in_run(&self) -> bool {
        self.place & IN_RUN != 0
    }

    pub fn then(&self) -> Then {
        Then::of(self.then)
    }

    fn valid(&self, windows: usize) -> bool {
        let count = self.steps().count();
        let place = match count {
            1 => self.place <= (AT_START | AT_END) || self.place == IN_RUN,
            _ => self.place <= (AT_START | AT_END),
        };
        count > 0
            && place
            && self.then <= MAX_CLASS
            && self.steps[count..].iter().all(|s| *s == NO_STEP)
            && self.steps().all(|s| (s as usize) < windows)
    }
}

/// Which windows have which lengths: bit n for n + 1 bytes.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lengths {
    pub start: u64,
    pub end: u64,
    pub any: u64,
    pub run: u64,
}

impl Lengths {
    fn all(self) -> [u64; 4] {
        [self.start, self.end, self.any, self.run]
    }

    fn are_few(self) -> bool {
        let [start, end, any, run] = self.all().map(u64::count_ones);
        start + end + 3 * (any + run) <= MAX_LENGTHS
    }
}

/// Tells most texts that no rule names from the others for a few nanoseconds instead of a SHA-256 hash.
///
/// One bit for each text, at a place given by a keyed [`mark`], in room for at least 64 times as many: so at most one in
/// 64 other texts gets past it. It holds nothing that belongs to one rule. Whoever tries words against the file can use
/// it as well, and is then 10 to 100 times as fast as with the hashes alone (SPEC 4.3).
#[derive(Clone, PartialEq, Eq)]
struct Bitmap(Vec<u64>);

impl Bitmap {
    /// How many words of 64 bits hold so many texts. A power of two.
    fn words(texts: usize) -> usize {
        texts.max(1).next_power_of_two()
    }

    fn place(&self, mark: u64) -> (usize, u64) {
        // The upper bits of a product are its best mixed ones
        let bit = mark >> (58 - self.0.len().trailing_zeros());
        ((bit >> 6) as usize, 1 << (bit & 63))
    }

    fn set(&mut self, mark: u64) {
        let (word, bit) = self.place(mark);
        self.0[word] |= bit;
    }

    fn has(&self, mark: u64) -> bool {
        let (word, bit) = self.place(mark);
        self.0[word] & bit != 0
    }
}

/// The three keys that come from the one in the file.
#[derive(Clone)]
struct Keys {
    /// Apart, so that the file does not show when a token of one rule is a window of another.
    whole: Sha256,
    window: Sha256,
    mark: [u64; 2],
    sums: Sums,
}

impl Keys {
    fn new(key: &[u8; 32]) -> Keys {
        // A whole block, so that all of this is done once and a text of up to 55 bytes takes one block more
        let begin = |what: u8| {
            let mut block = [what; 64];
            block[..32].copy_from_slice(key);
            Sha256::new().chain_update(block)
        };
        let marks = begin(3).finalize();
        let mark = [word(&marks[..8]), word(&marks[8..16])];
        Keys {
            whole: begin(1),
            window: begin(2),
            mark,
            sums: Sums::new([word(&marks[16..24]), word(&marks[24..])]),
        }
    }

    /// The hash, and what turns its [`APART`] around.
    fn whole(&self, text: &[u8]) -> (u64, u8) {
        let (hash, next) = cut(&self.whole, text);
        (hash, next & APART)
    }

    fn window(&self, text: &[u8]) -> u64 {
        cut(&self.window, text).0
    }

    fn mark(&self, text: &[u8]) -> u64 {
        mark(self.mark, text)
    }

    fn window_mark(&self, text: &[u8]) -> u64 {
        let sum = self.sums.of(text).last().unwrap_or(0);
        self.sums.mark(text.len())(0, sum)
    }
}

/// The first eight bytes of the hash, and the one behind them.
///
/// The state it is worked out in holds up to 64 bytes of the text, on the stack, and is not wiped: `sha2` offers no way.
/// It stays there until something else is written over it.
fn cut(key: &Sha256, text: &[u8]) -> (u64, u8) {
    let hash = key.clone().chain_update(text).finalize();
    (word(&hash[..8]), hash[8])
}

/// Up to eight bytes as a number.
fn word(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// A quick keyed hash. Not a strong one: it says only what is not worth a real hash.
fn mark(key: [u64; 2], text: &[u8]) -> u64 {
    let mix = |a: u64, b: u64| {
        let wide = u128::from(a) * u128::from(b);
        wide as u64 ^ (wide >> 64) as u64
    };
    let odd = key[1] | 1;
    let mut state = key[0] ^ text.len() as u64;
    let mut rest = text;
    while let Some((eight, after)) = rest.split_first_chunk::<8>() {
        state = mix(state ^ u64::from_le_bytes(*eight), odd);
        rest = after;
    }
    // What is left overlaps what was read, or itself, so that it takes no loop
    let last = match (text.last_chunk::<8>(), text.first_chunk::<4>(), text) {
        (Some(eight), ..) => u64::from_le_bytes(*eight),
        (None, Some(four), _) => {
            let end = text.last_chunk::<4>().map_or(0, |e| u32::from_le_bytes(*e));
            u64::from(u32::from_le_bytes(*four)) << 32 | u64::from(end)
        }
        (None, None, [a, .., c]) => {
            u64::from(*a) << 16 | u64::from(text[text.len() / 2]) << 8 | u64::from(*c)
        }
        (None, None, [a]) => u64::from(*a),
        (None, None, []) => 0,
    };
    mix(mix(state ^ last, odd) ^ key[0], odd.rotate_left(32) | 1)
}

/// The same for windows. A name has many, one at each place for each length, so none is read by itself: with a sum over
/// the text up to each place, a window is the difference of two of them, however long it is.
#[derive(Clone)]
struct Sums {
    /// What a byte is worth so many places before the end of a window.
    powers: [u64; MAX_WINDOW + 1],
    key: [u64; 2],
}

impl Sums {
    fn new(key: [u64; 2]) -> Sums {
        let (base, mut power) = (key[0] & !7 | 5, 1_u64);
        let powers = std::array::from_fn(|_| {
            let this = power;
            power = power.wrapping_mul(base);
            this
        });
        Sums { powers, key }
    }

    /// The sum after each byte.
    fn of(&self, text: &[u8]) -> impl Iterator<Item = u64> {
        let base = self.powers[1];
        text.iter().scan(0, move |sum: &mut u64, byte| {
            *sum = sum.wrapping_mul(base).wrapping_add(u64::from(*byte));
            Some(*sum)
        })
    }

    /// Gives the mark of the `length` bytes between two places, out of the sums there.
    fn mark(&self, length: usize) -> impl Fn(u64, u64) -> u64 + use<> {
        let power = self.powers.get(length).copied().unwrap_or(0);
        let (key, odd) = (self.key[0], self.key[1] | 1);
        move |before, after| {
            let window = after.wrapping_sub(before.wrapping_mul(power));
            let wide = u128::from(window ^ key) * u128::from(odd);
            wide as u64 ^ (wide >> 64) as u64
        }
    }
}

/// A rule set that was checked whole. It never changes, so any number of threads can share one.
pub struct RuleSet {
    version: u64,
    keys: Keys,
    longest: usize,
    sequences: u8,
    lengths: Lengths,
    bitmap: Bitmap,
    wholes: Vec<u64>,
    after: Vec<u8>,
    windows: Vec<u64>,
    /// By their first window, and from where on those of each window lie.
    chains: Vec<Chain>,
    first: Vec<u32>,
    /// The classes each class is paired with.
    pairs: [u64; 64],
}

impl RuleSet {
    /// Reads a file for a Sift of the version `running`. The signature must have been checked before.
    pub fn load(file: &[u8], running: [u16; 3]) -> Result<RuleSet, Unusable> {
        if file.len() > MAX_FILE {
            return Err(Unusable::TooLarge);
        }
        let mut head = Bytes(file);
        if head.take(8) != Some(MAGIC) {
            return Err(Unusable::NotRules);
        }
        if head.number(2) != Some(u64::from(FORMAT)) {
            return Err(Unusable::Format);
        }
        let (body, digest) = (file.len().checked_sub(DIGEST))
            .and_then(|at| file.split_at_checked(at))
            .ok_or(Unusable::Damaged)?;
        if Sha256::digest(body)[..] != *digest {
            return Err(Unusable::Damaged);
        }
        let mut rest = Bytes(&body[10..]);
        let normaliser = rest.number(4).ok_or(Unusable::Invalid)?;
        if normaliser != u64::from(normalise::VERSION) {
            return Err(Unusable::Normaliser);
        }
        let mut oldest = [0; 3];
        for part in &mut oldest {
            *part = rest.number(2).ok_or(Unusable::Invalid)? as u16;
        }
        if running < oldest {
            return Err(Unusable::TooNew);
        }
        let rules = Self::body(rest).ok_or(Unusable::Invalid)?;
        match rules.wholes.is_empty() && rules.chains.is_empty() {
            true => Err(Unusable::Empty),
            false => Ok(rules),
        }
    }

    fn body(mut rest: Bytes) -> Option<RuleSet> {
        let version = rest.number(8)?;
        let key = rest.take(32)?.try_into().ok()?;
        let longest = rest.number(1)? as usize;
        let sequences = rest.number(1)? as u8;
        let lengths = Lengths {
            start: rest.number(8)?,
            end: rest.number(8)?,
            any: rest.number(8)?,
            run: rest.number(8)?,
        };
        let mut count = || Some(rest.number(4)? as usize);
        let [wholes, windows, chains] = [count()?, count()?, count()?];
        let pairs = rest.number(2)? as usize;
        // Each of them is below 2^32, so this fits a u64 many times over
        let rules = wholes as u64 + windows as u64 + chains as u64;
        if rules > MAX_RULES as u64 {
            return None;
        }
        // So nothing is allocated for a number that only claims to be so large
        let words = Bitmap::words(wholes + windows);
        if rest.0.len() != 8 * words + 9 * wholes + 8 * windows + CHAIN * chains + 2 * pairs {
            return None;
        }
        let bitmap = Bitmap(rest.numbers(words)?);
        let wholes = rest.numbers(wholes)?;
        let after = rest.take(wholes.len())?.to_vec();
        let windows = rest.numbers(windows)?;
        let chain = |b: &[u8; CHAIN]| Chain {
            steps: std::array::from_fn(|n| word(&b[4 * n..4 * n + 4]) as u32),
            place: b[16],
            then: b[17],
        };
        let chains: Vec<Chain> = (rest.take(CHAIN * chains)?.as_chunks().0.iter())
            .map(chain)
            .collect();
        let pairs: &[[u8; 2]] = rest.take(2 * pairs)?.as_chunks().0;

        // From here on: does it hold together? Whatever could never match is a mistake of whoever made it
        let ones: u32 = bitmap.0.iter().map(|w| w.count_ones()).sum();
        let texts = wholes.len() + windows.len();
        let used: BTreeSet<u32> = chains.iter().flat_map(Chain::steps).collect();
        let class = |byte: u8| 1_u64 << byte;
        let classes = (after.iter().map(|a| a & !APART))
            .chain(chains.iter().map(|c| c.then))
            .filter(|c| (1..=MAX_CLASS).contains(c))
            .fold(0, |all, c| all | class(c));
        let mut partners = [0; 64];
        for [a, b] in pairs {
            if !(1 <= *a && a < b && *b <= MAX_CLASS) {
                return None;
            }
            partners[usize::from(*a)] |= class(*b);
            partners[usize::from(*b)] |= class(*a);
        }
        let paired = pairs.iter().flatten().fold(0, |all, c| all | class(*c));
        let few = (1 << (MIN_WINDOW - 1)) - 1;
        let sound = ones as usize <= texts
            && (ones > 0) == (texts > 0)
            && wholes.is_sorted_by(|a, b| a < b)
            && windows.is_sorted_by(|a, b| a < b)
            && chains.is_sorted_by(|a, b| a < b)
            && pairs.is_sorted_by(|a, b| a < b)
            && after.iter().all(|a| a & !APART <= MAX_CLASS)
            && chains.iter().all(|c| c.valid(windows.len()))
            && used.len() == windows.len()
            && classes == paired
            && longest <= MAX_TEXT
            && (longest > 0) == !wholes.is_empty()
            && sequences & 1 == 0
            && (sequences == 0 || longest > 2)
            && lengths.all().iter().all(|l| l & few == 0)
            && lengths.are_few()
            && (lengths == Lengths::default()) == windows.is_empty();
        if !sound {
            return None;
        }
        let first = (0..=windows.len() as u32)
            .map(|w| chains.partition_point(|c| c.steps[0] < w) as u32)
            .collect();
        Some(RuleSet {
            version,
            keys: Keys::new(&key),
            longest,
            sequences,
            lengths,
            bitmap,
            wholes,
            after,
            windows,
            chains,
            first,
            pairs: partners,
        })
    }

    /// The version of the set, not that of the format. An older one than Sift was built with must not be used.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Bytes of memory it takes.
    pub fn memory(&self) -> usize {
        size_of::<RuleSet>()
            + 8 * (self.bitmap.0.capacity() + self.wholes.capacity() + self.windows.capacity())
            + self.after.capacity()
            + size_of::<Chain>() * self.chains.capacity()
            + 4 * self.first.capacity()
    }

    /// Bytes of the longest text that is matched whole.
    pub(crate) fn longest(&self) -> usize {
        self.longest
    }

    /// Whether any sequence has so many tokens.
    pub(crate) fn has_sequences_of(&self, tokens: usize) -> bool {
        (1..=MAX_SEQUENCE).contains(&tokens) && self.sequences >> (tokens - 1) & 1 != 0
    }

    pub(crate) fn longest_sequence(&self) -> usize {
        (u8::BITS - self.sequences.leading_zeros()) as usize
    }

    pub(crate) fn lengths(&self) -> Lengths {
        self.lengths
    }

    /// How many bytes before a separator a match can begin that ends behind it.
    pub(crate) fn reach(&self) -> usize {
        let run = (u64::BITS - self.lengths.run.leading_zeros()) as usize;
        self.longest.max(run).saturating_sub(1)
    }

    /// Whether it is worth a real hash.
    pub(crate) fn may_hold(&self, text: &[u8]) -> bool {
        self.bitmap.has(self.keys.mark(text))
    }

    /// The sums that [`may_hold_windows`](Self::may_hold_windows) takes: one before the first byte, and one after each.
    pub(crate) fn sums(&self, text: &[u8]) -> impl Iterator<Item = u64> {
        std::iter::once(0).chain(self.keys.sums.of(text))
    }

    /// The same for windows of `length` bytes, given the sums before each and after each: the numbers of those that are
    /// worth it.
    pub(crate) fn may_hold_windows(
        &self,
        before: &[u64],
        after: &[u64],
        length: usize,
    ) -> impl Iterator<Item = usize> {
        let mark = self.keys.sums.mark(length);
        let sums = before.iter().zip(after).enumerate();
        sums.filter(move |(_, (before, after))| self.bitmap.has(mark(**before, **after)))
            .map(|(n, _)| n)
    }

    pub(crate) fn whole(&self, text: &[u8]) -> Option<Whole> {
        let (hash, turned) = self.keys.whole(text);
        let at = self.wholes.binary_search(&hash).ok()?;
        let after = *self.after.get(at)? ^ turned;
        Some(Whole {
            then: Then::of(after & !APART),
            apart: after & APART != 0,
        })
    }

    /// The number of a window.
    pub(crate) fn window(&self, text: &[u8]) -> Option<u32> {
        let at = self.windows.binary_search(&self.keys.window(text)).ok()?;
        Some(at as u32)
    }

    /// The chains that begin with this window.
    pub(crate) fn chains(&self, window: u32) -> &[Chain] {
        let at = |n: usize| self.first.get(n).map_or(0, |at| *at as usize);
        let window = window as usize;
        self.chains.get(at(window)..at(window + 1)).unwrap_or(&[])
    }

    /// The classes, a bit for each, that refuse a torrent together with this one.
    pub(crate) fn partners(&self, class: u8) -> u64 {
        self.pairs.get(usize::from(class)).copied().unwrap_or(0)
    }
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule set {}", self.version)
    }
}

/// What is left of a file.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self, bytes: usize) -> Option<u64> {
        self.take(bytes).map(word)
    }

    fn numbers(&mut self, count: usize) -> Option<Vec<u64>> {
        let bytes = self.take(count.checked_mul(8)?)?;
        Some(bytes.as_chunks::<8>().0.iter().map(|b| word(b)).collect())
    }
}

/// Why something is no rule. The compiler says for which entry; this never holds its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadRule {
    /// Nothing is left of the text once it is normalised.
    NoText,
    /// It has a sign that may be a letter (`$` for an `s`). The plain reading would drop it, and the rule would be
    /// another one than was meant.
    Signs,
    LongText,
    LongSequence,
    /// A window of fewer than [`MIN_WINDOW`] characters, or of more than [`MAX_WINDOW`] bytes.
    WindowLength,
    /// A window that has a separator in it, or letters that are each a token of their own.
    WindowOfWords,
    /// No window, or more than [`MAX_CHAIN`].
    ChainLength,
    /// Not from 1 to [`MAX_CLASS`], or a pair of a class with itself.
    Class,
    /// The same text or chain is there with another meaning.
    Contradiction,
    /// A class without a pair, or a pair of a class that no rule gives.
    Unpaired,
    TooMany,
    /// More different lengths of windows than [`MAX_LENGTHS`] allows.
    TooManyLengths,
    Empty,
}

impl fmt::Display for BadRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BadRule::NoText => "nothing of it can be matched",
            BadRule::Signs => "it has a sign that can stand for a letter",
            BadRule::LongText => "it is too long",
            BadRule::LongSequence => "it has too many words",
            BadRule::WindowLength => "its fixed text is too short or too long",
            BadRule::WindowOfWords => "its fixed text is more than one word",
            BadRule::ChainLength => "it has too many pieces of fixed text",
            BadRule::Class => "there is no such class",
            BadRule::Contradiction => "another rule says something else of the same text",
            BadRule::Unpaired => "a class is never used",
            BadRule::TooMany => "there are too many rules",
            BadRule::TooManyLengths => "their fixed texts have too many different lengths",
            BadRule::Empty => "there are no rules",
        })
    }
}

impl std::error::Error for BadRule {}

/// Where a chain lies in its token.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Ends {
    /// The first window begins the token.
    pub start: bool,
    /// The last one ends it.
    pub end: bool,
}

/// The windows of a chain, where they lie, and what follows.
type Drawn = (Vec<String>, u8);

/// A rule set in the making. It holds the texts themselves.
pub struct Draft {
    key: [u8; 32],
    version: u64,
    oldest: [u16; 3],
    names: Normaliser,
    wholes: BTreeMap<String, u8>,
    chains: BTreeMap<Drawn, u8>,
    pairs: BTreeSet<[u8; 2]>,
    sequences: u8,
}

impl Draft {
    /// `oldest` is the first Sift that may use the set.
    pub fn new(key: [u8; 32], version: u64, oldest: [u16; 3]) -> Draft {
        Draft {
            key,
            version,
            oldest,
            names: Normaliser::new(),
            wholes: BTreeMap::new(),
            chains: BTreeMap::new(),
            pairs: BTreeSet::new(),
            sequences: 0,
        }
    }

    /// A token or a sequence of adjacent tokens. With `apart`, two neighbours that make the text when they are joined
    /// are not taken for it; for a sequence that changes nothing.
    pub fn whole(&mut self, text: &str, then: Then, apart: bool) -> Result<(), BadRule> {
        let after = class(then)? | if apart { APART } else { 0 };
        let form = self.names.plain(text).ok_or(BadRule::Signs)?;
        match form.len() {
            0 => return Err(BadRule::NoText),
            _ if form.text().len() > MAX_TEXT => return Err(BadRule::LongText),
            1 => {}
            n if n > MAX_SEQUENCE => return Err(BadRule::LongSequence),
            n => self.sequences |= 1 << (n - 1),
        }
        once(&mut self.wholes, form.text().to_owned(), after)
    }

    /// One to four windows in this order within one token, with anything or nothing between them.
    pub fn chain(&mut self, windows: &[&str], ends: Ends, then: Then) -> Result<(), BadRule> {
        if !(1..=MAX_CHAIN).contains(&windows.len()) {
            return Err(BadRule::ChainLength);
        }
        let after = class(then)?;
        let place = (u8::from(ends.start) * AT_START) | (u8::from(ends.end) * AT_END);
        let mut texts = Vec::new();
        for window in windows {
            let form = self.names.plain(window).ok_or(BadRule::Signs)?;
            if form.len() > 1 {
                return Err(BadRule::WindowOfWords);
            }
            texts.push(fits(form.text())?);
        }
        once(&mut self.chains, (texts, place), after)
    }

    /// A window anywhere in the run, so over the separators between tokens and between the parts of a path.
    pub fn run(&mut self, window: &str, then: Then) -> Result<(), BadRule> {
        let after = class(then)?;
        let form = self.names.plain(window).ok_or(BadRule::Signs)?;
        let text = fits(form.run())?;
        once(&mut self.chains, (vec![text], IN_RUN), after)
    }

    /// Something of one class refuses a torrent together with something of the other.
    pub fn pair(&mut self, a: u8, b: u8) -> Result<(), BadRule> {
        for n in [a, b] {
            class(Then::Class(n))?;
        }
        if a == b {
            return Err(BadRule::Class);
        }
        self.pairs.insert([a.min(b), a.max(b)]);
        Ok(())
    }

    /// How many different texts and chains it has so far.
    pub fn len(&self) -> usize {
        self.wholes.len() + self.chains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file, to be signed.
    pub fn finish(&self) -> Result<Vec<u8>, BadRule> {
        let given = (self.wholes.values().map(|a| a & !APART))
            .chain(self.chains.values().copied())
            .filter(|c| *c != 0);
        let paired: BTreeSet<u8> = self.pairs.iter().flatten().copied().collect();
        if given.collect::<BTreeSet<u8>>() != paired {
            return Err(BadRule::Unpaired);
        }
        let keys = Keys::new(&self.key);
        let mut lengths = Lengths::default();
        let mut windows = BTreeMap::new();
        for (texts, place) in self.chains.keys() {
            for (n, text) in texts.iter().enumerate() {
                let bit = 1 << (text.len() - 1);
                let last = n + 1 == texts.len();
                match place {
                    &IN_RUN => lengths.run |= bit,
                    // At both ends at once: the start will do, and the end is looked at when it is found
                    p if n == 0 && p & AT_START != 0 => lengths.start |= bit,
                    p if last && p & AT_END != 0 => lengths.end |= bit,
                    _ => lengths.any |= bit,
                }
                windows.insert(keys.window(text.as_bytes()), text);
            }
        }
        let wholes: BTreeMap<u64, (&String, u8)> = (self.wholes.iter())
            .map(|(text, after)| {
                let (hash, turned) = keys.whole(text.as_bytes());
                (hash, (text, *after ^ turned))
            })
            .collect();
        let numbers: BTreeMap<&String, u32> =
            (0..).zip(windows.values()).map(|(n, t)| (*t, n)).collect();
        let mut chains = BTreeSet::new();
        for ((texts, place), then) in &self.chains {
            let mut steps = [NO_STEP; MAX_CHAIN];
            for (step, text) in steps.iter_mut().zip(texts) {
                // Missing only if two texts have the same hash, which nobody will ever see
                *step = *numbers.get(text).ok_or(BadRule::Contradiction)?;
            }
            chains.insert(Chain {
                steps,
                place: *place,
                then: *then,
            });
        }
        if wholes.is_empty() && chains.is_empty() {
            return Err(BadRule::Empty);
        }
        if wholes.len() + windows.len() + chains.len() > MAX_RULES {
            return Err(BadRule::TooMany);
        }
        if !lengths.are_few() {
            return Err(BadRule::TooManyLengths);
        }
        let mut bitmap = Bitmap(vec![0; Bitmap::words(wholes.len() + windows.len())]);
        for (text, _) in wholes.values() {
            bitmap.set(keys.mark(text.as_bytes()));
        }
        for text in windows.values() {
            bitmap.set(keys.window_mark(text.as_bytes()));
        }

        let mut out = Vec::with_capacity(HEAD);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT.to_le_bytes());
        out.extend_from_slice(&normalise::VERSION.to_le_bytes());
        self.oldest
            .iter()
            .for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.key);
        let longest = self.wholes.keys().map(String::len).max().unwrap_or(0);
        out.extend_from_slice(&[longest as u8, self.sequences]);
        let mut numbers = |all: &[u64], bytes: usize| {
            all.iter()
                .for_each(|n| out.extend_from_slice(&n.to_le_bytes()[..bytes]));
        };
        numbers(&lengths.all(), 8);
        let counts = [wholes.len(), windows.len(), chains.len()];
        numbers(&counts.map(|n| n as u64), 4);
        numbers(&[self.pairs.len() as u64], 2);
        numbers(&bitmap.0, 8);
        numbers(&wholes.keys().copied().collect::<Vec<_>>(), 8);
        out.extend(wholes.values().map(|(_, after)| *after));
        windows
            .keys()
            .for_each(|h| out.extend_from_slice(&h.to_le_bytes()));
        for chain in &chains {
            chain
                .steps
                .iter()
                .for_each(|s| out.extend_from_slice(&s.to_le_bytes()));
            out.extend_from_slice(&[chain.place, chain.then]);
        }
        out.extend(self.pairs.iter().flatten());
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }
}

impl fmt::Debug for Draft {
    /// Never a rule.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a draft of {} rules", self.len())
    }
}

fn class(then: Then) -> Result<u8, BadRule> {
    match then {
        Then::Class(0) => Err(BadRule::Class),
        Then::Class(n) if n > MAX_CLASS => Err(BadRule::Class),
        then => Ok(then.byte()),
    }
}

fn fits(window: &str) -> Result<String, BadRule> {
    match window.chars().count() >= MIN_WINDOW && window.len() <= MAX_WINDOW {
        true => Ok(window.to_owned()),
        false => Err(BadRule::WindowLength),
    }
}

/// Keeps `what`, unless it is there and means something else.
fn once<K: Ord>(all: &mut BTreeMap<K, u8>, what: K, after: u8) -> Result<(), BadRule> {
    match *all.entry(what).or_insert(after) == after {
        true => Ok(()),
        false => Err(BadRule::Contradiction),
    }
}

#[cfg(test)]
mod tests;
