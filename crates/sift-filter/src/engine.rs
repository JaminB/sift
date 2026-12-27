//! The rule engine (SPEC 4.2, stage 2): reads every string of one torrent and says whether it may be kept.
//!
//! **What it looks up.** For each form of each string ([`normalise`](crate::normalise)):
//!
//! * every token, and every sequence of adjacent tokens as long as some rule;
//! * every two adjacent tokens joined, and every piece of a stretch of one-character tokens joined, since a word can be
//!   pulled apart by separators;
//! * windows: pieces of a token at its start, at its end or anywhere, up to four of them in order, and pieces of the run;
//! * all of that over the parts of a path too, with the torrent's name as the first of them: `quok/kel` is `quokkel`.
//!
//! What a text gives is a refusal or a class. Two classes that are a pair refuse the torrent, wherever in it they were.
//!
//! **It fails closed.** Without a [`RuleSet`] there is no engine. Refused are also a torrent with a name that is not
//! UTF-8, since what it says cannot be known; one that takes more than [`BUDGET`]; one whose strings come in an order
//! that hides what belongs together; one of which nothing was read; and one whose reading was cut off by a panic. An
//! engine that was left by a panic refuses everything until it was asked for an answer: a torrent read in between is lost
//! with the one before it, but none gets through.
//!
//! **It says nothing else.** The answer is one `bool`. No rule, no place, no class and no reason leaves this module, and
//! nothing here can print one. How long it took does depend on what was found, and that is fine: the only ones who
//! could measure it are on this machine, where the rule set and the names are too. A peer sees neither the answer nor
//! when it was given.

use crate::{
    normalise::{Form, Normaliser, Tail, push, room, wipe},
    rules::{RuleSet, Then},
};
use sift_core::info::{Filter, Place};
use std::{fmt, mem, sync::Arc};

/// How much work one torrent may take, counted in steps and not in time, so that every machine says the same of the
/// same torrent. Each loop whose length a stranger chooses is counted where it runs, here and in the normaliser.
///
/// Measured on a Ryzen 7 7800X3D that other builds were using, with about 60 kinds of names of 24 and 255 bytes against
/// four rule sets, the quickest of many runs over a few names: a step took 0.3 to 0.8 ns in the quieter hours and up to
/// 1.2 in the busiest, whatever a name was made of. So the worst torrents take 1.3 to 1.5 s there, and up to 2.4 s on the
/// busy machine. The largest ordinary ones, whose names fill all of 4 MiB, take up to 0.63 of it with a rule set that has
/// as many lengths of windows as it may, and up to 0.94 when every name has escapes, signs, numbers and letters with two
/// looks all at once: a test counts them.
pub const BUDGET: u64 = 2_000_000_000;

/// What a string costs before any of it is read.
const STRING: u64 = 200;
/// To ask the bitmap about one text, and one more for every 8 bytes of it.
const ASK: u64 = 8;
/// To begin with the pieces that end with one token.
const LAST: u64 = 4;
/// To begin with the windows of one length in one stretch.
const WINDOWS: u64 = 4;
/// To ask about one of them.
const WINDOW: u64 = 2;
/// To hash one in earnest and look it up.
const LOOK_UP: u64 = 200;

/// Parts of a path, more than a parser lets through (SPEC 13).
const MAX_DEPTH: usize = 64;
/// `name` and `name.utf-8`.
const MAX_NAMES: usize = 2;
/// In how many ways a program may show a string.
const WAYS: usize = 5;

/// Reads one torrent after the other. Keeps its buffers, so it is worth keeping; each thread needs one of its own, and
/// all can share a rule set.
pub struct Engine {
    names: Normaliser,
    search: Search,
    /// Names of the torrent so far.
    roots: usize,
    /// The path at hand: the torrent's name, then a directory for each depth. Only the first `depth` count.
    path: Vec<Level>,
    depth: usize,
    /// Also while a string is being read, so that a panic there leaves it so. It stays until the answer is given.
    refused: bool,
    /// Something was read.
    begun: bool,
    unreadable: bool,
    unreadable_torrents: u64,
}

/// The ends of one part of a path, each way it can be read behind each name. Mostly they are all the same.
#[derive(Default)]
struct Level {
    /// No two the same, and only the first `count` count.
    tails: Vec<Tail>,
    count: usize,
    /// Which of them is that of a way behind a name.
    of: [[usize; WAYS]; MAX_NAMES],
}

impl Engine {
    pub fn new(rules: Arc<RuleSet>) -> Engine {
        Engine {
            names: Normaliser::new(),
            search: Search {
                rules,
                work: 0,
                classes: 0,
                hits: Vec::new(),
                sums: Vec::new(),
                news: Vec::new(),
            },
            roots: 0,
            path: Vec::new(),
            depth: 0,
            refused: false,
            begun: false,
            unreadable: false,
            unreadable_torrents: 0,
        }
    }

    /// How many torrents had a name that is not UTF-8 and were refused for it. A number for the whole run, so that it
    /// can be seen what this rule costs (SPEC 4.2); it belongs to no torrent and must not be written beside one.
    pub fn unreadable(&self) -> u64 {
        self.unreadable_torrents
    }

    /// Overwrites all it holds of the names it read.
    fn wipe(&mut self) {
        self.names.wipe();
        let tails = self.path.iter_mut().flat_map(|l| &mut l.tails);
        tails.for_each(Tail::wipe);
        // These would say which rules it was, and where
        wipe(&mut self.search.hits);
        wipe(&mut self.search.sums);
        wipe(&mut self.search.news);
    }

    fn look(&mut self, place: Place, ways: [&[u8]; WAYS]) -> Option<()> {
        // Which way each is the same as. Mostly there is only the first
        let same: [usize; WAYS] =
            std::array::from_fn(|n| (0..n).find(|m| ways[*m] == ways[n]).unwrap_or(n));
        let new = |n: &usize| same[*n] == *n;
        self.search.spend(STRING)?;
        for n in (0..WAYS).filter(new) {
            self.search.spend(ways[n].len() as u64 / 8)?;
            if std::str::from_utf8(ways[n]).is_err() {
                self.unreadable = true;
                return None;
            }
        }
        let depth = match place {
            Place::Other => {
                for n in (0..WAYS).filter(new) {
                    self.text(&Tail::NONE, ways[n])?;
                }
                return Some(());
            }
            Place::Name if self.depth <= 1 && self.roots < MAX_NAMES => 0,
            Place::Component { depth } if self.roots > 0 && depth < MAX_DEPTH => depth + 1,
            _ => return None,
        };
        // Everything it stands in must have been read
        if depth > self.depth {
            return None;
        }
        if self.path.len() == depth {
            self.path.push(Level::default());
        }
        let mut level = mem::take(self.path.get_mut(depth)?);
        let roots = match place {
            Place::Name => {
                self.roots += 1;
                self.roots - 1..self.roots
            }
            _ => 0..self.roots,
        };
        if roots.start == 0 {
            level.count = 0;
        }
        // Behind which tail each way was read, and what tail it gave
        let mut done = [(0, 0, 0); WAYS * MAX_NAMES];
        let mut reads = 0;
        for root in roots {
            for way in 0..WAYS {
                let before = match depth.checked_sub(1) {
                    Some(up) => self.path.get(up)?.of[root][way],
                    None => 0,
                };
                let once = (before, same[way]);
                let known = done[..reads].iter().find(|(b, w, _)| (*b, *w) == once);
                level.of[root][way] = match known {
                    Some((_, _, tail)) => *tail,
                    None => {
                        self.behind(depth, before, ways[way])?;
                        let (tail, work) = level.add(&self.names, self.search.rules.reach());
                        self.search.spend(work)?;
                        done[reads] = (before, same[way], tail);
                        reads += 1;
                        tail
                    }
                };
            }
        }
        self.path[depth] = level;
        self.depth = depth + 1;
        Some(())
    }

    /// Reads a string behind one of the tails of the part before it.
    fn behind(&mut self, depth: usize, tail: usize, text: &[u8]) -> Option<()> {
        match depth.checked_sub(1) {
            None => self.text(&Tail::NONE, text),
            Some(up) => {
                let tail = self.path.get(up)?.tails.get(tail)?;
                Self::search(&mut self.names, &mut self.search, tail, text)
            }
        }
    }

    fn text(&mut self, tail: &Tail, text: &[u8]) -> Option<()> {
        Self::search(&mut self.names, &mut self.search, tail, text)
    }

    fn search(names: &mut Normaliser, search: &mut Search, tail: &Tail, text: &[u8]) -> Option<()> {
        let names = names.read_behind(tail, text);
        search.spend(names.work)?;
        for n in 0..names.forms.len() {
            search.form(&names.forms[..=n])?;
        }
        Some(())
    }
}

impl Filter for Engine {
    fn read(&mut self, place: Place, ways: [&[u8]; WAYS]) {
        self.begun = true;
        if !mem::replace(&mut self.refused, true) {
            // From here on `None` is the one refusal there is
            self.refused = self.look(place, ways).is_none();
        }
    }

    /// The next string begins another torrent.
    fn passes(&mut self) -> bool {
        let passes = self.begun && !self.refused;
        if !passes {
            self.wipe();
        }
        self.unreadable_torrents += u64::from(self.unreadable);
        self.search.work = 0;
        self.search.classes = 0;
        (self.roots, self.depth) = (0, 0);
        (self.refused, self.begun, self.unreadable) = (false, false, false);
        passes
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.wipe();
        #[cfg(test)]
        tests::dropped(self.holds_nothing());
    }
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Engine")
    }
}

impl Level {
    /// Keeps the tail of what was read last. Gives its number, and the steps it took.
    fn add(&mut self, names: &Normaliser, letters: usize) -> (usize, u64) {
        if self.tails.len() == self.count {
            self.tails.push(Tail::NONE);
        }
        let (before, rest) = self.tails.split_at_mut(self.count);
        let work = names.tail(letters, &mut rest[0]);
        let known = before.iter().position(|t| *t == rest[0]);
        let tail = known.unwrap_or_else(|| {
            self.count += 1;
            self.count - 1
        });
        (tail, work)
    }
}

/// Holds the strings of one torrent against the rules. Every function gives `None` for a refusal, whatever it is for.
struct Search {
    rules: Arc<RuleSet>,
    work: u64,
    /// A bit for each class that was found.
    classes: u64,
    hits: Vec<Hit>,
    /// Those of the run at hand, before each of its bytes and after the last.
    sums: Vec<u64>,
    /// The stretches of it that are new.
    news: Vec<(usize, usize)>,
}

/// A window that was found in the token or run at hand.
#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    window: u32,
    start: usize,
    end: usize,
}

impl Search {
    fn spend(&mut self, work: u64) -> Option<()> {
        #[cfg(test)]
        tests::spent();
        self.work = self.work.saturating_add(work);
        (self.work <= BUDGET).then_some(())
    }

    fn then(&mut self, then: Then) -> Option<()> {
        let Then::Class(class) = then else {
            return None;
        };
        self.classes |= 1 << (class & 63);
        (self.classes & self.rules.partners(class) == 0).then_some(())
    }

    /// Looks up all that the last of these forms has and the tail before it had not. What an earlier one has too was
    /// looked up with that.
    fn form(&mut self, forms: &[Form]) -> Option<()> {
        let (form, before) = forms.split_last()?;
        for last in form.before()..form.len() {
            self.ending(form, last)?;
        }
        self.windows_of(form, before)
    }

    fn windows_of(&mut self, form: &Form, before: &[Form]) -> Option<()> {
        let lengths = self.rules.lengths();
        let in_token = lengths.start | lengths.end | lengths.any;
        if in_token | lengths.run == 0 {
            return Some(());
        }
        let run = form.run().as_bytes();
        self.spend(run.len() as u64 + form.len() as u64)?;
        self.sums.clear();
        room(&mut self.sums, run.len() + 1);
        let at = self.sums.as_ptr();
        self.sums.extend(self.rules.sums(run));
        debug_assert!(at == self.sums.as_ptr(), "moved without a wipe");
        if in_token != 0 {
            let mut start = form.joined(0, form.before()).map_or(0, str::len);
            for n in form.before()..form.len() {
                let end = start + form.sequence(n, 1)?.len();
                if form.known(n) == 0 {
                    self.token(run, start, end)?;
                }
                start = end;
            }
        }
        match lengths.run {
            0 => Some(()),
            lengths => self.run(form, before, lengths),
        }
    }

    /// Every token, sequence and joined piece that ends with the token `last`. Each it looks at is counted, and it begins
    /// behind those that an earlier form had: a loop over them would cost without being seen.
    fn ending(&mut self, form: &Form, last: usize) -> Option<()> {
        let singles = form.singles(last);
        // Longer ones are of single characters only
        let most = self.rules.longest_sequence().max(2).max(singles);
        let mut work = LAST;
        for count in form.known(last) + 1..=most.min(last + 1) {
            #[cfg(test)]
            tests::looked();
            let from = last + 1 - count;
            let joined = form.joined(from, count)?;
            // All others hold more
            if joined.len() > self.rules.longest() {
                break;
            }
            work += ASK + joined.len() as u64 / 8;
            self.whole(joined, count == 2, count <= 2 || count <= singles)?;
            if self.rules.has_sequences_of(count) {
                let sequence = form.sequence(from, count)?;
                work += ASK + sequence.len() as u64 / 8;
                self.whole(sequence, false, true)?;
            }
        }
        self.spend(work)
    }

    /// `pair` says that two tokens were joined for it.
    fn whole(&mut self, text: &str, pair: bool, wanted: bool) -> Option<()> {
        if !wanted || !self.rules.may_hold(text.as_bytes()) {
            return Some(());
        }
        self.spend(LOOK_UP)?;
        match self.rules.whole(text.as_bytes()) {
            Some(rule) if !(pair && rule.apart) => self.then(rule.then),
            _ => Some(()),
        }
    }

    /// The windows of the token that lies there in the run, and the chains they make.
    fn token(&mut self, run: &[u8], start: usize, end: usize) -> Option<()> {
        self.hits.clear();
        let lengths = self.rules.lengths();
        let fit = match end - start {
            n @ ..64 => (1 << n) - 1,
            _ => u64::MAX,
        };
        for length in bits((lengths.start | lengths.end | lengths.any) & fit) {
            let last = end - length;
            let bit = 1 << (length - 1);
            if lengths.any & bit != 0 {
                self.windows(run, length, start, last + 1)?;
                continue;
            }
            if lengths.start & bit != 0 {
                self.windows(run, length, start, start + 1)?;
            }
            if lengths.end & bit != 0 && (last > start || lengths.start & bit == 0) {
                self.windows(run, length, last, last + 1)?;
            }
        }
        if self.hits.is_empty() {
            return Some(());
        }
        let mut hits = mem::take(&mut self.hits);
        hits.sort_unstable();
        let found = self.chains(&hits, start, end);
        self.hits = hits;
        found
    }

    /// Looks up the windows of `length` bytes that begin at `from` and up to before `to`.
    fn windows(&mut self, run: &[u8], length: usize, from: usize, to: usize) -> Option<()> {
        self.spend(WINDOWS + WINDOW * to.saturating_sub(from) as u64)?;
        let Search {
            rules, hits, sums, ..
        } = self;
        if from >= to {
            return Some(());
        }
        // Never missing. If one were, its windows would go unread, so that is a refusal too
        let before = sums.get(from..to)?;
        let after = sums.get(from + length..to + length)?;
        let mut looked = 0;
        for n in rules.may_hold_windows(before, after, length) {
            looked += 1;
            let (start, end) = (from + n, from + n + length);
            if let Some(window) = run.get(start..end).and_then(|w| rules.window(w)) {
                push(hits, Hit { window, start, end });
            }
        }
        self.spend(LOOK_UP * looked)
    }

    /// The chains in the token that lies there, given all its windows in order.
    fn chains(&mut self, hits: &[Hit], start: usize, end: usize) -> Option<()> {
        let rules = Arc::clone(&self.rules);
        self.spend(ASK * hits.len() as u64)?;
        for of_one in hits.chunk_by(|a, b| a.window == b.window) {
            for chain in rules.chains(of_one[0].window) {
                self.spend(ASK * 4)?;
                if chain.in_run() {
                    continue;
                }
                let mut seen = 0;
                let lies = lies(
                    chain.steps(),
                    (chain.at_start(), chain.at_end()),
                    hits,
                    (start, end),
                    &mut seen,
                );
                // Many rules may ask for one window that a name repeats without end
                self.spend(seen)?;
                if lies {
                    self.then(chain.then())?;
                }
            }
        }
        Some(())
    }

    /// The windows of the run that reach into the string itself: the others were looked at with the string before.
    fn run(&mut self, form: &Form, before: &[Form], lengths: u64) -> Option<()> {
        let run = form.run().as_bytes();
        let own = form.joined(0, form.before()).map_or(0, str::len);
        if !before.is_empty() {
            self.spend(run.len() as u64)?;
        }
        // Nothing may end this while it is out of the place where it is wiped
        let mut new = mem::take(&mut self.news);
        new.clear();
        match before {
            [] => {
                push(&mut new, (own, run.len()));
            }
            // Mostly the form before is the one most like it, else the first
            [first, rest @ ..] => {
                let last = rest.last().unwrap_or(first);
                let few = news(run, last.run().as_bytes(), &mut new);
                if !rest.is_empty() && few > 1 {
                    let end = new.len();
                    match news(run, first.run().as_bytes(), &mut new) < few {
                        true => new.drain(..end).for_each(drop),
                        false => new.truncate(end),
                    }
                }
            }
        }
        // Back where it is wiped, whatever comes now
        self.news = new;
        self.hits.clear();
        for length in bits(lengths) {
            let Some(end) = (run.len() + 1).checked_sub(length) else {
                break;
            };
            // Up to where the windows of this length were looked at
            let mut done = (own + 1).saturating_sub(length);
            for n in 0..self.news.len() {
                let (from, to) = self.news[n];
                // A stretch without any length still is a place where two sides met
                let from = done.max((from + 1).saturating_sub(length));
                done = from.max(end.min(to));
                self.windows(run, length, from, done)?;
            }
        }
        let rules = Arc::clone(&self.rules);
        for n in 0..self.hits.len() {
            for chain in rules.chains(self.hits[n].window) {
                self.spend(ASK)?;
                if chain.in_run() {
                    self.then(chain.then())?;
                }
            }
        }
        Some(())
    }
}

/// Adds the stretches of `run` that `other` has not at the same place, counted from the start or from the end. So what
/// lies between two stretches is in `other` too. Gives their length together.
fn news(run: &[u8], other: &[u8], into: &mut Vec<(usize, usize)>) -> usize {
    let same = |(a, b): &(&u8, &u8)| a == b;
    if run.len() != other.len() {
        let head = run.iter().zip(other).take_while(same).count();
        let (run, other) = (&run[head..], &other[head..]);
        let tail = run
            .iter()
            .rev()
            .zip(other.iter().rev())
            .take_while(same)
            .count();
        // Where only something is missing, what stood on both sides of it is new together
        push(into, (head, head + run.len() - tail));
        return run.len() - tail;
    }
    let (mut all, begin) = (0, into.len());
    for (at, _) in run
        .iter()
        .zip(other)
        .enumerate()
        .filter(|(_, both)| !same(both))
    {
        all += 1;
        match into[begin..].last_mut() {
            Some((_, end)) if *end == at => *end = at + 1,
            _ => {
                push(into, (at, at + 1));
            }
        }
    }
    all
}

/// The lengths that a mask holds, the shortest first.
fn bits(mut mask: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let n = mask.trailing_zeros();
        mask &= mask.checked_sub(1)?;
        Some(n as usize + 1)
    })
}

/// Whether these windows lie one behind the other in the token from `start` to `last`. The leftmost place for each leaves
/// the most room for the next, and the last one of all must be at the end if it has to be. Adds to `seen` for each place
/// it looked at.
fn lies(
    steps: impl Iterator<Item = u32>,
    (at_start, at_end): (bool, bool),
    hits: &[Hit],
    (start, last): (usize, usize),
    seen: &mut u64,
) -> bool {
    let mut end = start;
    let mut steps = steps.enumerate().peekable();
    while let Some((n, window)) = steps.next() {
        let of_one = &hits[hits.partition_point(|h| h.window < window)..];
        let mut of_one = of_one.iter().take_while(|h| h.window == window);
        let is_last = steps.peek().is_none();
        let found = of_one.find(|h| {
            *seen += 1;
            h.start >= end
                && (n > 0 || !at_start || h.start == start)
                && (!is_last || !at_end || h.end == last)
        });
        match found {
            Some(hit) => end = hit.end,
            None => return false,
        }
    }
    true
}

#[cfg(test)]
pub(crate) mod tests;
