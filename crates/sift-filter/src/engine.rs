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
    rules::{MAX_PARTIAL, RuleSet, Then},
};
use sift_core::info::{Filter, Place};
use std::{fmt, mem, ops::Range, sync::Arc};

/// How much work one torrent may take, counted in steps and not in time, so that every machine says the same of the
/// same torrent. Each loop whose length a stranger chooses is counted where it runs, here and in the normaliser.
///
/// Measured on a Ryzen 7 7800X3D that other builds were using, with about 60 kinds of names of 24 and 255 bytes against
/// four rule sets, the quickest of many runs over a few names: a step took 0.3 to 0.8 ns in the quieter hours and up to
/// 1.2 in the busiest, whatever a name was made of. So the worst of these torrents take 1.3 to 1.5 s there, and up to 2.4 s
/// on the busy machine; up to 2.6 s with a rule set made of the pieces of just these names. Timed whole, on a busy machine and
/// at low priority, a dict of names full of signs took 3 to 4.5 s, and the slowest kind found 5 to 9 s (SPEC 3). That is no
/// bound: this counts steps, and a step has no longest time.
///
/// The largest ordinary torrents, whose names fill all of 4 MiB, take up to 0.85 of it, with sets made to cost them as
/// much as the limits on a set allow: a test counts them. Names of about 40 random hex digits or more can go over with such
/// a set, the worst found from some 7,000 files with 128 digits each. Without those limits there would be a set for
/// which they are too much ([`MAX_PARTIAL`], [`MAX_STEMS`](crate::rules::MAX_STEMS)).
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

/// To ask whether a chain goes on with a window.
const GO_ON: u64 = 3;
/// To look whether a text was looked up before, and one more for every 8 bytes of it.
const SEEN: u64 = 4 * ASK;

/// How many texts of a torrent are remembered as looked up, and how many windows: twice as many as a set may have that a
/// name can hold without being refused, so that nearly all of those are hashed in earnest once in a torrent.
const TEXTS: usize = 2_048;
const FOUND: usize = 2 * MAX_PARTIAL;
/// Bytes of the longest of them.
const SHORT: usize = 31;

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
                texts: Memory::default(),
                found: Memory::default(),
                torrent: 1,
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
        wipe(&mut self.search.texts.0);
        wipe(&mut self.search.found.0);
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
        self.search.torrent += 1;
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
    /// Texts that were looked up. The files of a torrent mostly have the same words, and whatever a word gave the first
    /// time is in `classes`.
    texts: Memory,
    /// Texts that are windows of some rule.
    found: Memory,
    /// Which torrent this is. What was looked up for another one was not for this one.
    torrent: u64,
}

/// What was looked for in a short text, and what was found.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Sought {
    /// Its windows, as those of a token.
    #[default]
    Windows,
    /// All of it.
    Whole,
    /// All of it, made of two tokens.
    Pair,
    /// Itself as a window of a token, which has this number.
    InToken(u32),
    /// The same for one of the run.
    InRun(u32),
    /// Itself as a window of a token, which it is not, though the bitmap has it.
    NotInToken,
    NotInRun,
}

/// A short text of a torrent. The whole of it: a mark alone is not strong enough to pass over a name.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Seen {
    torrent: u64,
    sought: Sought,
    length: u8,
    text: [u8; SHORT],
}

/// Short texts, each at the one place that follows from its mark, where the next one replaces it. Empty at first and after
/// a wipe.
#[derive(Default)]
struct Memory(Vec<Seen>);

impl Memory {
    fn find(&self, mark: u64, torrent: u64, text: &[u8]) -> Option<Sought> {
        let place = mark as usize % self.0.len().max(1);
        let seen = self
            .0
            .get(place)
            .filter(|s| s.torrent == torrent && s.text.get(..usize::from(s.length)) == Some(text));
        Some(seen?.sought)
    }

    /// Does nothing with a longer one.
    fn keep(&mut self, size: usize, mark: u64, torrent: u64, sought: Sought, text: &[u8]) {
        let mut short = [0; SHORT];
        let Some(room_for_it) = short.get_mut(..text.len()) else {
            return;
        };
        room_for_it.copy_from_slice(text);
        if self.0.is_empty() {
            room(&mut self.0, size);
            self.0.resize(size, Seen::default());
        }
        let place = mark as usize % self.0.len();
        if let Some(seen) = self.0.get_mut(place) {
            *seen = Seen {
                torrent,
                sought,
                length: text.len() as u8,
                text: short,
            };
        }
    }
}

/// A window that was found in the token or run at hand.
#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Hit {
    window: u32,
    start: usize,
    end: usize,
}

/// How the windows of a chain lie in a token so far.
#[derive(Clone, Copy)]
struct Lies {
    /// The first is where the token begins.
    at_start: bool,
    /// The last is also where the token ends, there or further to the right.
    at_end: bool,
    /// Where that is.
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
                let token = form.sequence(n, 1)?;
                let end = start + token.len();
                let token = token.as_bytes();
                if form.known(n) == 0 && !self.is_known(Sought::Windows, token)? {
                    self.token(run, start, end)?;
                    self.remember(Sought::Windows, token);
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
        let sought = if pair { Sought::Pair } else { Sought::Whole };
        if self.is_known(sought, text.as_bytes())? {
            return Some(());
        }
        self.spend(LOOK_UP)?;
        match self.rules.whole(text.as_bytes()) {
            Some(rule) if !(pair && rule.apart) => self.then(rule.then)?,
            _ => {}
        }
        self.remember(sought, text.as_bytes());
        Some(())
    }

    /// Whether this was looked up in the same way for this torrent, and it is remembered.
    fn is_known(&mut self, sought: Sought, text: &[u8]) -> Option<bool> {
        self.spend(SEEN + text.len() as u64 / 8)?;
        let mark = self.rules.mark(text);
        Some(self.texts.find(mark, self.torrent, text) == Some(sought))
    }

    /// Remembers that it was. Only for what is through: a text that refuses must never be passed over.
    fn remember(&mut self, sought: Sought, text: &[u8]) {
        let mark = self.rules.mark(text);
        self.texts.keep(TEXTS, mark, self.torrent, sought, text);
    }

    /// The number of the window that this text is, in a token or in the run.
    fn window(&mut self, text: &[u8], in_run: bool) -> Option<Option<u32>> {
        self.spend(SEEN + text.len() as u64 / 8)?;
        // One text can be both, each at a place of its own
        let mark = self.rules.mark(text) ^ u64::from(in_run);
        match (self.found.find(mark, self.torrent, text), in_run) {
            (Some(Sought::InToken(n)), false) | (Some(Sought::InRun(n)), true) => {
                return Some(Some(n));
            }
            _ => {}
        }
        let not = if in_run {
            Sought::NotInRun
        } else {
            Sought::NotInToken
        };
        if self.texts.find(mark, self.torrent, text) == Some(not) {
            return Some(None);
        }
        self.spend(LOOK_UP)?;
        let window = self.rules.window(text, in_run);
        let (memory, size, sought) = match (window, in_run) {
            (Some(n), false) => (&mut self.found, FOUND, Sought::InToken(n)),
            (Some(n), true) => (&mut self.found, FOUND, Sought::InRun(n)),
            // Names that can be read in several ways bring it each time
            (None, _) => (&mut self.texts, TEXTS, not),
        };
        memory.keep(size, mark, self.torrent, sought, text);
        Some(window)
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
                self.windows(run, length, start..last + 1, false)?;
                continue;
            }
            if lengths.start & bit != 0 {
                self.windows(run, length, start..start + 1, false)?;
            }
            if lengths.end & bit != 0 && (last > start || lengths.start & bit == 0) {
                self.windows(run, length, last..last + 1, false)?;
            }
        }
        if self.hits.is_empty() {
            return Some(());
        }
        self.hits.sort_unstable();
        self.chains(start, end)
    }

    /// Looks up the windows of `length` bytes that begin at one of these places.
    fn windows(
        &mut self,
        run: &[u8],
        length: usize,
        from: Range<usize>,
        in_run: bool,
    ) -> Option<()> {
        self.spend(WINDOWS + WINDOW * from.len() as u64)?;
        let rules = Arc::clone(&self.rules);
        let mut at = from.start;
        while at < from.end {
            // Never missing. If one were, its windows would go unread, so that is a refusal too
            let before = self.sums.get(at..from.end)?;
            let after = self.sums.get(at + length..from.end + length)?;
            let worth = |n| rules.may_hold_windows(before, after, n, in_run).next();
            let Some(n) = worth(length) else {
                break;
            };
            let (start, end) = (at + n, at + n + length);
            if let Some(window) = self.window(run.get(start..end)?, in_run)? {
                push(&mut self.hits, Hit { window, start, end });
            }
            at = start + 1;
        }
        Some(())
    }

    /// The chains in the token that lies there. All its windows are in `hits`, in order, and stay there: a panic in here
    /// must find them where they are wiped.
    fn chains(&mut self, start: usize, end: usize) -> Option<()> {
        let rules = Arc::clone(&self.rules);
        self.spend(ASK * self.hits.len() as u64)?;
        let mut next = 0;
        while let Some(&first) = self.hits.get(next) {
            let last = self.of_one_window(next)?;
            next = last + 1;
            let lies = Lies {
                at_start: first.start == start,
                at_end: self.hits.get(last)?.end == end,
                end,
            };
            self.follow(&rules, rules.chains(first.window), 1, first, lies)?;
        }
        Some(())
    }

    /// The last of the hits that have the same window as this one.
    fn of_one_window(&self, first: usize) -> Option<usize> {
        let mut same = self.hits.get(first..)?.windows(2);
        let more = same.position(|h| h[0].window != h[1].window);
        Some(more.map_or(self.hits.len() - 1, |n| first + n))
    }

    /// Goes through `chains`, whose first `done` windows are the same and lie one behind the other in the token, each as
    /// far to the left as it can: that leaves the most room for the next. The last of them is `last`.
    ///
    /// However many chains there are, what this costs follows from what the token has: a set may hold thousands that
    /// begin alike.
    fn follow(
        &mut self,
        rules: &RuleSet,
        chains: Range<usize>,
        done: usize,
        last: Hit,
        lies: Lies,
    ) -> Option<()> {
        self.spend(search_in(chains.len()))?;
        let [longer, ended] = rules.split(chains, done);
        // One for each way to lie in the token
        for chain in rules.all_chains().get(ended)? {
            self.spend(ASK)?;
            // The same window at both ends of a chain with only one is one place, and not two
            let one_place = done == 1 && chain.at_start();
            let at_end = if one_place {
                last.end == lies.end
            } else {
                lies.at_end
            };
            if (lies.at_start || !chain.at_start()) && (at_end || !chain.at_end()) {
                self.then(chain.then())?;
            }
        }
        if longer.is_empty() {
            return Some(());
        }
        self.spend(GO_ON * self.hits.len() as u64)?;
        let mut hits = 0;
        while let Some(&hit) = self.hits.get(hits) {
            // Of those with one window, the first that is behind `last`, and whether the last lies at the end
            let (mut next, mut at_end) = (None, false);
            while let Some(same) = self.hits.get(hits).filter(|h| h.window == hit.window) {
                if next.is_none() && same.start >= last.end {
                    next = Some(*same);
                }
                at_end = same.end == lies.end;
                hits += 1;
            }
            let Some(next) = next else {
                continue;
            };
            if rules.may_go_on(&longer, next.window, lies.at_start, at_end) {
                self.spend(search_in(longer.len()))?;
                let these = rules.go_on(&longer, done, next.window);
                self.follow(rules, these, done + 1, next, Lies { at_end, ..lies })?;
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
        let new = &mut self.news;
        new.clear();
        match before {
            [] => {
                push(new, (own, run.len()));
            }
            // Mostly the form before is the one most like it, else the first
            [first, rest @ ..] => {
                let last = rest.last().unwrap_or(first);
                let few = news(run, last.run().as_bytes(), new);
                if !rest.is_empty() && few > 1 {
                    let end = new.len();
                    match news(run, first.run().as_bytes(), new) < few {
                        true => new.drain(..end).for_each(drop),
                        false => new.truncate(end),
                    }
                }
            }
        }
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
                self.windows(run, length, from..done, true)?;
            }
        }
        let rules = Arc::clone(&self.rules);
        for n in 0..self.hits.len() {
            let chains = rules.chains(self.hits[n].window);
            for chain in rules.all_chains().get(chains)? {
                self.spend(ASK)?;
                self.then(chain.then())?;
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

/// What it costs to search in so many.
fn search_in(count: usize) -> u64 {
    ASK + 4 * u64::from(usize::BITS - count.leading_zeros())
}

#[cfg(test)]
pub(crate) mod tests;
