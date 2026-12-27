//! The rule compiler (SPEC 4.3): readable entries in, the unsigned rule-set file out. Nothing that ships calls it. Its
//! shell is the program `sift-rules`, which only the owner of the rules runs.
//!
//! **The input.** Files of lines, each `id`, `source`, `kind` and `pattern` with one tab between them. UTF-8, with or
//! without a byte order mark; a line ends with LF or CRLF. There are no comments, no heading and no empty lines, since a
//! line that is passed over is a rule somebody believes in.
//!
//! * `id` is what every message calls the entry, so it must not say what the pattern says: ASCII letters, digits, `-`,
//!   `_` and `.`, at most [`MAX_ID`], and no two alike in all files together.
//! * `source` says where the entry comes from, for whoever reads the file. It must be there, and is not used.
//! * `kind` is `word`, `phrase` or `glob`. The pattern of a `word` is one word, that of a `phrase` two or more with one
//!   space between them, both without wildcards.
//!
//! **What an entry does.** Each one refuses alone. Which entries are always on and which are for adult content the file
//! does not say, since the engine treats both alike, and none of the kinds can name a partner. So no entry has a class.
//!
//! **A glob** has bitmagnet's syntax, and matches whole words:
//!
//! | | |
//! | --- | --- |
//! | `(` `)` | a group; none within another |
//! | `\|` | between alternatives, in a group or in the whole entry |
//! | `?` | the letter, digit, space or group before it may be missing |
//! | `#` | one digit |
//! | `*` | any number of letters and digits, also none; never a separator |
//! | space | what separates two words |
//! | `\` | the next character stands for itself |
//! | `+` | one or more of the one before: no hash can say this, so it is refused |
//!
//! Everything is expanded but `*`. An alternative without it is a text that is matched whole; one with it is a chain of
//! windows in one word.
//!
//! **The same normaliser as for names.** Each alternative is expanded as it was written and then brought into the plain
//! form, as [`Draft`] does it: letters are small and without accents, a digit is a digit. The other readings a name has
//! are not made of a rule. What would be lost on the way is refused, since the rule would become a wider one: a sign that
//! may be a letter, any separator but the space, and a mark without its letter. So is a letter with two looks, such as
//! the Greek capital that is drawn like an `N`: the plain form takes it for one of the two, and the pattern does not say
//! which was meant.
//!
//! **Exactly, or not at all.** An entry that cannot be said fails the whole build. A [`Fault`] says which one and why. It
//! has no room for text of the file, and nothing here that holds such text can be printed.

use crate::{
    normalise::{Form, Normaliser, is_moved_mark, separates, shown},
    rules::{BadRule, Draft, Ends, RuleSet, Then, Unusable},
};
use std::{collections::BTreeSet, fmt};

/// What one entry may expand to, SPEC 13.
pub const MAX_ALTERNATIVES: u64 = 4_096;
/// What all entries may expand to together, the same ones counted each time: more is only work, since a set has room for
/// half as many.
pub const MAX_ALL_ALTERNATIVES: usize = 240_000;
/// How many entries are named when all of them together are too much.
const MAX_BLAMED: usize = 5;
/// Bytes of a pattern. Times [`MAX_ALTERNATIVES`] it is what one entry can take of memory.
pub const MAX_PATTERN: usize = 1_024;
/// Bytes of an id.
pub const MAX_ID: usize = 32;

/// What the rule-set file says of itself.
pub struct Set {
    /// The salt of its hashes, new for each set.
    pub key: [u8; 32],
    pub version: u64,
    /// The oldest Sift that may use it.
    pub oldest: [u16; 3],
}

/// The finished file and what there is to know about it.
pub struct Compiled {
    /// To be signed.
    pub file: Vec<u8>,
    pub report: Report,
}

/// Ids only.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub entries: usize,
    /// Distinct texts and chains.
    pub rules: usize,
    /// How many ordinary words were taken from the list.
    pub words: usize,
    /// Some text of theirs consists of two ordinary words, so that it is not looked for in two words that stand side by
    /// side. Written apart it is missed.
    pub marked: Vec<String>,
    /// They have a `*`, and windows lie within one word: written apart they are missed as well.
    pub windows: Vec<String>,
    /// Every word in some text of theirs has one or two characters. Many names have those by accident.
    pub short: Vec<String>,
    /// Some alternative of theirs has only digits. Many names have those as well.
    pub digits: Vec<String>,
    /// They are written with letters outside ASCII, and nothing but ASCII is left of some text of theirs: it is the same
    /// rule as if it had been written so.
    pub latin: Vec<String>,
}

/// Why there is no rule set, and where to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub at: At,
    /// Only if it is one: what stands in its place may be anything.
    pub id: Option<String>,
    pub why: Why,
}

/// Files and lines are counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// All of them together.
    Set,
    /// The list of ordinary words.
    Words,
    Line {
        file: usize,
        line: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    NotUtf8,
    /// A file without a line.
    NoEntries,
    /// A list of ordinary words that has something in it, and no word.
    NoWords,
    Columns,
    Control,
    Id,
    SameId,
    NoSource,
    Kind,
    NoPattern,
    LongPattern,
    /// A `word` with a space in it.
    NotOneWord,
    /// A `phrase` without one.
    NotAPhrase,
    Separator,
    /// A letter that is drawn like another one.
    TwoLooks,
    /// A space at the edge or beside another one.
    Spaces,
    /// A mark at the beginning of a word, or after or before a `*`.
    Mark,
    /// Something before `?`, `|` or `)` is missing, or a bracket, or what follows `\`.
    Syntax,
    Nested,
    Repeated,
    Alternatives,
    /// All entries together have more than [`MAX_ALL_ALTERNATIVES`].
    AllAlternatives,
    /// One of the alternatives has no text at all.
    Nothing,
    /// A `*` in an alternative of several words.
    WildcardInPhrase,
    Rule(BadRule),
    /// What was made cannot be read again: a mistake in this program.
    Unusable(Unusable),
}

impl Why {
    /// Which limit on all entries together it is, if it is one.
    fn limit(self) -> Option<usize> {
        match self {
            Why::Rule(why) => why.limit(),
            Why::AllAlternatives => Some(4),
            _ => None,
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Why::NotUtf8 => "this is not UTF-8",
            Why::NoEntries => "there is no entry in it",
            Why::NoWords => "there is something in it and no word",
            Why::Columns => "a line has an id, a source, a kind and a pattern, with one tab between them",
            Why::Control => "it has a control character",
            Why::Id => "an id has 1 to 32 ASCII letters, digits, '-', '_' and '.'",
            Why::SameId => "another entry has this id",
            Why::NoSource => "the source is empty",
            Why::Kind => "the kind is none of word, phrase and glob",
            Why::NoPattern => "the pattern is empty",
            Why::LongPattern => "the pattern is too long",
            Why::NotOneWord => "a word has no space in it; this is a phrase",
            Why::NotAPhrase => "a phrase has a space in it; this is a word",
            Why::Separator => {
                "it has a character that separates words, or that has such a one in it; write a space between \
                 words, and wildcards only in a glob"
            }
            Why::TwoLooks => {
                "it has a letter that is drawn like another one, so that it could be either; write the plain letter"
            }
            Why::Spaces => "a space stands at an edge or beside another space",
            Why::Mark => "a mark that belongs to a letter stands at the start of a word or beside a '*'",
            Why::Syntax => "a bracket, '?', '|' or '\\' stands where it means nothing",
            Why::Nested => "a group stands within a group",
            Why::Repeated => "'+' allows any number of times, which no rule can say",
            Why::Alternatives => "it has more than 4096 alternatives",
            Why::AllAlternatives => "all entries together have more than 240000 alternatives",
            Why::Nothing => "one of its alternatives is empty",
            Why::WildcardInPhrase => "a '*' stands in an alternative of several words",
            Why::Rule(why) => return why.fmt(f),
            Why::Unusable(why) => return write!(f, "a mistake in this program: {why}"),
        })
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.at {
            At::Set => f.write_str("the rules together")?,
            At::Words => f.write_str("the ordinary words")?,
            At::Line { file, line } => write!(f, "file {file}, line {line}")?,
        }
        if let Some(id) = &self.id {
            write!(f, ", id {id}")?;
        }
        write!(f, ": {}", self.why)
    }
}

impl std::error::Error for Fault {}

/// Makes one rule set of all these files, or says everything that is wrong with them.
///
/// `ordinary` is a list of ordinary words, one a line. The engine joins neighbours, so a rule for one word would also
/// refuse two ordinary ones that happen to make it: such texts are marked (SPEC 4.2).
pub fn compile(files: &[&[u8]], ordinary: &[u8], set: &Set) -> Result<Compiled, Vec<Fault>> {
    let mut names = Normaliser::new();
    let whole = |at, why| Fault { at, id: None, why };
    let ordinary = words(ordinary, &mut names).map_err(|why| vec![whole(At::Words, why)])?;
    let mut making = Making {
        names,
        draft: Draft::new(set.key, set.version, set.oldest),
        report: Report {
            words: ordinary.len(),
            ..Report::default()
        },
        ordinary,
        ids: BTreeSet::new(),
        alternatives: 0,
    };
    // What each entry took of the limits on all together
    let mut brought = Vec::new();
    let mut faults = Vec::new();
    'files: for (file, bytes) in (1..).zip(files) {
        let mut lines = 0;
        for (line, bytes) in (1..).zip(lines_of(bytes)) {
            lines = line;
            let (mut id, before) = (None, making.taken());
            let done = making.line(bytes, &mut id);
            let taken = making.taken();
            let took: [usize; 5] = std::array::from_fn(|n| taken[n] - before[n]);
            let at = At::Line { file, line };
            brought.push((at, id.clone(), took));
            let Err(why) = done else {
                continue;
            };
            let Some(limit) = why.limit() else {
                faults.push(Fault { at, id, why });
                continue;
            };
            // Those that took the most of it, and not whichever happened to be the last
            brought.sort_by_key(|(_, _, took)| std::cmp::Reverse(took[limit]));
            brought.retain(|(_, _, took)| took[limit] > 0);
            let named = brought.drain(..).take(MAX_BLAMED);
            faults.extend(named.map(|(at, id, _)| Fault { at, id, why }));
            // Every further entry would say it again, and take memory
            break 'files;
        }
        if lines == 0 {
            faults.push(whole(At::Line { file, line: 1 }, Why::NoEntries));
        }
    }
    if !faults.is_empty() {
        return Err(faults);
    }
    let Making {
        draft, mut report, ..
    } = making;
    let bad = |why| vec![whole(At::Set, why)];
    let file = draft.finish().map_err(|why| bad(Why::Rule(why)))?;
    RuleSet::load(&file, set.oldest).map_err(|why| bad(Why::Unusable(why)))?;
    report.rules = draft.len();
    Ok(Compiled { file, report })
}

/// Without a byte order mark and without the line ends.
fn lines_of(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(|line| match line {
            [line @ .., b'\r', b'\n'] | [line @ .., b'\n'] => line,
            line => line,
        })
}

/// The words of the list as names have them. One that is more than a word there is of no use, and passed over.
fn words(list: &[u8], names: &mut Normaliser) -> Result<BTreeSet<String>, Why> {
    let (mut all, mut lines) = (BTreeSet::new(), 0);
    for line in lines_of(list) {
        lines += 1;
        let line = std::str::from_utf8(line).map_err(|_| Why::NotUtf8)?;
        if let Some(form) = names.plain(line).filter(|f| f.len() == 1) {
            all.insert(form.text().to_owned());
        }
    }
    match all.is_empty() && lines > 0 {
        true => Err(Why::NoWords),
        false => Ok(all),
    }
}

struct Making {
    names: Normaliser,
    draft: Draft,
    report: Report,
    ordinary: BTreeSet<String>,
    ids: BTreeSet<String>,
    alternatives: usize,
}

/// What there is to say of one entry that is no fault.
#[derive(Default)]
struct Seen {
    marked: bool,
    windows: bool,
    short: bool,
    digits: bool,
    latin: bool,
}

impl Seen {
    /// `form` is what became of an alternative, or of a piece of one.
    fn letters(&mut self, written: &str, form: &str) {
        self.latin |= !written.is_ascii() && form.is_ascii();
    }
}

impl Making {
    /// How much there is of what all entries together may have only so much of, as [`Why::limit`] counts it.
    fn taken(&self) -> [usize; 5] {
        let [rules, lengths, partial, stems] = self.draft.taken();
        [rules, lengths, partial, stems, self.alternatives]
    }

    /// Reads one entry. `id` gets its id as soon as it is known to be one.
    fn line(&mut self, line: &[u8], id: &mut Option<String>) -> Result<(), Why> {
        let line = std::str::from_utf8(line).map_err(|_| Why::NotUtf8)?;
        if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Why::Control);
        }
        let columns: Vec<&str> = line.split('\t').collect();
        let &[own, source, kind, pattern] = &columns[..] else {
            return Err(Why::Columns);
        };
        let fine = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
        if !(1..=MAX_ID).contains(&own.len()) || !own.bytes().all(fine) {
            return Err(Why::Id);
        }
        *id = Some(own.to_owned());
        if !self.ids.insert(own.to_owned()) {
            return Err(Why::SameId);
        }
        if source.trim().is_empty() {
            return Err(Why::NoSource);
        }
        let alternatives = match (kind, pattern.len()) {
            ("word" | "phrase" | "glob", 0) => return Err(Why::NoPattern),
            ("word" | "phrase" | "glob", n) if n > MAX_PATTERN => return Err(Why::LongPattern),
            ("word", _) if pattern.contains(' ') => return Err(Why::NotOneWord),
            ("phrase", _) if !pattern.contains(' ') => return Err(Why::NotAPhrase),
            ("word" | "phrase", _) => vec![self.as_it_stands(pattern)?],
            ("glob", _) => self.glob(pattern)?,
            _ => return Err(Why::Kind),
        };
        self.alternatives += alternatives.len();
        if self.alternatives > MAX_ALL_ALTERNATIVES {
            return Err(Why::AllAlternatives);
        }
        let mut seen = Seen::default();
        for alternative in &alternatives {
            self.add(alternative, &mut seen)?;
            self.draft.fits().map_err(Why::Rule)?;
        }
        self.report.entries += 1;
        for (is, ids) in [
            (seen.marked, &mut self.report.marked),
            (seen.windows, &mut self.report.windows),
            (seen.short, &mut self.report.short),
            (seen.digits, &mut self.report.digits),
            (seen.latin, &mut self.report.latin),
        ] {
            if is {
                ids.push(own.to_owned());
            }
        }
        Ok(())
    }

    fn as_it_stands(&mut self, text: &str) -> Result<Vec<Sign>, Why> {
        let sign = |c| match c {
            ' ' => Ok(Sign::Space),
            c => self.letter(c),
        };
        text.chars().map(sign).collect()
    }

    fn glob(&mut self, pattern: &str) -> Result<Vec<Vec<Sign>>, Why> {
        let mut rest = pattern.chars().peekable();
        let rows = self.rows(&mut rest, false)?;
        match count(&rows) {
            ..=MAX_ALTERNATIVES => Ok(expand(&rows)),
            _ => Err(Why::Alternatives),
        }
    }

    /// The alternatives of a group, up to its closing bracket, or those of the whole pattern.
    fn rows(&mut self, rest: &mut Rest, group: bool) -> Result<Vec<Vec<Part>>, Why> {
        let mut rows = vec![Vec::new()];
        loop {
            let next = rest.next();
            let mut part = match next {
                None if group => return Err(Why::Syntax),
                Some(')') if !group => return Err(Why::Syntax),
                None | Some(')' | '|') => {
                    // bitmagnet passes over an alternative that is missing at the end. Nobody writes that on purpose
                    if rows.last().is_none_or(Vec::is_empty) {
                        return Err(Why::Syntax);
                    }
                    if next != Some('|') {
                        return Ok(rows);
                    }
                    rows.push(Vec::new());
                    continue;
                }
                Some('(') if group => return Err(Why::Nested),
                Some('(') => Part::Group(self.rows(rest, true)?),
                Some('?') => return Err(Why::Syntax),
                Some('+') => return Err(Why::Repeated),
                Some('*') => Part::One(Sign::Star),
                Some('#') => Part::Digit,
                Some(' ') => Part::One(Sign::Space),
                Some('\\') => Part::One(self.letter(rest.next().ok_or(Why::Syntax)?)?),
                Some(c) => Part::One(self.letter(c)?),
            };
            // `*?` is nothing in bitmagnet's syntax either
            if !matches!(part, Part::One(Sign::Star)) && rest.next_if_eq(&'?').is_some() {
                part = Part::Maybe(Box::new(part));
            }
            if let Some(row) = rows.last_mut() {
                row.push(part);
            }
        }
    }

    /// A character that stands for itself. Refused is what the plain form would drop, or take for a space or for another
    /// letter.
    fn letter(&mut self, c: char) -> Result<Sign, Why> {
        let mut alone = [0; 4];
        let alone = c.encode_utf8(&mut alone);
        if self.names.plain(alone).is_none() {
            return Err(Why::Rule(BadRule::Signs));
        }
        if separates(c) {
            return Err(Why::Separator);
        }
        match self.names.has_two_looks(alone) {
            true => Err(Why::TwoLooks),
            false => Ok(Sign::Letter(c)),
        }
    }

    /// Adds one alternative to the set.
    fn add(&mut self, alternative: &[Sign], seen: &mut Seen) -> Result<(), Why> {
        if alternative.is_empty() {
            return Err(Why::Nothing);
        }
        let mut words = alternative.split(|s| *s == Sign::Space);
        if words.any(<[_]>::is_empty) {
            return Err(Why::Spaces);
        }
        // A `*` between digits changes nothing
        let letters = self.names.plain(&text(alternative));
        let digits = |f: &Form| !f.is_empty() && f.run().bytes().all(|b| b.is_ascii_digit());
        seen.digits |= letters.is_some_and(digits);
        if !alternative.contains(&Sign::Star) {
            return self.whole(alternative, seen);
        }
        if alternative.contains(&Sign::Space) {
            return Err(Why::WildcardInPhrase);
        }
        let mut texts = Vec::new();
        for piece in alternative.split(|s| *s == Sign::Star) {
            if !piece.is_empty() {
                texts.push(self.piece(piece, seen)?);
            }
        }
        if texts.is_empty() {
            return Err(Why::Rule(BadRule::NoText));
        }
        let ends = Ends {
            start: alternative.first() != Some(&Sign::Star),
            end: alternative.last() != Some(&Sign::Star),
        };
        seen.windows = true;
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        self.draft
            .chain(&texts, ends, Then::Refuse)
            .map_err(Why::Rule)
    }

    fn whole(&mut self, alternative: &[Sign], seen: &mut Seen) -> Result<(), Why> {
        let mut short = true;
        for word in alternative.split(|s| *s == Sign::Space) {
            self.begins(word)?;
            let word = self.names.plain(&text(word));
            short &= word.is_some_and(|f| shown(f.run()) < 3);
        }
        let text = text(alternative);
        let form = self.names.plain(&text).ok_or(Why::Rule(BadRule::Signs))?;
        // Never so for a phrase, since no word of the list holds a space
        let apart = is_two(form.text(), &self.ordinary);
        seen.marked |= apart;
        seen.short |= short;
        seen.letters(&text, form.text());
        self.draft
            .whole(&text, Then::Refuse, apart)
            .map_err(Why::Rule)
    }

    /// Fixed text beside a `*`. What it becomes must not depend on what the `*` stands for.
    fn piece(&mut self, piece: &[Sign], seen: &mut Seen) -> Result<String, Why> {
        self.begins(piece)?;
        let text = text(piece);
        let form = self.names.plain(&text).ok_or(Why::Rule(BadRule::Signs))?;
        seen.letters(&text, form.text());
        // Marks of the same letter are sorted, so another one could come before it
        match form.text().ends_with(is_moved_mark) {
            true => Err(Why::Mark),
            false => Ok(text),
        }
    }

    /// Whether the first character is one that is there without another before it.
    fn begins(&mut self, word: &[Sign]) -> Result<(), Why> {
        let first = text(word.get(..1).unwrap_or(&[]));
        match self.names.plain(&first).is_some_and(|f| f.is_empty()) {
            true => Err(Why::Mark),
            false => Ok(()),
        }
    }
}

type Rest<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// One place of an alternative.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sign {
    Letter(char),
    Space,
    Star,
}

/// One place of a pattern.
enum Part {
    One(Sign),
    Digit,
    Maybe(Box<Part>),
    Group(Vec<Vec<Part>>),
}

/// How many alternatives there will be, the same ones counted each time.
fn count(rows: &[Vec<Part>]) -> u64 {
    fn part(p: &Part) -> u64 {
        match p {
            Part::One(_) => 1,
            Part::Digit => 10,
            Part::Maybe(p) => part(p).saturating_add(1),
            Part::Group(rows) => count(rows),
        }
    }
    let row = |r: &Vec<Part>| r.iter().map(part).fold(1, u64::saturating_mul);
    rows.iter().map(row).fold(0, u64::saturating_add)
}

/// Only once [`count`] has said how many.
fn expand(rows: &[Vec<Part>]) -> Vec<Vec<Sign>> {
    fn part(p: &Part) -> Vec<Vec<Sign>> {
        match p {
            Part::One(sign) => vec![vec![*sign]],
            Part::Digit => ('0'..='9').map(|c| vec![Sign::Letter(c)]).collect(),
            Part::Maybe(p) => {
                let mut all = part(p);
                all.push(Vec::new());
                all
            }
            Part::Group(rows) => expand(rows),
        }
    }
    let row = |r: &Vec<Part>| {
        r.iter().fold(vec![Vec::new()], |all, p| {
            let ends = part(p);
            let with = |a: &Vec<Sign>| -> Vec<Vec<Sign>> {
                ends.iter().map(|e| [&a[..], &e[..]].concat()).collect()
            };
            all.iter().flat_map(with).collect()
        })
    };
    rows.iter().flat_map(row).collect()
}

fn text(signs: &[Sign]) -> String {
    let letter = |s: &Sign| match s {
        Sign::Letter(c) => Some(*c),
        Sign::Space => Some(' '),
        Sign::Star => None,
    };
    signs.iter().filter_map(letter).collect()
}

/// Whether it can be cut in two ordinary words.
fn is_two(text: &str, ordinary: &BTreeSet<String>) -> bool {
    let has = |word: &str| ordinary.contains(word);
    text.char_indices()
        .skip(1)
        .any(|(at, _)| has(&text[..at]) && has(&text[at..]))
}

#[cfg(test)]
mod tests;
