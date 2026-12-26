//! The normaliser (SPEC 4.2, stage 1): brings a name into the forms that rules are compared with, so that a word
//! written with look-alikes, digits, invisible characters or stray separators is still that word.
//!
//! The crawler, the search and the rule compiler all call [`Normaliser::read`], and every fact about characters comes
//! from one generated table, never from the standard library or another crate. So they cannot disagree, and a compiler
//! update cannot change what a rule means. [`VERSION`] goes into the rule-set file.
//!
//! **The forms.** A digit may be a number or a disguised letter, and nothing in a name says which. So [`read`] gives
//! several forms, each of them the whole name read in one way:
//!
//! * The first is plain: digits are digits, and `$`, `@` and other signs separate words. **A rule's own text is always
//!   brought into this form**, and no other.
//! * The others follow only when they differ from it. They take digits and signs for the letters they resemble: only
//!   those inside a word (its numbers at either end stay), all those in a word that holds a letter, or all. Each comes
//!   with `1`, `!` and `|` as an `i` and as an `l`.
//!
//! A rule matches a name when it matches any one of its forms. There are never more than [`MAX_FORMS`].
//!
//! **The alphabet.** A form's text holds the characters for which [`is_letter`] is true, and single spaces between its
//! tokens. The 36 of [`ASCII`] are the only ASCII ones, and whatever looks like one of them has become it. The others
//! are letters and vowel signs of other scripts that resemble none, about 140,000, so a wildcard for "any character"
//! can be written out over the 36 only. Text is counted in characters, not bytes.
//!
//! **Tokens.** A token is a run of letters and digits. In scripts written without spaces between words (Chinese,
//! Japanese, Thai, Lao, Khmer, Burmese and a few more) nothing says where a word ends, so each letter, with its vowel
//! signs, is a token of its own, and a word is a sequence of adjacent tokens.
//!
//! **What it does not undo**, on purpose or for want of a way: two letters drawn as one (`rn` for `m`), a word
//! turned upside down, letters doubled or left out, a capital `I` for an `l` at the start of a word or among
//! capitals, both readings of `1` inside one word, hiragana for katakana, and traditional for simplified Chinese.
//!
//! [`read`]: Normaliser::read

mod table;

use std::{fmt, hint::black_box, mem};
use table::{BLOCKS, SPELLING, STAGE, STRINGS};

pub use table::UNICODE;

/// Goes up with every change of what any input becomes, a new table included. A rule set is compiled for one version
/// and useless with another. A test holds a digest of the results, so this cannot be forgotten.
pub const VERSION: u32 = 1;

/// The digits and letters that are the same in every form, and what a wildcard stands for.
pub const ASCII: &str = "0123456789abcdefghijklmnopqrstuvwxyz";

/// The plain form, and three ways to take digits for letters with two readings of `1`.
pub const MAX_FORMS: usize = 7;

/// Room kept from the start in each buffer. A name of the longest length allowed (1,024 bytes, SPEC 13) fits whatever
/// it holds, so its text is never moved, and [`Normaliser::wipe`] reaches every copy.
const ROOM: usize = 16 * 1024;

/// Whether `c` can stand in a form. The space between tokens is no letter.
pub fn is_letter(c: char) -> bool {
    matches!(Kind::of(c), Kind::Letter | Kind::Alone | Kind::Mark(_))
}

/// What the table says of a character.
#[derive(Clone, Copy)]
enum Kind {
    Separator,
    /// Nothing is left of it, and it separates nothing either: invisible characters, accents.
    Gone,
    Letter,
    /// A letter that is a token of its own.
    Alone,
    /// A Hangul syllable: two or three letters in one character.
    Syllable,
    /// A vowel sign or the like, with its canonical combining class.
    Mark(u8),
    /// Something else, one or more characters: letters, spaces for separators, and signs. A sign is `!`, or the capital
    /// of the letter it resembles, which no letter of a form can be.
    Text(&'static str),
}

impl Kind {
    fn of(c: char) -> Kind {
        let c = c as usize;
        match BLOCKS[STAGE[c >> 7] as usize][c & 127] {
            0 => Kind::Separator,
            1 => Kind::Gone,
            2 => Kind::Letter,
            3 => Kind::Alone,
            4 => Kind::Syllable,
            v @ 256..512 => Kind::Mark((v - 256) as u8),
            v => Kind::Text(STRINGS[v as usize - 512]),
        }
    }
}

/// The script a letter or mark spells in, for the scripts whose vowels are marks.
fn spelling(c: char) -> Option<u8> {
    let c = c as u32;
    let at = SPELLING.partition_point(|(_, last, _)| *last < c);
    let (first, _, script) = SPELLING.get(at)?;
    (*first <= c).then_some(*script)
}

/// The letters of a Hangul syllable, by the arithmetic of the Unicode standard (3.12).
fn syllable(c: char) -> [Option<char>; 3] {
    let n = (c as u32).wrapping_sub(0xAC00);
    let last = (!n.is_multiple_of(28)).then_some(0x11A7 + n % 28);
    [Some(0x1100 + n / 588), Some(0x1161 + n % 588 / 28), last].map(|c| c.and_then(char::from_u32))
}

/// One way to read a name: its tokens, and all of them run together.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Form {
    text: String,
    run: String,
    /// Where each token ends in `text`.
    ends: Vec<usize>,
}

impl Form {
    /// The tokens with one space between them.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The tokens with nothing between them.
    pub fn run(&self) -> &str {
        &self.run
    }

    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        (0..self.ends.len()).filter_map(|n| self.sequence(n, 1))
    }

    /// How many tokens there are.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// `count` adjacent tokens from the token `first` on, with one space between them: a piece of [`Form::text`], ready
    /// to be hashed. The space keeps "ab c" and "a bc" apart. `None` when there are not that many, or for none at all.
    pub fn sequence(&self, first: usize, count: usize) -> Option<&str> {
        let last = first.checked_add(count.checked_sub(1)?)?;
        let end = *self.ends.get(last)?;
        let start = first
            .checked_sub(1)
            .map_or(0, |before| self.ends[before] + 1);
        Some(&self.text[start..end])
    }

    fn clear(&mut self) {
        self.text.clear();
        self.run.clear();
        self.ends.clear();
    }

    /// Reads the tokens of [`Spelt`] in one way.
    fn fill(&mut self, spelt: &str, reading: Reading) {
        self.clear();
        for word in spelt.split(' ') {
            // At the end of a word these are what they look like
            let word = word.trim_end_matches(['!', 'L']);
            let digits = Digits::of(word, reading);
            let mut fresh = true;
            for (at, c) in word.char_indices() {
                let Some(c) = reading.letter(c, digits.are_letters(at)) else {
                    fresh = true;
                    continue;
                };
                if mem::take(&mut fresh) && !self.text.is_empty() {
                    self.ends.push(self.text.len());
                    self.text.push(' ');
                }
                self.text.push(c);
                self.run.push(c);
            }
        }
        if !self.text.is_empty() {
            self.ends.push(self.text.len());
        }
    }
}

impl fmt::Debug for Form {
    /// Never what it holds: this is a stranger's text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} tokens, {} bytes", self.len(), self.text.len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Plain,
    /// Digits and signs are letters, and what may be an `i` or an `l` is `one`.
    Disguised {
        which: Which,
        one: char,
    },
}

/// Which digits are letters.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    /// Those with something else on both sides. "z0rb3" is "zorb3".
    Inner,
    /// Those of a word that holds anything else. "z0rb3 20" is "zorbe 20".
    InWords,
    All,
}

impl Reading {
    const ALL: [Reading; MAX_FORMS] = {
        const fn read(which: Which, one: char) -> Reading {
            Reading::Disguised { which, one }
        }
        [
            Reading::Plain,
            read(Which::Inner, 'i'),
            read(Which::Inner, 'l'),
            read(Which::InWords, 'i'),
            read(Which::InWords, 'l'),
            read(Which::All, 'i'),
            read(Which::All, 'l'),
        ]
    };

    /// What `c` is in this reading, or `None` for a separator.
    fn letter(self, c: char, digit_is_letter: bool) -> Option<char> {
        let one = match self {
            Reading::Disguised { one, .. } => one,
            Reading::Plain => {
                return match c {
                    AMBIGUOUS => Some('i'),
                    '!' | 'A'..='Z' => None,
                    _ => Some(c),
                };
            }
        };
        Some(match c {
            AMBIGUOUS | '!' | 'L' => one,
            'A'..='Z' => c.to_ascii_lowercase(),
            '0'..='9' if digit_is_letter => match c {
                '0' => 'o',
                '1' => one,
                '2' => 'z',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                '8' => 'b',
                _ => 'g',
            },
            _ => c,
        })
    }
}

/// The part of a word whose digits are letters.
struct Digits {
    from: usize,
    to: usize,
}

impl Digits {
    fn of(word: &str, reading: Reading) -> Digits {
        let digit = |c: char| c.is_ascii_digit();
        let (from, to) = match reading {
            Reading::Plain => (0, 0),
            Reading::Disguised { which, .. } => match which {
                Which::Inner => (
                    word.len() - word.trim_start_matches(digit).len(),
                    word.trim_end_matches(digit).len(),
                ),
                Which::InWords if word.chars().all(digit) => (0, 0),
                Which::InWords | Which::All => (0, word.len()),
            },
        };
        Digits { from, to }
    }

    fn are_letters(&self, at: usize) -> bool {
        (self.from..self.to).contains(&at)
    }
}

/// Stands in [`Spelt`] for a capital `I` behind a small letter, where a name has no reason for one: it is an `i` or an
/// `l`. The table never gives it for a sign.
const AMBIGUOUS: char = 'I';

/// The first pass: every character replaced by what the table says, words separated by one space, digits and signs
/// still open.
#[derive(Default)]
struct Spelt {
    out: String,
    /// The next letter begins a word.
    apart: bool,
    /// So does it when the last one stands alone, but a mark still belongs to that one.
    alone: bool,
    /// The script of the last letter, as [`spelling`] gives it.
    script: Option<u8>,
    /// The last character read was a small ASCII letter.
    small: bool,
    /// Something in it can be read in more than one way.
    open: bool,
}

impl Spelt {
    fn read(&mut self, raw: &[u8]) {
        self.out.clear();
        *self = Spelt {
            out: mem::take(&mut self.out),
            ..Spelt::default()
        };
        for chunk in raw.utf8_chunks() {
            chunk.valid().chars().for_each(|c| self.char(c));
            if !chunk.invalid().is_empty() {
                self.small = false;
                self.apart = true;
            }
        }
    }

    fn char(&mut self, c: char) {
        let kind = Kind::of(c);
        if let Kind::Gone = kind {
            return;
        }
        let after_small = mem::replace(&mut self.small, c.is_ascii_lowercase());
        match kind {
            _ if c == 'I' && after_small => self.letter(AMBIGUOUS, false),
            Kind::Text(text) => text.chars().for_each(|c| match Kind::of(c) {
                _ if c == '!' || c.is_ascii_uppercase() => self.letter(c, false),
                kind => self.put(c, kind),
            }),
            Kind::Syllable => syllable(c).into_iter().flatten().for_each(|c| self.char(c)),
            kind => self.put(c, kind),
        }
    }

    fn put(&mut self, c: char, kind: Kind) {
        match kind {
            Kind::Letter => self.letter(c, false),
            Kind::Alone => self.letter(c, true),
            Kind::Mark(class) => self.mark(c, class),
            // The table is closed (a test says so), so the last three do not come here
            Kind::Separator | Kind::Gone | Kind::Syllable | Kind::Text(_) => self.apart = true,
        }
    }

    fn letter(&mut self, c: char, alone: bool) {
        let apart = mem::take(&mut self.apart) || self.alone || alone;
        if apart && !self.out.is_empty() {
            self.out.push(' ');
        }
        self.out.push(c);
        self.alone = alone;
        self.script = spelling(c);
        self.open |= c == '!' || c.is_ascii_uppercase() || c.is_ascii_digit();
    }

    /// Keeps a mark only on a letter of its own script: anywhere else it spells nothing and only hides a word.
    fn mark(&mut self, c: char, class: u8) {
        if self.apart || self.script != spelling(c) {
            return;
        }
        let mut at = self.out.len();
        if class > 0 {
            // Marks of these classes may come in any order and still look the same. Sorted, and each only once, they
            // are equal; and since a script has few of them, this loop is short whatever the input is.
            for (n, before) in self.out.char_indices().rev() {
                match Kind::of(before) {
                    Kind::Mark(k) if (k, before) == (class, c) => return,
                    Kind::Mark(k) if (k, before) > (class, c) => at = n,
                    _ => break,
                }
            }
        }
        self.out.insert(at, c);
    }
}

/// Reads names one after the other into the same buffers: a torrent may have 100,000 of them.
///
/// The cost is linear in the input. Nothing limits the length here: that is the parser's part (SPEC 13).
pub struct Normaliser {
    spelt: Spelt,
    forms: [Form; MAX_FORMS],
}

impl Default for Normaliser {
    fn default() -> Self {
        Self::new()
    }
}

impl Normaliser {
    pub fn new() -> Self {
        let room = || String::with_capacity(ROOM);
        Normaliser {
            spelt: Spelt {
                out: room(),
                ..Spelt::default()
            },
            forms: std::array::from_fn(|_| Form {
                text: room(),
                run: room(),
                ends: Vec::new(),
            }),
        }
    }

    /// The forms of one string, plain first and no two the same. Bytes that are not UTF-8 separate words.
    pub fn read(&mut self, raw: &[u8]) -> &[Form] {
        self.spelt.read(raw);
        let readings = if self.spelt.open { MAX_FORMS } else { 1 };
        let mut used = 0;
        for reading in &Reading::ALL[..readings] {
            let (before, rest) = self.forms.split_at_mut(used);
            rest[0].fill(&self.spelt.out, *reading);
            if !before.iter().any(|f| f.text == rest[0].text) {
                used += 1;
            }
        }
        &self.forms[..used]
    }

    /// Overwrites everything it still holds of the names it read. Called for a refused torrent (SPEC 4.1).
    pub fn wipe(&mut self) {
        wipe(&mut self.spelt.out);
        for form in &mut self.forms {
            wipe(&mut form.text);
            wipe(&mut form.run);
            form.ends.clear();
        }
    }
}

impl Drop for Normaliser {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for Normaliser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Normaliser")
    }
}

/// Empties a string, zeroes its whole buffer and keeps its room.
fn wipe(s: &mut String) {
    let mut bytes = zeroed(mem::take(s).into_bytes());
    bytes.clear();
    *s = String::from_utf8(bytes).unwrap_or_default();
}

/// The same buffer filled with zeros to the end of its room, where text longer than the last may have been.
fn zeroed(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.clear();
    bytes.resize(bytes.capacity(), 0);
    // Or the compiler may see that nobody reads the zeros
    black_box(bytes)
}

#[cfg(test)]
mod tests;
