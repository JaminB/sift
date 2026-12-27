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
//! * The others follow only when they differ from those before. Digits in them are letters: those inside a word (its
//!   numbers at either end stay), all but a number at its start, all of a word that holds a letter, or simply all.
//!   Signs separate, or are the letters they resemble; circles may separate where other signs are letters. What has two
//!   looks is read in both: `1`, `!`, `|` and a capital `I` behind a small letter as an `i` and as an `l`, and a Greek
//!   capital that looks like another letter than its small form (`Ν`, `Η`, `Υ`) as either.
//!
//! A rule matches a name when it matches any one of its forms. Release names with numbers mostly have 4 to 9;
//! [`MAX_FORMS`] is the most there can be. Most tokens are the same in all of them: [`Form::known`] says what
//! needs no second look.
//!
//! **The alphabet.** A form's text holds the characters for which [`is_letter`] is true, and single spaces between its
//! tokens. The 36 of [`ASCII`] are the only ASCII ones, and whatever looks like one of them has become it. The others
//! are letters and vowel signs of other scripts that resemble none, about 140,000. Text is counted in characters, not
//! bytes.
//!
//! **Tokens.** A token is a run of letters and digits. In scripts written without spaces between words (Chinese,
//! Japanese, Thai, Lao, Khmer, Burmese and a few more) nothing says where a word ends, so each letter, with its vowel
//! signs, is a token of its own, and a word is a sequence of adjacent tokens. A word that was pulled apart is in no
//! token: [`Form::joined`] gives adjacent tokens as one, and SPEC 4.2 says which are to be looked up so.
//!
//! **Bytes.** Percent escapes and numeric character references are undone first, and a name that had any is also read
//! as it was written. A name that is no UTF-8 is read as if
//! its bad bytes were separators, and again as Windows-1252 (Latin-1) and as Windows-1251 (Cyrillic). In any other old
//! encoding (GBK, Big5, Shift-JIS, EUC-KR) its words are lost, so [`Names::utf8`] says that this may have happened.
//!
//! **What it does not undo**, on purpose or for want of a way:
//!
//! * two letters drawn as one (`rn` for `m`, `vv` for `w`), one written as two (`ß` is `ss`, never `b`), and letters
//!   doubled, left out or replaced (`qu*kkel`);
//! * a word turned upside down or written backwards;
//! * look-alikes that Unicode does not list: `+` and `†` for `t`, `п` for `n`, `Я` for `r`, `Λ` for `a`;
//! * a capital `I` for an `l` at the start of a word or among capitals;
//! * both looks of `1` within one form, in a word or in neighbouring words of a sequence; nor may
//!   `1` be the one and a capital `I` in the same name the other;
//! * `6` for `b` and `9` for `q`: both are read as `g`, and other readings for them would double the forms of every
//!   name with a `x264` in it;
//! * bytes escaped one by one that are not UTF-8 (`%F6`), named references (`&ouml;`), escaped references
//!   (`&amp;#111;`) and those written with full-width signs;
//! * a circle as an `o` in a word where another sign separates (`zorb|qu○kkel`), and the Cyrillic `Є` for a `c`;
//! * letters used as digits (`1O` for `10`), and a digit used as a letter before a number that is meant (`5cora2`);
//! * a number glued to a word (`quokkel20` is one token): that takes a window;
//! * hiragana for katakana, and traditional for simplified Chinese.
//!
//! [`read`]: Normaliser::read

mod table;

use std::{fmt, hint::black_box, mem};
use table::{BLOCKS, LOOKS, SPELLING, STAGE, STRINGS};

pub use table::UNICODE;

/// Goes up with every change of what any input becomes, a new table included. A rule set is compiled for one version
/// and useless with another. A test holds a digest of the results, so this cannot be forgotten.
pub const VERSION: u32 = 1;

/// The ASCII characters a form can hold: they are what they are in the plain form.
pub const ASCII: &str = "0123456789abcdefghijklmnopqrstuvwxyz";

/// The plain form and 48 others; and for a name with escapes that is no UTF-8, 25 as it was written and 25 in each of
/// two encodings. A name with neither has only the first 49, and that takes a circle, a sign, `1`, a Greek or
/// accented capital `I` behind a small letter and a letter with two looks all in one.
pub const MAX_FORMS: usize = 124;

/// With how many forms each one is compared: the first of its [`Source`], which are the ones nearest to the name.
const COMPARED: usize = 16;

/// Room kept from the start in each buffer for text. A name of the longest length allowed (1,024 bytes, SPEC 13) fits
/// whatever it holds, so its text is not moved. Where more is needed, behind a long [`Tail`] or in a buffer that began
/// without room, [`room`] wipes the old buffer. So [`Normaliser::wipe`] and [`Tail::wipe`] reach every copy there is.
const ROOM: usize = 16 * 1024;

/// Whether `c` can stand in a form. The space between tokens is no letter.
pub fn is_letter(c: char) -> bool {
    matches!(Kind::of(c), Kind::Letter | Kind::Alone | Kind::Mark(_))
}

/// Whether marks of the same letter that come before or after `c` change places with it.
pub(crate) fn is_moved_mark(c: char) -> bool {
    matches!(Kind::of(c), Kind::Mark(1..))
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
    /// Something else, one or more characters: letters, spaces for separators, and characters still open, which no
    /// letter of a form can be (see [`is_open`]).
    Text(&'static str),
}

/// Set in the table for a small letter.
const SMALL: u16 = 0x8000;

fn value(c: char) -> u16 {
    let c = c as usize;
    BLOCKS[STAGE[c >> 7] as usize][c & 127]
}

impl Kind {
    fn of(c: char) -> Kind {
        match value(c) & !SMALL {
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

/// The capital of the letter a sign resembles, `!` or an [`ornament`]. A capital `I` is no sign.
fn is_sign(c: char) -> bool {
    c == '!' || ornament(c).is_some() || (c.is_ascii_uppercase() && c != AMBIGUOUS)
}

/// The two looks of a letter, for the private characters by which the table names them.
fn looks(c: char) -> Option<(char, char)> {
    let n = (c as usize).checked_sub(0xE000)?;
    LOOKS.get(n).copied()
}

/// Whether what `c` is depends on the reading.
fn is_open(c: char) -> bool {
    matches!(c, AMBIGUOUS | ALIKE) || is_sign(c) || c.is_ascii_digit() || looks(c).is_some()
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

/// One token of a form.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Token {
    /// Where it ends in `text`.
    end: usize,
    /// Where it began in [`Spelt`].
    from: usize,
    length: usize,
    /// Its first eight bytes.
    head: u64,
    /// How many tokens that end with this one an earlier form has too, side by side there as well.
    known: usize,
    /// How many tokens of one character end with this one.
    singles: usize,
}

/// What became of a word that can be read in several ways: its tokens, from the first to before `end`.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Part {
    first: usize,
    end: usize,
    /// How many tokens before `end` an earlier form has too, with nothing else there between them and what comes next.
    known: usize,
}

/// One way to read a name: its tokens, and all of them run together.
#[derive(Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
pub struct Form {
    text: String,
    run: String,
    tokens: Vec<Token>,
    /// One for each word that is not the same in every reading. Between them all forms of one [`Source`] are alike.
    parts: Vec<Part>,
    /// How many tokens stand before the name itself.
    before: usize,
}

impl Form {
    fn roomy() -> Form {
        Form {
            text: String::with_capacity(ROOM),
            run: String::with_capacity(ROOM),
            tokens: Vec::new(),
            parts: Vec::new(),
            before: 0,
        }
    }

    /// The tokens with one space between them.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The tokens with nothing between them.
    pub fn run(&self) -> &str {
        &self.run
    }

    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        (0..self.len()).filter_map(|n| self.sequence(n, 1))
    }

    /// How many tokens there are.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// How many of the tokens are the [`Tail`] that the name was read behind. The name's own are the rest.
    pub fn before(&self) -> usize {
        self.before
    }

    /// How many tokens that end with the token `last` an earlier form has too, from the same places in the name and side
    /// by side there as well. Whatever is made of so many or fewer was then looked up with that form.
    pub fn known(&self, last: usize) -> usize {
        self.tokens.get(last).map_or(0, |t| t.known)
    }

    /// How many tokens of one character each end with the token `last`.
    pub fn singles(&self, last: usize) -> usize {
        self.tokens.get(last).map_or(0, |t| t.singles)
    }

    /// `count` adjacent tokens from the token `first` on, with one space between them: a piece of [`Form::text`], ready
    /// to be hashed. The space keeps "ab c" and "a bc" apart. `None` when there are not that many, or for none at all.
    pub fn sequence(&self, first: usize, count: usize) -> Option<&str> {
        let (start, end) = self.span(first, count)?;
        Some(&self.text[start..end])
    }

    /// The same tokens as one, a piece of [`Form::run`]: what a word was before someone spaced it out.
    pub fn joined(&self, first: usize, count: usize) -> Option<&str> {
        let (start, end) = self.span(first, count)?;
        // `text` has one space more for each token before
        Some(&self.run[start - first..end - (first + count - 1)])
    }

    /// Where these tokens lie in `text`.
    fn span(&self, first: usize, count: usize) -> Option<(usize, usize)> {
        let last = first.checked_add(count.checked_sub(1)?)?;
        let end = self.tokens.get(last)?.end;
        let start = first
            .checked_sub(1)
            .map_or(0, |before| self.tokens[before].end + 1);
        Some((start, end))
    }

    /// Reads the words of [`Spelt`] in one way. `own` is where those of the name itself begin.
    fn fill(&mut self, spelt: &Spelling, reading: Reading, own: usize) -> u64 {
        self.text.clear();
        self.run.clear();
        self.tokens.clear();
        self.parts.clear();
        self.before = 0;
        // No reading makes a text longer
        room_for_text(&mut self.text, spelt.out.len());
        room_for_text(&mut self.run, spelt.out.len());
        room(&mut self.tokens, spelt.words.len());
        let mut work = 40;
        for (n, word) in spelt.words.iter().enumerate() {
            if n == own {
                self.before = self.tokens.len();
            }
            let text = spelt.word(n);
            let each = if word.open == Open::default() { 1 } else { 8 };
            work += 10 + each * text.len() as u64;
            let first = self.tokens.len();
            if !(word.open.sign || word.open.ornament) {
                self.word(text, word.start, word.open, reading);
            } else {
                for part in text.split(|c| reading.signs.separate(c)) {
                    let from = word.start + (part.as_ptr() as usize - text.as_ptr() as usize);
                    // At the end of a word these are what they look like
                    let part = part.trim_end_matches(['!', 'L']);
                    if !part.is_empty() {
                        self.word(part, from, word.open, reading);
                    }
                }
            }
            if word.open != Open::default() {
                let end = self.tokens.len();
                push(
                    &mut self.parts,
                    Part {
                        first,
                        end,
                        known: 0,
                    },
                );
            }
        }
        if own >= spelt.words.len() {
            self.before = self.tokens.len();
        }
        debug_assert!(self.text.len() <= spelt.out.len());
        work
    }

    fn word(&mut self, word: &str, from: usize, open: Open, reading: Reading) {
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        let start = self.text.len();
        // Most words can be read in one way only
        if open == Open::default() {
            self.text.push_str(word);
            self.run.push_str(word);
        } else {
            let letters = reading.digits.letters(word);
            let mut short = [0; 32];
            match short.get_mut(..word.len()).filter(|_| word.is_ascii()) {
                // Most words that are left. The same as below, and a test compares the two
                Some(short) => {
                    let (digits, all) = reading.ascii();
                    for (at, b) in word.bytes().enumerate() {
                        let table = if letters.contains(&at) { digits } else { all };
                        short[at] = table[usize::from(b & 127)];
                    }
                    if short.len() > 4 {
                        let read = std::str::from_utf8(short).unwrap_or("");
                        self.text.push_str(read);
                        self.run.push_str(read);
                    } else {
                        // Cheaper than two calls to copy so little
                        for b in short {
                            self.text.push(char::from(*b));
                            self.run.push(char::from(*b));
                        }
                    }
                }
                None => {
                    for (at, c) in word.char_indices() {
                        let c = reading.letter(c, letters.contains(&at));
                        self.text.push(c);
                        self.run.push(c);
                    }
                }
            }
        }
        let token = &self.text[start..];
        let singles = match token.len() <= 4 && token.chars().nth(1).is_none() {
            true => 1 + self.tokens.last().map_or(0, |t| t.singles),
            false => 0,
        };
        let head = head(token.as_bytes());
        push(
            &mut self.tokens,
            Token {
                end: self.text.len(),
                from,
                length: self.text.len() - start,
                head,
                known: 0,
                singles,
            },
        );
    }

    /// Counts for the tokens of each [`Part`] how many up to them `other` has too, a form of the same [`Source`]. Gives
    /// the steps it took. The words between the parts are the same in both, and [`spread`](Self::spread) counts those.
    fn compare(&mut self, other: &Form) -> u64 {
        let mut steps = 0;
        // How many before the part at hand are the same, up to it in both
        let (mut row, mut end) = (0, 0);
        for (own, others) in self.parts.iter_mut().zip(&other.parts) {
            row += own.first - end;
            end = own.end;
            // The next one that would go on with the row
            let mut next = others.first;
            let mut theirs = others.first;
            for token in own.first..own.end {
                let from = self.tokens[token].from;
                while theirs < others.end && other.tokens[theirs].from < from {
                    theirs += 1;
                }
                let same = theirs < others.end && self.tokens[token].is(other, theirs, &self.text);
                row = match (same, theirs == next) {
                    (true, true) => row + 1,
                    (true, false) => 1,
                    (false, _) => 0,
                };
                if same {
                    theirs += 1;
                    next = theirs;
                }
                let known = &mut self.tokens[token].known;
                *known = row.max(*known);
            }
            if next != others.end {
                row = 0;
            }
            own.known = row.max(own.known);
            steps += 1 + (own.end - own.first + others.end - others.first) as u64;
        }
        steps
    }

    /// Counts for the words between the parts, after all that was compared. Whatever they are, they go on with the longest
    /// row before them.
    fn spread(&mut self) {
        let (mut from, mut known) = (0, 0);
        let end = Part {
            first: self.tokens.len(),
            ..Part::default()
        };
        for part in self.parts.iter().chain([&end]) {
            for token in &mut self.tokens[from..part.first] {
                known += 1;
                token.known = known;
            }
            (from, known) = (part.end, part.known);
        }
    }
}

impl Token {
    /// Whether it is this one of another form: at the same place in the name, and the same text. `text` is that of its own
    /// form.
    fn is(&self, other: &Form, n: usize, text: &str) -> bool {
        let theirs = &other.tokens[n];
        (self.from, self.head, self.length) == (theirs.from, theirs.head, theirs.length)
            // Only a long one needs a look at the text
            && (self.length <= 8
                || text.as_bytes()[self.end - self.length..self.end]
                    == other.text.as_bytes()[theirs.end - self.length..theirs.end])
    }
}

impl fmt::Debug for Form {
    /// Never what it holds: this is a stranger's text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} tokens, {} bytes", self.len(), self.text.len())
    }
}

/// The first eight bytes, with zeros behind when there are fewer. No text has a zero.
fn head(text: &[u8]) -> u64 {
    match text.first_chunk::<8>() {
        Some(eight) => u64::from_le_bytes(*eight),
        None => text.iter().rev().fold(0, |all, b| all << 8 | u64::from(*b)),
    }
}

type Ascii = [u8; 128];

/// How the open characters are read.
#[derive(Clone, Copy)]
struct Reading {
    digits: Digits,
    signs: Signs,
    /// Letters with two looks are what they look like as they stand.
    drawn: bool,
    /// What `1` and [`AMBIGUOUS`] are, and what [`ALIKE`] is.
    ones: (char, char),
}

/// Which signs are letters. The others separate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signs {
    None,
    /// All but ornaments, whatever a word beside one is written with.
    Most,
    All,
}

impl Signs {
    fn separate(self, c: char) -> bool {
        match self {
            Signs::None => is_sign(c),
            Signs::Most => ornament(c).is_some(),
            Signs::All => false,
        }
    }
}

/// Which digits are letters.
#[derive(Clone, Copy)]
enum Digits {
    None,
    /// Those with something else on both sides. "z0rb3" is "zorb3".
    Inner,
    /// All but a number at the start of a word. "3z0r8" is "3zorb".
    BehindNumber,
    /// Those of a word that holds anything else. "z0rb3 20" is "zorbe 20".
    InWords,
    All,
}

impl Digits {
    /// The part of `word` where digits are letters.
    fn letters(self, word: &str) -> std::ops::Range<usize> {
        let digit = |c: char| c.is_ascii_digit();
        let start = word.len() - word.trim_start_matches(digit).len();
        match self {
            Digits::None => 0..0,
            Digits::Inner => start..word.trim_end_matches(digit).len().max(start),
            Digits::BehindNumber => start..word.len(),
            Digits::InWords if start == word.len() => 0..0,
            Digits::InWords | Digits::All => 0..word.len(),
        }
    }
}

/// What a name is read from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// With its escapes undone.
    Undone,
    /// As it stands, when that is something else: `%5cora` holds no backslash.
    Written,
    /// In an encoding it may be in.
    Page(Page),
}

impl Reading {
    const PLAIN: Reading = Reading {
        digits: Digits::None,
        signs: Signs::None,
        drawn: false,
        ones: ('i', 'i'),
    };

    /// The readings that can differ for what [`Spelt`] found, plain first.
    ///
    /// Not every combination: the number of forms is what matching costs. The looks of small letters go only with most
    /// signs as letters, and what is less often needed has fewer readings.
    fn all(open: Open, source: Source) -> impl Iterator<Item = Reading> {
        let digits: &[_] = match open.digit {
            true => &[
                Digits::Inner,
                Digits::BehindNumber,
                Digits::InWords,
                Digits::All,
            ],
            false if open == Open::default() => &[],
            false => &[Digits::Inner],
        };
        let signs: &[_] = match (open.sign, open.ornament) {
            (_, true) => &[Signs::None, Signs::Most, Signs::All],
            (true, false) => &[Signs::None, Signs::Most],
            (false, false) => &[Signs::Most],
        };
        let ones: &[_] = match (open.one, open.alike) {
            (true, true) => &[('i', 'i'), ('l', 'l'), ('l', 'i')],
            (false, false) => &[('i', 'i')],
            _ => &[('i', 'i'), ('l', 'l')],
        };
        let drawn: &[_] = if open.drawn { &[true, false] } else { &[true] };
        let rest = signs.iter().flat_map(move |signs| {
            drawn.iter().flat_map(move |drawn| {
                digits.iter().flat_map(move |digits| {
                    ones.iter().map(move |ones| Reading {
                        digits: *digits,
                        signs: *signs,
                        drawn: *drawn,
                        ones: *ones,
                    })
                })
            })
        });
        let wanted = move |r: &Reading| match source {
            Source::Undone => r.drawn || r.signs == Signs::Most,
            Source::Written => r.signs == Signs::Most,
            Source::Page(_) => r.drawn && r.signs != Signs::All,
        };
        std::iter::once(Reading::PLAIN).chain(rest.filter(wanted))
    }

    /// [`letter`](Self::letter) for ASCII as two tables: where digits are letters, and where they are not.
    fn ascii(self) -> &'static (Ascii, Ascii) {
        static BOTH: [[(Ascii, Ascii); 2]; 2] = [
            [Reading::tables(b'i', b'i'), Reading::tables(b'i', b'l')],
            [Reading::tables(b'l', b'i'), Reading::tables(b'l', b'l')],
        ];
        &BOTH[usize::from(self.ones.0 == 'l')][usize::from(self.ones.1 == 'l')]
    }

    const fn tables(one: u8, alike: u8) -> (Ascii, Ascii) {
        let mut all = [0; 128];
        let mut b = 0;
        while b < 128 {
            all[b] = (b as u8).to_ascii_lowercase();
            b += 1;
        }
        all[b'!' as usize] = one;
        all[b'L' as usize] = one;
        all[AMBIGUOUS as usize] = one;
        all[ALIKE as usize] = alike;
        let mut digits = all;
        let mut n = 0;
        while n < 10 {
            digits[b'0' as usize + n] = b"oizeasgtbg"[n];
            n += 1;
        }
        digits[b'1' as usize] = one;
        (digits, all)
    }

    /// What `c` is in this reading. Signs come here only when they are letters.
    fn letter(self, c: char, digit_is_letter: bool) -> char {
        match c {
            '!' | 'L' | AMBIGUOUS => self.ones.0,
            ALIKE => self.ones.1,
            'A'..='Z' => c.to_ascii_lowercase(),
            '0'..='9' if digit_is_letter => match c {
                '0' => 'o',
                '1' => self.ones.0,
                '2' => 'z',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                '8' => 'b',
                _ => 'g',
            },
            _ => match looks(c) {
                Some((_, drawn)) if self.drawn => drawn,
                Some((plain, _)) => plain,
                None => ornament(c).unwrap_or(c),
            },
        }
    }
}

/// Whether a separator is all or part of what `c` becomes: a number with its full stop is one character, too.
pub(crate) fn separates(c: char) -> bool {
    match Kind::of(c) {
        Kind::Separator => true,
        Kind::Text(text) => text.contains(' '),
        _ => false,
    }
}

/// How many characters of a form a reader sees. In a form the two or three letters of a Hangul syllable stand one by one,
/// and so do vowel signs. A consonant that stands alone behind a syllable counts as part of it, so it is never too many.
pub(crate) fn shown(text: &str) -> usize {
    let is_consonant = |c: char| matches!(c, '\u{1100}'..='\u{115F}' | '\u{11A8}'..='\u{11FF}');
    let is_vowel = |c: char| matches!(c, '\u{1160}'..='\u{11A7}');
    let mut letters = text.chars().peekable();
    let (mut count, mut before) = (0, None);
    // Whether a vowel stands in the Hangul before
    let mut in_syllable = false;
    while let Some(c) = letters.next() {
        let counts = if is_consonant(c) {
            !in_syllable || letters.peek().is_some_and(|c| is_vowel(*c))
        } else if is_vowel(c) {
            !before.is_some_and(is_consonant)
        } else {
            !matches!(Kind::of(c), Kind::Mark(_))
        };
        count += usize::from(counts);
        in_syllable = is_vowel(c) || in_syllable && is_consonant(c);
        before = Some(c);
    }
    count
}

/// The letter that something looks like which is as often an ornament beside a word, or a number: circles, for one. The
/// table names them by private characters.
fn ornament(c: char) -> Option<char> {
    let c = u8::try_from((c as u32).checked_sub(0xE100)?).ok()?;
    c.is_ascii_lowercase().then_some(char::from(c))
}

/// Stands in [`Spelt`] for a capital `I`, or what looks like one, behind a small letter, where a name has no reason for
/// one: it is an `i` or an `l`. The table gives it for every capital `I`.
const AMBIGUOUS: char = 'I';

/// The same where one of the two is no plain ASCII letter. Apart from the other, since beside a `1` or an `I` that is an
/// `l` it may well be the `i` it is.
const ALIKE: char = '+';

/// What [`Spelt`] holds that can be read in more than one way.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Open {
    digit: bool,
    sign: bool,
    ornament: bool,
    /// `1` or the like, which may be an `i` or an `l`.
    one: bool,
    /// An [`ALIKE`].
    alike: bool,
    /// A letter with two looks.
    drawn: bool,
}

impl Open {
    fn of(c: char) -> Open {
        // The letters of ASCII, and then all that a test of its own would find nothing in
        if c.is_ascii_lowercase() {
            return Open::default();
        }
        Open {
            digit: c.is_ascii_digit(),
            sign: is_sign(c),
            ornament: ornament(c).is_some(),
            one: matches!(c, '1' | '!' | 'L' | AMBIGUOUS),
            alike: c == ALIKE,
            drawn: looks(c).is_some(),
        }
    }

    fn or(self, other: Open) -> Open {
        Open {
            digit: self.digit | other.digit,
            sign: self.sign | other.sign,
            ornament: self.ornament | other.ornament,
            one: self.one | other.one,
            alike: self.alike | other.alike,
            drawn: self.drawn | other.drawn,
        }
    }
}

/// What the first pass gives: every character replaced by what the table says, words separated by one space, digits and
/// signs still open.
#[derive(Default, Clone, PartialEq, Eq)]
struct Spelling {
    out: String,
    words: Vec<Word>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Word {
    start: usize,
    open: Open,
}

impl Spelling {
    fn word(&self, n: usize) -> &str {
        let end = self
            .words
            .get(n + 1)
            .map_or(self.out.len(), |w| w.start - 1);
        &self.out[self.words[n].start..end]
    }

    fn open(&self) -> Open {
        self.words.iter().fold(Open::default(), |a, w| a.or(w.open))
    }

    /// Makes this the last words of `whole`: so many that they hold `letters` letters in every reading, or all. Gives
    /// the steps it took, as [`Names::work`] counts them.
    fn end_of(&mut self, whole: &Spelling, letters: usize) -> u64 {
        self.clear();
        let (mut first, mut held) = (whole.words.len(), 0);
        while first > 0 && held < letters {
            first -= 1;
            // Signs may separate, and then they are no letters
            held += whole.word(first).chars().filter(|c| !is_sign(*c)).count();
        }
        let Some(start) = whole.words.get(first).map(|w| w.start) else {
            return 20;
        };
        let (text, words) = (&whole.out[start..], &whole.words[first..]);
        room_for_text(&mut self.out, text.len());
        self.out.push_str(text);
        room(&mut self.words, words.len());
        self.words.extend(words.iter().map(|w| Word {
            start: w.start - start,
            open: w.open,
        }));
        20 + 10 * words.len() as u64 + 4 * text.len() as u64
    }

    fn clear(&mut self) {
        self.out.clear();
        self.words.clear();
    }

    fn copy(&mut self, other: &Spelling) {
        self.clear();
        room_for_text(&mut self.out, other.out.len());
        self.out.push_str(&other.out);
        room(&mut self.words, other.words.len());
        self.words.extend_from_slice(&other.words);
    }

    fn wipe(&mut self) {
        wipe_text(&mut self.out);
        wipe(&mut self.words);
    }
}

/// The end of a name that another one follows: the directory a file stands in. See [`Normaliser::read_behind`].
///
/// It holds the name as UTF-8 only, with bad bytes as separators, and never as one of the old encodings: a word that
/// begins with a letter in one of those and is cut by the separator is not found behind it. So whoever reads names
/// behind others must not pass one for which [`Names::utf8`] is false; the engine refuses it.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Tail {
    undone: Spelling,
    /// With its escapes as they were written. The same for a name without any.
    written: Spelling,
}

impl Tail {
    /// Nothing, as before the first name.
    pub const NONE: Tail = Tail {
        undone: Spelling {
            out: String::new(),
            words: Vec::new(),
        },
        written: Spelling {
            out: String::new(),
            words: Vec::new(),
        },
    };

    /// Overwrites what it holds.
    pub fn wipe(&mut self) {
        self.undone.wipe();
        self.written.wipe();
    }
}

impl Drop for Tail {
    fn drop(&mut self) {
        self.wipe();
        #[cfg(test)]
        tests::dropped(
            [&self.undone, &self.written]
                .iter()
                .all(|s| **s == Spelling::default()),
        );
    }
}

impl fmt::Debug for Tail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tail")
    }
}

/// The first pass.
#[derive(Default)]
struct Spelt {
    text: Spelling,
    /// The next letter begins a word.
    apart: bool,
    /// So does it when the last one stands alone, but a mark still belongs to that one.
    alone: bool,
    /// The script of the last letter, as [`spelling`] gives it.
    script: Option<u8>,
    /// The last character read, if it was a small letter.
    small: Option<char>,
}

impl Spelt {
    fn read(&mut self, behind: &Spelling, raw: &[u8], source: Source) {
        self.text.copy(behind);
        *self = Spelt {
            text: mem::take(&mut self.text),
            apart: true,
            ..Spelt::default()
        };
        if let Source::Page(page) = source {
            return raw.iter().for_each(|b| self.char(page.char(*b)));
        }
        for chunk in raw.utf8_chunks() {
            self.utf8(chunk.valid());
            if !chunk.invalid().is_empty() {
                self.small = None;
                self.apart = true;
            }
        }
    }

    fn utf8(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                // Most of all names. The table says the same of them, and a test compares the two
                'a'..='z' if !self.alone => self.small_letter(c),
                'A'..='H' | 'J'..='Z' if !self.alone => {
                    self.small_letter(c.to_ascii_lowercase());
                    self.small = None;
                }
                '0'..='9' if !self.alone => {
                    self.small_letter(c);
                    self.small = None;
                    if let Some(word) = self.text.words.last_mut() {
                        word.open.digit = true;
                        word.open.one |= c == '1';
                    }
                }
                '.' | ' ' | '-' | '_' => {
                    self.small = None;
                    self.apart = true;
                }
                _ => self.char(c),
            }
        }
    }

    /// A small ASCII letter, or a digit, that does not follow a letter that stands alone.
    fn small_letter(&mut self, c: char) {
        if mem::take(&mut self.apart) {
            self.begin();
        }
        self.push(c);
        self.script = None;
        self.small = Some(c);
    }

    fn push(&mut self, c: char) {
        room_for_text(&mut self.text.out, c.len_utf8());
        self.text.out.push(c);
    }

    /// Begins a word.
    fn begin(&mut self) {
        if !self.text.out.is_empty() {
            self.push(' ');
        }
        push(
            &mut self.text.words,
            Word {
                start: self.text.out.len(),
                open: Open::default(),
            },
        );
    }

    fn char(&mut self, c: char) {
        let kind = Kind::of(c);
        if let Kind::Gone = kind {
            return;
        }
        let after_small = mem::replace(&mut self.small, (value(c) & SMALL != 0).then_some(c));
        match kind {
            Kind::Text("I") => self.letter(
                match (after_small, c) {
                    (None, _) => 'i',
                    (Some('a'..='z'), 'I') => AMBIGUOUS,
                    _ => ALIKE,
                },
                false,
            ),
            Kind::Text(text) => text.chars().for_each(|c| {
                if is_open(c) {
                    self.letter(c, false)
                } else {
                    self.put(c, Kind::of(c))
                }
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
        if mem::take(&mut self.apart) || self.alone || alone {
            self.begin();
        }
        self.push(c);
        self.alone = alone;
        self.script = spelling(c);
        if let Some(word) = self.text.words.last_mut() {
            word.open = word.open.or(Open::of(c));
        }
    }

    /// Keeps a mark only on a letter of its own script: anywhere else it spells nothing and only hides a word.
    fn mark(&mut self, c: char, class: u8) {
        if self.apart || self.script != spelling(c) {
            return;
        }
        let mut at = self.text.out.len();
        if class > 0 {
            // Marks of these classes may come in any order and still look the same. Sorted, and each only once, they
            // are equal; and since a script has few of them, this loop is short whatever the input is.
            for (n, before) in self.text.out.char_indices().rev() {
                match Kind::of(before) {
                    Kind::Mark(k) if (k, before) == (class, c) => return,
                    Kind::Mark(k) if (k, before) > (class, c) => at = n,
                    _ => break,
                }
            }
        }
        room_for_text(&mut self.text.out, c.len_utf8());
        self.text.out.insert(at, c);
    }
}

/// The two old one-byte encodings that names are most often found in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    /// Western European. Latin-1 is the same but for its 32 control characters, which no name has.
    Windows1252,
    /// Cyrillic.
    Windows1251,
}

impl Page {
    /// Bytes without a character are the replacement character, a separator.
    fn char(self, b: u8) -> char {
        #[rustfmt::skip]
        const WESTERN: [char; 32] = [
            '€', '\u{fffd}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{fffd}', 'Ž', '\u{fffd}',
            '\u{fffd}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{fffd}', 'ž', 'Ÿ',
        ];
        #[rustfmt::skip]
        const CYRILLIC: [char; 64] = [
            'Ђ', 'Ѓ', '‚', 'ѓ', '„', '…', '†', '‡', '€', '‰', 'Љ', '‹', 'Њ', 'Ќ', 'Ћ', 'Џ',
            'ђ', '‘', '’', '“', '”', '•', '–', '—', '\u{fffd}', '™', 'љ', '›', 'њ', 'ќ', 'ћ', 'џ',
            '\u{a0}', 'Ў', 'ў', 'Ј', '¤', 'Ґ', '¦', '§', 'Ё', '©', 'Є', '«', '¬', '\u{ad}', '®', 'Ї',
            '°', '±', 'І', 'і', 'ґ', 'µ', '¶', '·', 'ё', '№', 'є', '»', 'ј', 'Ѕ', 'ѕ', 'ї',
        ];
        let at = usize::from(b & 0x7f);
        match (self, b) {
            (_, ..0x80) => char::from(b),
            (Page::Windows1252, 0x80..0xa0) => WESTERN[at],
            (Page::Windows1252, _) => char::from(b),
            (Page::Windows1251, 0x80..0xc0) => CYRILLIC[at],
            (Page::Windows1251, _) => {
                char::from_u32(0x410 + u32::from(b - 0xc0)).unwrap_or('\u{fffd}')
            }
        }
    }
}

/// What [`Normaliser::read`] gives for one name.
#[derive(Debug)]
pub struct Names<'a> {
    /// Plain first, and no two the same.
    pub forms: &'a [Form],
    /// Whether the name was UTF-8. If not, it may be in an encoding that is not read here, and then the forms say
    /// nothing about it: no match does not mean that there is no word a rule names.
    pub utf8: bool,
    /// What it cost to read, in steps that every machine counts the same. About one for a byte that is copied, eight for
    /// one that is looked at, and what comes with each form and each of its tokens.
    pub work: u64,
}

/// Reads names one after the other into the same buffers: a torrent may have 100,000 of them.
///
/// The cost is linear in the input. Nothing limits the length here: that is the parser's part (SPEC 13).
pub struct Normaliser {
    bytes: Vec<u8>,
    /// As it was written, with its escapes undone or not, and in an old encoding.
    spelt: [Spelt; 3],
    /// Whether the last name was read as it was written, too.
    written: bool,
    /// As many as any name needed so far.
    forms: Vec<Form>,
}

impl Default for Normaliser {
    fn default() -> Self {
        Self::new()
    }
}

impl Normaliser {
    pub fn new() -> Self {
        Normaliser {
            bytes: Vec::with_capacity(ROOM),
            spelt: [(); 3].map(|()| Spelt {
                text: Spelling {
                    out: String::with_capacity(ROOM),
                    words: Vec::new(),
                },
                ..Spelt::default()
            }),
            written: false,
            forms: Vec::new(),
        }
    }

    pub fn read(&mut self, raw: &[u8]) -> Names<'_> {
        self.read_behind(&Tail::NONE, raw)
    }

    /// Reads a name that stands behind another with a separator between them, as the parts of a path do: a word can be
    /// cut in two there. The forms begin with the tail of the one before ([`Form::before`]), each read in one way
    /// throughout, and what follows it has all the forms that [`read`](Self::read) gives. The tail itself is read as
    /// UTF-8 whatever the name is: see [`Tail`].
    pub fn read_behind(&mut self, tail: &Tail, raw: &[u8]) -> Names<'_> {
        let utf8 = std::str::from_utf8(raw).is_ok();
        self.bytes.clear();
        room(&mut self.bytes, raw.len());
        self.bytes.extend_from_slice(raw);
        unescape(&mut self.bytes);
        // Each escape undone is shorter than it was
        self.written = self.bytes.len() < raw.len() || tail.undone != tail.written;
        let sources = [
            (Source::Undone, true),
            (Source::Written, self.written),
            (Source::Page(Page::Windows1252), !utf8),
            (Source::Page(Page::Windows1251), !utf8),
        ];
        // Bad bytes take longer, one by one
        let each = if utf8 { 8 } else { 24 };
        let (mut used, mut work) = (0, 0);
        for (source, _) in sources.into_iter().filter(|(_, wanted)| *wanted) {
            let (bytes, behind, spelt) = match source {
                Source::Undone => (&self.bytes[..], &tail.undone, 0),
                Source::Written => (raw, &tail.written, 1),
                Source::Page(_) => (&self.bytes[..], &tail.undone, 2),
            };
            let own = behind.words.len();
            let spelt = &mut self.spelt[spelt];
            spelt.read(behind, bytes, source);
            let spelt = &spelt.text;
            // The places in the name are the same only where its bytes were read the same way
            let begin = used;
            // One character can become eighteen, and each of them is looked at
            let more = spelt
                .out
                .len()
                .saturating_sub(behind.out.len() + bytes.len());
            work += each * bytes.len() as u64 + spelt.out.len() as u64 + 8 * more as u64;
            for reading in Reading::all(spelt.open(), source) {
                if self.forms.len() == used {
                    self.forms.push(Form::roomy());
                }
                let (before, rest) = self.forms.split_at_mut(used);
                work += rest[0].fill(spelt, reading, own) + 8 * used as u64;
                if before.iter().any(|f| f.text == rest[0].text) {
                    continue;
                }
                let form = &mut rest[0];
                for other in before[begin..].iter().take(COMPARED) {
                    work += form.compare(other);
                }
                if used > begin {
                    form.spread();
                }
                #[cfg(test)]
                tests::read(&self.forms[begin..=used]);
                used += 1;
            }
        }
        Names {
            forms: &self.forms[..used],
            utf8,
            work,
        }
    }

    /// Makes `into` the end of what was read last, what it was read behind included: as many whole words as hold
    /// `letters` letters in every reading. Gives the steps it took, as [`Names::work`] counts them.
    pub fn tail(&self, letters: usize, into: &mut Tail) -> u64 {
        let [undone, written, _] = &self.spelt;
        let work = into.undone.end_of(&undone.text, letters);
        let written = if self.written { written } else { undone };
        work + into.written.end_of(&written.text, letters)
    }

    /// The plain form of a text. `None` if it holds a sign that is a letter in other forms and lost in this one.
    pub(crate) fn plain(&mut self, text: &str) -> Option<&Form> {
        self.read(text.as_bytes());
        self.forms
            .first()
            .filter(|_| !self.spelt[0].text.open().sign)
    }

    /// Whether one of its letters is drawn like another one than it is, so that names use it for either.
    pub(crate) fn has_two_looks(&mut self, text: &str) -> bool {
        self.read(text.as_bytes());
        self.spelt[0].text.open().drawn
    }

    /// Overwrites everything it still holds of the names it read. Called for a refused torrent (SPEC 4.1).
    ///
    /// All its buffers, that is. What stood for a moment on the stack stays there until something else is written over it:
    /// single characters, and up to 32 bytes of the last word that was read with digits as letters.
    pub fn wipe(&mut self) {
        wipe(&mut self.bytes);
        self.spelt.iter_mut().for_each(|s| s.text.wipe());
        for form in &mut self.forms {
            wipe_text(&mut form.text);
            wipe_text(&mut form.run);
            wipe(&mut form.tokens);
            wipe(&mut form.parts);
        }
    }
}

impl Drop for Normaliser {
    fn drop(&mut self) {
        self.wipe();
        #[cfg(test)]
        tests::dropped(tests::is_wiped(self));
    }
}

impl fmt::Debug for Normaliser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Normaliser")
    }
}

/// Undoes `%7A`, `&#122;` and `&#x7a;` in place, up to three times over, since an escape can be escaped again. What is
/// no whole character stays as it is: `100%beef` holds no escape.
fn unescape(bytes: &mut Vec<u8>) {
    for _ in 0..3 {
        if !bytes.contains(&b'%') && !bytes.contains(&b'&') {
            return;
        }
        let (mut from, mut to) = (0, 0);
        while from < bytes.len() {
            let (utf8, len, used) = match escape(&bytes[from..]) {
                Some((c, used)) => {
                    let mut utf8 = [0; 4];
                    let len = c.encode_utf8(&mut utf8).len();
                    (utf8, len, used)
                }
                None => ([bytes[from], 0, 0, 0], 1, 1),
            };
            // Never longer than what it stands for, so nothing unread is overwritten
            bytes[to..to + len].copy_from_slice(&utf8[..len]);
            from += used;
            to += len;
        }
        if to == from {
            return;
        }
        bytes.truncate(to);
    }
}

/// The character escaped at the start of `bytes`, and how many bytes say so.
fn escape(bytes: &[u8]) -> Option<(char, usize)> {
    if bytes[0] == b'%' {
        let byte = |n: usize| match bytes.get(3 * n..3 * n + 3)? {
            [b'%', a, b] => Some(hex(*a)? << 4 | hex(*b)?),
            _ => None,
        };
        let first = byte(0)?;
        let len = match first {
            ..0x80 => 1,
            0xc0..0xe0 => 2,
            0xe0..0xf0 => 3,
            0xf0.. => 4,
            _ => return None,
        };
        let mut utf8 = [0; 4];
        for (n, b) in utf8[..len].iter_mut().enumerate() {
            *b = byte(n)?;
        }
        let c = std::str::from_utf8(&utf8[..len]).ok()?.chars().next()?;
        return Some((c, 3 * len));
    }
    let number = bytes.strip_prefix(b"&#")?;
    let (digits, radix) = match number {
        [b'x' | b'X', rest @ ..] => (rest, 16),
        _ => (number, 10),
    };
    // Any number of zeros may lead. A long row of digits is gone through once: none of them begins an escape
    let len = digits.iter().position(|b| !b.is_ascii_hexdigit())?;
    if digits[len] != b';' {
        return None;
    }
    let digits = &digits[..len];
    let c = u32::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()?;
    let used = bytes.len() - number.len() + usize::from(radix == 16) + len + 1;
    Some((char::from_u32(c)?, used))
}

fn hex(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

/// Makes room for `more` in a buffer. Whatever puts something into one asks here before, since a buffer that grows by
/// itself moves, and what was in the old one stays in memory that nobody can reach.
pub(crate) fn room<T: Copy + Default + PartialEq>(buffer: &mut Vec<T>, more: usize) {
    if buffer.capacity() - buffer.len() < more {
        grow(buffer, more);
    }
}

pub(crate) fn push<T: Copy + Default + PartialEq>(buffer: &mut Vec<T>, value: T) {
    room(buffer, 1);
    buffer.push(value);
}

fn room_for_text(s: &mut String, more: usize) {
    if s.capacity() - s.len() < more {
        let mut bytes = mem::take(s).into_bytes();
        grow(&mut bytes, more);
        // Never the default: these are the bytes of a string
        *s = String::from_utf8(bytes).unwrap_or_default();
    }
}

/// Moves a buffer to a larger one and gives the old one, wiped.
#[cold]
fn grow<T: Copy + Default + PartialEq>(buffer: &mut Vec<T>, more: usize) -> Vec<T> {
    let mut larger = Vec::with_capacity((buffer.len() + more).max(2 * buffer.capacity()));
    larger.extend_from_slice(buffer);
    let mut old = mem::replace(buffer, larger);
    wipe(&mut old);
    #[cfg(test)]
    tests::moved(old.as_ptr() as usize, buffer.as_ptr() as usize);
    old
}

/// Empties a buffer, zeroes all of it and keeps its room.
pub(crate) fn wipe<T: Copy + Default + PartialEq>(buffer: &mut Vec<T>) {
    *buffer = zeroed(mem::take(buffer));
    // Once it is empty no test can see this
    debug_assert!(buffer.len() == buffer.capacity() && buffer.iter().all(|x| *x == T::default()));
    buffer.clear();
}

fn wipe_text(s: &mut String) {
    let mut bytes = mem::take(s).into_bytes();
    wipe(&mut bytes);
    *s = String::from_utf8(bytes).unwrap_or_default();
}

/// The same buffer filled with zeros to the end of its room, where text longer than the last may have been.
fn zeroed<T: Copy + Default>(mut buffer: Vec<T>) -> Vec<T> {
    buffer.clear();
    buffer.resize(buffer.capacity(), T::default());
    // Or the compiler may see that nobody reads the zeros
    black_box(buffer)
}

#[cfg(test)]
mod tests;
