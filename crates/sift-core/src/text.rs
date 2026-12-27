//! Turning a stranger's bytes into text that can be kept.

use sift_wire::wiped::Wiped;
use unicode_bidi::{BidiClass, Level, ParagraphBidiInfo, bidi_class};

/// The most a byte can grow: one that is no text becomes U+FFFD, which takes three.
pub(crate) const GROWTH: usize = 3;

/// What was found while cleaning and is worth a word later (SPEC 5.2). The characters themselves are gone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Oddities {
    /// A character that turns the direction of the text after it. Names in Hebrew and Arabic have them honestly.
    pub direction: bool,
    /// They can hide what a file really ends in: one of them was U+202E, which writes even Latin letters backwards, or the
    /// others show another ending than the real one in a name without any letter that is written from right to left.
    pub backwards: bool,
    /// A control character other than a tab or a line end.
    pub control: bool,
}

impl Oddities {
    pub(crate) fn add(&mut self, other: Oddities) {
        self.direction |= other.direction;
        self.backwards |= other.backwards;
        self.control |= other.control;
    }

    /// Adds what was seen in another spelling, but for control characters: they are a matter of old encodings there, and
    /// would have left a mark in the text that is kept.
    pub(crate) fn turned_too(&mut self, other: Oddities) {
        self.direction |= other.direction;
        self.backwards |= other.backwards;
    }
}

/// Gives `out` the characters that are kept for `raw`.
///
/// * Bytes that are no UTF-8, other controls, and `/`, which stands between the parts of a kept path: U+FFFD.
/// * Tabs and line ends: a space, so that a name stays one line.
/// * What nobody sees and what turns text around: left out. The two joiners stay, since Persian and Hindi need them.
///
/// Nothing else is changed: a name is shown as it was written, and what it means is for others to decide.
pub(crate) fn clean(raw: &[u8], mut out: impl FnMut(char)) -> Oddities {
    let mut odd = Oddities::default();
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\t'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => out(' '),
                '/' => out(char::REPLACEMENT_CHARACTER),
                '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                    odd.direction = true;
                    odd.backwards |= c == '\u{202e}';
                }
                c if unseen(c) => {}
                c if c.is_control() => {
                    odd.control = true;
                    out(char::REPLACEMENT_CHARACTER);
                }
                c => out(c),
            }
        }
        if !chunk.invalid().is_empty() {
            out(char::REPLACEMENT_CHARACTER);
        }
    }
    odd
}

/// A path of these raw parts as it is kept, with `/` between them. Marks for direction work past the end of a part, so
/// they are looked at in the whole of it.
pub(crate) fn clean_path<'a>(parts: impl Iterator<Item = &'a [u8]> + Clone) -> (String, Oddities) {
    let bytes = parts.clone().map(|part| part.len() + 1).sum();
    let mut path = String::with_capacity(bytes);
    let mut odd = Oddities::default();
    for (n, part) in parts.clone().enumerate() {
        if n > 0 {
            path.push('/');
        }
        odd.add(clean(part, |c| path.push(c)));
    }
    if odd.direction && !odd.backwards {
        // A program shows the name alone or behind its folders
        let mut raw = Vec::with_capacity(bytes);
        let mut last: &[u8] = &[];
        for (n, part) in parts.enumerate() {
            if n > 0 {
                raw.push(b'/');
            }
            raw.extend(part);
            last = part;
        }
        odd.backwards = other_ending(last) || other_ending(&raw);
    }
    (path, odd)
}

/// Whether marks for direction show a name with another ending than it has. Only looks at names without a letter of a
/// script written from right to left: with one, words change places honestly. Without, what is left are marks that do
/// nothing, as in a path copied out of a window of Windows, or that move a bracket.
fn other_ending(raw: &[u8]) -> bool {
    let seen = |c| !is_mark(c) && !unseen(c);
    let whole = readable(raw, |_| true);
    let text = str::from_utf8(&whole).expect("made of characters");
    let right = |c| seen(c) && matches!(bidi_class(c), BidiClass::R | BidiClass::AL);
    if text.chars().any(right) {
        return false;
    }
    let shown = readable(&turned(&whole), seen);
    let real = readable(&whole, seen);
    let shown = last_word(&shown);
    shown.is_some() && shown != last_word(&real)
}

/// What stands behind the last dot, if it can be read as an ending, in whatever letters.
fn last_word(text: &[u8]) -> Option<&str> {
    let (_, end) = str::from_utf8(text).ok()?.rsplit_once('.')?;
    let end = end.trim();
    (!end.is_empty() && end.chars().all(char::is_alphanumeric)).then_some(end)
}

impl Oddities {
    /// Whether [`clean`] could have found these and left this text. Of the marks for direction it leaves nothing.
    pub(crate) fn fit(self, text: &str) -> bool {
        (self.direction || !self.backwards)
            && (!self.control || text.contains(char::REPLACEMENT_CHARACTER))
    }
}

/// Whether [`clean`] could have made this of at most `max` bytes.
pub(crate) fn is_clean(text: &str, max: usize) -> bool {
    let mut same = true;
    let mut chars = text.chars();
    let mut lost = 0;
    clean(text.as_bytes(), |c| {
        same &= chars.next() == Some(c);
        lost += usize::from(c == char::REPLACEMENT_CHARACTER);
    });
    // Only what was lost has grown, from one byte at least
    same && chars.next().is_none() && text.len() - lost * (GROWTH - 1) <= max
}

/// Characters of Unicode that show nothing: fillers, variation selectors, tags, and marks for direction.
fn unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2060}'..='\u{2065}'
        | '\u{206a}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

/// One string in the five ways in which it may be met. Everything but the received bytes is wiped when it is dropped: what
/// the filter refuses must not linger in memory that was given back (SPEC 4.1).
#[derive(Default)]
pub(crate) struct Readings {
    kept: Option<Wiped>,
    unslashed: Option<Wiped>,
    shown: Option<Wiped>,
    fewer_marks: Option<Wiped>,
}

impl Readings {
    pub fn of(raw: &[u8]) -> Readings {
        // Nearly every string there is
        if raw
            .iter()
            .all(|b| (b' '..=b'~').contains(b) && !SLASHES.contains(b))
        {
            return Readings::default();
        }
        let mut kept = Wiped::with_capacity(raw.len() * GROWTH);
        clean(raw, |c| push(&mut kept, c));
        let slashed = raw.iter().any(|b| SLASHES.contains(b));
        let unslashed = slashed.then(|| {
            let mut out = Wiped::with_capacity(raw.len());
            for part in raw.split(|b| SLASHES.contains(b)) {
                out.push(part);
            }
            out
        });
        let (mut shown, mut fewer_marks) = (None, None);
        if has_marks(raw) {
            let whole = readable(unslashed.as_deref().unwrap_or(raw), |_| true);
            let fewer = readable(&whole, |c| !stripped(c));
            shown = Some(turned(&whole));
            if fewer != whole {
                fewer_marks = Some(turned(&fewer));
            }
        }
        Readings {
            kept: Some(kept),
            unslashed,
            shown,
            fewer_marks,
        }
    }

    /// All five, `raw` first. One that is no different is the one before it again.
    pub fn all<'s>(&'s self, raw: &'s [u8]) -> [&'s [u8]; 5] {
        let unslashed = self.unslashed.as_deref().unwrap_or(raw);
        let shown = self.shown.as_deref().unwrap_or(unslashed);
        [
            raw,
            self.kept.as_deref().unwrap_or(raw),
            unslashed,
            shown,
            self.fewer_marks.as_deref().unwrap_or(shown),
        ]
    }
}

/// What some programs take out of a part of a path, joining what stood around it.
const SLASHES: [u8; 2] = *b"/\\";

fn push(out: &mut Wiped, c: char) {
    out.push(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// Whether there is a mark that can turn text around: an override, embedding or isolate, or a letter nobody sees that has
/// a direction. Looks at bytes, since most strings have none, and past slashes, since one that stands inside a mark is
/// gone when a program takes it out.
fn has_marks(raw: &[u8]) -> bool {
    if raw.is_ascii() {
        return false;
    }
    let (mut before, mut last) = (0, 0);
    raw.iter().filter(|b| !SLASHES.contains(b)).any(|b| {
        let found = matches!(
            (before, last, *b),
            (0xe2, 0x80, 0x8e | 0x8f | 0xaa..=0xae) | (0xe2, 0x81, 0xa6..=0xa9) | (_, 0xd8, 0x9c)
        );
        (before, last) = (last, *b);
        found
    })
}

/// The marks that libtorrent takes out of a name. The others it leaves, and those may then turn something else around.
fn stripped(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}')
}

fn is_mark(c: char) -> bool {
    stripped(c) || matches!(c, '\u{61c}' | '\u{2066}'..='\u{2069}')
}

/// The characters that are wanted, and U+FFFD for bytes that are no UTF-8.
fn readable(raw: &[u8], wanted: impl Fn(char) -> bool) -> Wiped {
    let mut out = Wiped::with_capacity(raw.len() * GROWTH);
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars().filter(|c| wanted(*c)) {
            push(&mut out, c);
        }
        if !chunk.invalid().is_empty() {
            push(&mut out, char::REPLACEMENT_CHARACTER);
        }
    }
    out
}

/// The text as a screen shows it when it holds marks for direction, in a line that runs from left to right.
///
/// A mark in the right place decides what is turned around, so the levels come from the whole algorithm of Unicode
/// (UAX 9). From them on this works on where the characters are: no copy of them is left anywhere but in the result.
fn turned(whole: &[u8]) -> Wiped {
    let text = str::from_utf8(whole).expect("made of characters");
    let levels = ParagraphBidiInfo::new(text, Some(Level::ltr())).reordered_levels(0..text.len());
    // Where each character is, its length and its level. The marks themselves are left out, by a length of 0
    let mut chars = Vec::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        let len = if is_mark(c) { 0 } else { c.len_utf8() };
        chars.push((at, len, levels[at].number()));
    }
    // Every run is reversed once for each level it is deep. Only an odd number of times shows
    let mut deep: Vec<_> = chars.iter().map(|c| c.2).chain([0]).collect();
    deep.sort_unstable();
    deep.dedup();
    for step in deep.windows(2).rev().filter(|w| (w[1] - w[0]) % 2 == 1) {
        for run in chars.chunk_by_mut(|a, b| (a.2 >= step[1]) == (b.2 >= step[1])) {
            if run[0].2 >= step[1] {
                run.reverse();
            }
        }
    }
    let mut out = Wiped::with_capacity(whole.len());
    for (at, len, _) in chars {
        out.push(&whole[at..at + len]);
    }
    out
}

#[cfg(test)]
mod tests;
