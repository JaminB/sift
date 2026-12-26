//! Turning a stranger's bytes into text that can be kept.

use sift_wire::wiped::Wiped;
use unicode_bidi::{Level, ParagraphBidiInfo};

/// The most a byte can grow: one that is no text becomes U+FFFD, which takes three.
const GROWTH: usize = 3;

/// What was found while cleaning and is worth a word later (SPEC 5.2). The characters themselves are gone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Oddities {
    /// A character that turns the direction of the text after it, which can hide what a file really ends in.
    pub direction: bool,
    /// A control character other than a tab or a line end.
    pub control: bool,
}

impl Oddities {
    pub(crate) fn add(&mut self, other: Oddities) {
        self.direction |= other.direction;
        self.control |= other.control;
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
                '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => odd.direction = true,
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

/// Characters of Unicode that show nothing: fillers, variation selectors, tags, and marks for direction.
fn unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2060}'..='\u{2065}'
        | '\u{206a}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0000}'..='\u{e0fff}')
}

/// One string in the four ways in which it may be met. Everything but the received bytes is wiped when it is dropped: what
/// the filter refuses must not linger in memory that was given back (SPEC 4.1).
pub(crate) struct Readings {
    kept: Option<Wiped>,
    unslashed: Option<Wiped>,
    shown: Option<Wiped>,
}

impl Readings {
    pub fn of(raw: &[u8]) -> Readings {
        // Nearly every string there is
        if raw
            .iter()
            .all(|b| (b' '..=b'~').contains(b) && !SLASHES.contains(b))
        {
            return Readings {
                kept: None,
                unslashed: None,
                shown: None,
            };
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
        let shown = turned(unslashed.as_deref().unwrap_or(raw));
        Readings {
            kept: Some(kept),
            unslashed,
            shown,
        }
    }

    /// All four, `raw` first. One that is no different is the one before it again.
    pub fn all<'s>(&'s self, raw: &'s [u8]) -> [&'s [u8]; 4] {
        let unslashed = self.unslashed.as_deref().unwrap_or(raw);
        [
            raw,
            self.kept.as_deref().unwrap_or(raw),
            unslashed,
            self.shown.as_deref().unwrap_or(unslashed),
        ]
    }
}

/// What some programs take out of a part of a path, joining what stood around it.
const SLASHES: [u8; 2] = *b"/\\";

fn push(out: &mut Wiped, c: char) {
    out.push(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// The text as a screen shows it when it holds a right-to-left override: what stands under one is reversed. `None` when
/// there is none.
///
/// A mark in the right place decides what is turned around, so the levels come from the whole algorithm of Unicode
/// (UAX 9). From them on this works on where the characters are: no copy of them is left anywhere but in the result.
fn turned(raw: &[u8]) -> Option<Wiped> {
    const RLO: &[u8] = "\u{202e}".as_bytes();
    if !raw.windows(RLO.len()).any(|w| w == RLO) {
        return None;
    }
    let mut whole = Wiped::with_capacity(raw.len() * GROWTH);
    for chunk in raw.utf8_chunks() {
        whole.push(chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            push(&mut whole, char::REPLACEMENT_CHARACTER);
        }
    }
    let text = str::from_utf8(&whole).ok()?;
    let levels = ParagraphBidiInfo::new(text, Some(Level::ltr())).reordered_levels(0..text.len());
    // Where each character is, its length and its level. The marks themselves are left out, by a length of 0
    let mut chars = Vec::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        let mark = matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        let len = if mark { 0 } else { c.len_utf8() };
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
    Some(out)
}

#[cfg(test)]
mod tests;
