//! Turning a stranger's bytes into text that can be kept.

use std::hint::black_box;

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

/// Appends the text that is kept for `raw`.
///
/// * Bytes that are no UTF-8, other controls, and `/`, which stands between the parts of a kept path: U+FFFD.
/// * Tabs and line ends: a space, so that a name stays one line.
/// * What nobody sees and what turns text around: left out. The two joiners stay, since Persian and Hindi need them.
///
/// Nothing else is changed: a name is shown as it was written, and what it means is for others to decide.
pub(crate) fn clean(raw: &[u8], out: &mut String) -> Oddities {
    let mut odd = Oddities::default();
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\t'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}' => out.push(' '),
                '/' => out.push(char::REPLACEMENT_CHARACTER),
                '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => odd.direction = true,
                c if unseen(c) => {}
                c if c.is_control() => {
                    odd.control = true;
                    out.push(char::REPLACEMENT_CHARACTER);
                }
                c => out.push(c),
            }
        }
        if !chunk.invalid().is_empty() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
    odd
}

fn unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2060}'..='\u{2065}'
        | '\u{206a}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Room for one cleaned string at a time, wiped when it is dropped: what the filter refuses must not linger in memory
/// that was given back (SPEC 4.1). `black_box` keeps the compiler from leaving the writes out.
pub(crate) struct Scratch(String);

impl Scratch {
    /// For strings of at most `longest` bytes. It never grows, so no copy is left behind where it was.
    pub fn new(longest: usize) -> Scratch {
        Scratch(String::with_capacity(longest * GROWTH))
    }

    pub fn clean(&mut self, raw: &[u8]) -> &str {
        debug_assert!(raw.len() * GROWTH <= self.0.capacity());
        self.0.clear();
        clean(raw, &mut self.0);
        &self.0
    }

    /// All of it, not only what the last string filled.
    fn wipe(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.clear();
        bytes.resize(bytes.capacity(), 0);
        black_box(&mut bytes);
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests;
