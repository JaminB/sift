//! What a name is found by: text in, words out. The index and whoever asks it take the same words from the same text.
//!
//! **A word** is a run of letters and digits, made small, without accents, and in one form of the several that Unicode
//! has for it: `CAFÉ`, `café` and `Cafe` with a mark behind it are all `cafe`. Everything else separates words, an
//! apostrophe too. After [`LONGEST`] characters the rest of a word is left out, here and in what is asked.
//!
//! **Scripts without spaces** (Chinese, Japanese, Thai, Lao, Khmer, Burmese and a few more) have nothing that says where a
//! word ends. A run of them becomes its overlapping pairs and its last letter: `あいう` is `あい`, `いう` and `う`. So two
//! letters or more are found as their pairs side by side ([`asked`]), and a single one as the start of a word.
//!
//! **This is not the filter's normaliser** (`sift_filter::normalise`), on purpose. That one looks for a word that somebody
//! wants to hide, so it takes digits and signs for the letters they resemble and gives several readings of each name. A
//! search that did so would find `5` for `s`, and could not find a year. Here:
//!
//! * each text has one reading, a digit is a digit, and a Cyrillic `а` is not a Latin `a`;
//! * accents go from the scripts where people leave them out (Latin, Greek, Cyrillic, Hebrew, Arabic). In others a mark is
//!   part of the word: vowel signs, and the two strokes that make a `が` of a `か`;
//! * percent escapes and character references stay as they are written;
//! * the facts about characters are those of the crate `unicode-normalization` and of the standard library. A new version of
//!   either can change a word, so then [`VERSION`] goes up and the index is built anew. For a rule of the filter that would
//!   not do.
//!
//! What both leave out is what nobody can see: joiners, marks for the direction, fillers. A word with one in it is the word.
//!
//! Which names may be stored is never decided here.

use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

/// Goes up with every change to the words that come out of a text.
pub const VERSION: u32 = 1;

/// Characters of a word. Real ones are shorter, and a hostile name can be one word of thousands.
pub const LONGEST: usize = 64;

/// One thing to look for. A text asks for all of them, side by side in this order.
#[derive(Clone, PartialEq, Eq)]
pub enum Asked {
    /// This word.
    Word(String),
    /// Any word that begins so: a single letter of a script without spaces, which most often is the first of a pair.
    Start(String),
}

/// Hands each word of a text to `each`, in order, until that says `false`.
pub fn words(text: &str, mut each: impl FnMut(&str) -> bool) {
    runs(text, |run, pairs| {
        if !pairs {
            return each(run);
        }
        ends(run).all(|(from, to)| each(&run[from..to]))
    });
}

/// What to look for to find a text. Another text that has these words side by side can still be a different one: signs are
/// left out, and so is the end of a long word.
pub fn asked(text: &str) -> Vec<Asked> {
    let mut out = Vec::new();
    runs(text, |run, pairs| {
        if !pairs {
            out.push(Asked::Word(run.to_owned()));
        } else if run.chars().nth(1).is_none() {
            out.push(Asked::Start(run.to_owned()));
        } else {
            let all = ends(run).map(|(from, to)| &run[from..to]);
            // The last is the single letter, which the last pair has
            let pairs = all.filter(|pair| pair.chars().nth(1).is_some());
            out.extend(pairs.map(|pair| Asked::Word(pair.to_owned())));
        }
        true
    });
    out
}

/// Where the pairs of a run begin and end, and the last letter.
fn ends(run: &str) -> impl Iterator<Item = (usize, usize)> {
    run.char_indices().map(|(at, c)| {
        let second = at + c.len_utf8();
        let next = run[second..].chars().next();
        (at, second + next.map_or(0, char::len_utf8))
    })
}

/// Hands on runs of one kind, folded: a word, or letters of scripts without spaces, for which it says `true`.
fn runs(text: &str, mut each: impl FnMut(&str, bool) -> bool) {
    let mut run = String::new();
    // Of the run: whether it is without spaces, and how many characters it has
    let (mut pairs, mut len) = (false, 0);
    for c in folded(text) {
        let mark = is_combining_mark(c);
        let goes_on = if mark { len > 0 } else { c.is_alphanumeric() };
        // A mark belongs to the letter before it
        let kind = if mark { pairs } else { without_spaces(c) };
        if len > 0 && (!goes_on || kind != pairs) {
            if !each(&run, pairs) {
                return;
            }
            run.clear();
            len = 0;
        }
        if goes_on {
            pairs = kind;
            // Pairs have a length of their own, so a run of them has no need of one
            if pairs || len < LONGEST {
                run.push(c);
            }
            len += 1;
        }
    }
    if len > 0 {
        each(&run, pairs);
    }
}

fn folded(text: &str) -> impl Iterator<Item = char> {
    let taken_apart = text.nfkd().filter(|c| !is_accent(*c) && !is_unseen(*c));
    let small = taken_apart.flat_map(char::to_lowercase);
    // Small letters can come with an accent of their own (`İ`)
    let plain = small.filter(|c| !is_accent(*c)).flat_map(|c| {
        let (one, two) = plain(c);
        [Some(one), two].into_iter().flatten()
    });
    plain.nfc()
}

/// Letters that are another one with a stroke, or two in one, and that Unicode does not take apart.
fn plain(c: char) -> (char, Option<char>) {
    match c {
        'ß' => ('s', Some('s')),
        'æ' => ('a', Some('e')),
        'œ' => ('o', Some('e')),
        'þ' => ('t', Some('h')),
        'ø' => ('o', None),
        'đ' | 'ð' => ('d', None),
        'ł' => ('l', None),
        'ħ' => ('h', None),
        'ı' => ('i', None),
        // The one at the end of a word
        'ς' => ('σ', None),
        c => (c, None),
    }
}

/// Marks that people leave out when they write.
fn is_accent(c: char) -> bool {
    matches!(c,
        '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}'
        // Cyrillic
        | '\u{483}'..='\u{489}'
        // Hebrew points
        | '\u{591}'..='\u{5bd}' | '\u{5bf}' | '\u{5c1}'..='\u{5c2}' | '\u{5c4}'..='\u{5c5}' | '\u{5c7}'
        // Arabic vowels, and the stroke that only makes a word longer
        | '\u{610}'..='\u{61a}' | '\u{640}' | '\u{64b}'..='\u{65f}' | '\u{670}'
        | '\u{6d6}'..='\u{6dc}' | '\u{6df}'..='\u{6e4}' | '\u{6e7}'..='\u{6e8}' | '\u{6ea}'..='\u{6ed}')
}

/// Characters without a look. Some of them count as letters.
fn is_unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e0fff}')
}

fn without_spaces(c: char) -> bool {
    matches!(c,
        // Thai, Lao, Burmese, Khmer
        '\u{e00}'..='\u{eff}' | '\u{1000}'..='\u{109f}' | '\u{1780}'..='\u{17ff}' | '\u{19e0}'..='\u{19ff}'
        | '\u{a9e0}'..='\u{a9ff}' | '\u{aa60}'..='\u{aa7f}'
        // Tai Le, New Tai Lue, Tai Tham, Tai Viet
        | '\u{1950}'..='\u{19df}' | '\u{1a20}'..='\u{1aaf}' | '\u{aa80}'..='\u{aadf}'
        // Japanese and Chinese
        | '\u{3005}'..='\u{3007}' | '\u{3021}'..='\u{3029}' | '\u{3031}'..='\u{3035}' | '\u{3038}'..='\u{303c}'
        | '\u{3040}'..='\u{312f}' | '\u{31a0}'..='\u{31ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}'
        | '\u{f900}'..='\u{faff}' | '\u{1aff0}'..='\u{1b16f}' | '\u{20000}'..='\u{3ffff}')
}

#[cfg(test)]
mod tests;
