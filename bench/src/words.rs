//! Seeded chance, and invented words that repeat as words of a language do.

/// SplitMix64: small, fast, and the same on every machine.
pub struct Rng(u64);

impl Rng {
    /// One of its own for each `n`, so that torrent `n` can be made without the ones before it.
    pub fn new(seed: u64, n: u64) -> Self {
        let mut r = Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ n);
        Self(r.next().wrapping_add(n.rotate_left(32)))
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// 0 to 1, without 1.
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1_u64 << 53) as f64
    }

    pub fn below(&mut self, n: u64) -> u64 {
        (self.unit() * n as f64) as u64
    }

    /// From `a` to `b`, both included.
    pub fn from(&mut self, a: u64, b: u64) -> u64 {
        a + self.below(b - a + 1)
    }

    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }

    pub fn pick<'t, T>(&mut self, of: &'t [T]) -> &'t T {
        &of[self.below(of.len() as u64) as usize]
    }

    pub fn normal(&mut self) -> f64 {
        let r = (-2.0 * (1.0 - self.unit()).ln()).sqrt();
        r * (std::f64::consts::TAU * self.unit()).cos()
    }
}

/// How many different words a script has at most. Far more than a run draws, so new ones keep coming, as they do in names.
const VOCABULARY: f64 = 8e6;
/// The exponent of Zipf's law, a little over 1 as in most languages.
const ZIPF: f64 = 1.05;

/// The place of a word in the list ordered by frequency, from 0.
fn rank(rng: &mut Rng) -> u64 {
    // The curve is taken as continuous and shifted by 2 (Mandelbrot), or one word would be a tenth of everything
    let (a, s) = (3.0_f64, 1.0 - ZIPF);
    let (low, high) = (a.powf(s), (a + VOCABULARY).powf(s));
    ((low + rng.unit() * (high - low)).powf(1.0 / s) - a) as u64
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Script {
    Latin,
    Cyrillic,
    Han,
    Arabic,
}

// Syllables that make up no words anybody knows. The Chinese ones are the rare characters of extension A
const LATIN: ([&str; 14], [&str; 7]) = (
    [
        "v", "z", "x", "w", "j", "r", "kr", "vr", "zw", "br", "bl", "fl", "pl", "dr",
    ],
    ["a", "e", "i", "o", "u", "ei", "ou"],
);
const CYRILLIC: ([&str; 14], [&str; 7]) = (
    [
        "ж", "ц", "ф", "щ", "ш", "р", "жр", "фр", "цв", "вл", "зр", "фл", "шл", "вр",
    ],
    ["а", "э", "и", "о", "у", "ю", "я"],
);
const ARABIC: ([&str; 14], [&str; 7]) = (
    [
        "ظ", "ض", "غ", "ذ", "ث", "خ", "ط", "ز", "ش", "ق", "ص", "ع", "ف", "ج",
    ],
    ["ا", "و", "ي", "ار", "ور", "ير", "ال"],
);

/// The word at a place of the list: always the same, common ones short.
pub fn word(script: Script, rank: u64) -> String {
    let (consonants, vowels) = match script {
        Script::Latin => LATIN,
        Script::Cyrillic => CYRILLIC,
        Script::Arabic => ARABIC,
        Script::Han => return han(rank),
    };
    let (mut syllables, mut size, mut n) = (2, 98 * 98, rank);
    while n >= size {
        n -= size;
        size *= 98;
        syllables += 1;
    }
    // Neighbours in the list are not neighbours in the alphabet. 98 is 2 x 7 x 7, so any other prime will do
    n = n.wrapping_mul(1_000_003) % size;
    let mut out = String::new();
    for _ in 0..syllables {
        out += consonants[(n % 14) as usize];
        out += vowels[(n / 14 % 7) as usize];
        n /= 98;
    }
    out
}

/// Two characters, or three for the rarer ones.
fn han(rank: u64) -> String {
    const CHARS: u64 = 6_000;
    let at = |n: u64| char::from_u32(0x3400 + n as u32).expect("in extension A");
    // The common characters come in many words
    let (first, rest) = (rank % 77, rank / 77);
    let mut out = String::from(at(first * 7));
    out.push(at((rest.wrapping_mul(1_009) + 13) % CHARS));
    if rest >= CHARS {
        out.push(at(rest / CHARS));
    }
    out
}

pub fn draw(rng: &mut Rng, script: Script) -> String {
    word(script, rank(rng))
}

/// What is searched: runs of letters and digits in small letters, and overlapping pairs in scripts written without spaces
/// (SPEC 8.7). Both engines get this list and split it at the spaces, so they search the same words. Marks are not taken
/// off yet (#36): that costs both the same.
pub fn tokens(text: &str, mut each: impl FnMut(&str)) {
    for run in text.split(|c: char| !c.is_alphanumeric()) {
        if run.is_ascii() {
            if !run.is_empty() {
                each(&run.to_ascii_lowercase());
            }
            continue;
        }
        let small = run.to_lowercase();
        let mut start = 0;
        let mut dense = None;
        for (at, c) in small.char_indices() {
            if dense.is_some_and(|d| d != is_dense(c)) {
                part(&small[start..at], dense == Some(true), &mut each);
                start = at;
            }
            dense = Some(is_dense(c));
        }
        part(&small[start..], dense == Some(true), &mut each);
    }
}

fn part(text: &str, dense: bool, each: &mut impl FnMut(&str)) {
    let ends: Vec<usize> = text.char_indices().map(|(at, _)| at).skip(1).collect();
    if !dense || ends.is_empty() {
        return each(text);
    }
    let after = ends.iter().copied().skip(1).chain([text.len()]);
    let starts = [0].into_iter().chain(ends.iter().copied());
    for (from, to) in starts.zip(after) {
        each(&text[from..to]);
    }
}

fn is_dense(c: char) -> bool {
    matches!(c, '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{0e00}'..='\u{0eff}')
}

#[cfg(test)]
mod tests;
