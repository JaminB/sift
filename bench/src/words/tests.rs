use super::*;
use std::collections::{HashMap, HashSet};

fn split(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    tokens(text, |t| out.push(t.to_owned()));
    out
}

#[test]
fn text_is_split_into_words_and_pairs() {
    assert_eq!(
        split("Krazou.S01E02_x264-VR"),
        ["krazou", "s01e02", "x264", "vr"]
    );
    assert_eq!(split("ЖАЦУ (фро)"), ["жацу", "фро"]);
    assert_eq!(split("㐀㐁㐂 a㐃"), ["㐀㐁", "㐁㐂", "a", "㐃"]);
    assert_eq!(split(" .. "), Vec::<String>::new());
}

#[test]
fn every_place_has_a_word_of_its_own_and_common_ones_are_short() {
    for script in [Script::Latin, Script::Cyrillic, Script::Arabic] {
        let words: HashSet<_> = (0..200_000).map(|n| word(script, n)).collect();
        // A few consonants run together the same way
        assert!(words.len() > 190_000, "{}", words.len());
    }
    let han: HashSet<_> = (0..1_000_000).map(|n| word(Script::Han, n)).collect();
    assert_eq!(han.len(), 1_000_000);
    assert!(word(Script::Latin, 5).len() < word(Script::Latin, 7_000_000).len());
}

#[test]
fn words_repeat_along_the_curve() {
    let mut rng = Rng::new(1, 1);
    let mut seen: HashMap<u64, u32> = HashMap::new();
    for _ in 0..200_000 {
        *seen.entry(rank(&mut rng)).or_default() += 1;
    }
    let of = |n| f64::from(seen[&n]);
    // Shifted by 3: the first is about (13/3)^1.05 times as frequent as the eleventh
    let ratio = of(0) / of(10);
    assert!((3.0..7.0).contains(&ratio), "{ratio}");
    let once = seen.values().filter(|n| **n == 1).count();
    assert!(once * 3 > seen.len(), "{once} of {}", seen.len());
}

#[test]
fn chance_repeats_from_its_seed() {
    let draw = |seed, n| Rng::new(seed, n).next();
    assert_eq!(draw(1, 2), draw(1, 2));
    assert_ne!(draw(1, 2), draw(1, 3));
    assert_ne!(draw(1, 2), draw(2, 2));
}
