use super::*;

fn of(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    words(text, |word| {
        out.push(word.to_owned());
        true
    });
    out
}

fn is(text: &str, expected: &str) {
    assert_eq!(of(text).join(" "), expected, "of {text:?}");
}

fn word(w: &str) -> Asked {
    Asked::Word(w.to_owned())
}

#[test]
fn a_release_name_is_its_words_and_numbers() {
    is("Glass.Road_(2021)-1080p", "glass road 2021 1080p");
    is("  ", "");
    is("don't", "don t");
    is("[Quokkel] S01E02", "quokkel s01e02");
}

#[test]
fn one_word_however_it_is_written() {
    for same in [
        "CAFÉ",
        "café",
        "Cafe\u{301}",
        "ｃａｆｅ",
        "ca\u{200b}fe",
        "ca\u{ad}f\u{feff}e",
        "\u{202e}cafe",
    ] {
        is(same, "cafe");
    }
    is("Straße STRASSE", "strasse strasse");
    is(
        "Ærø Łódź İzmir ılık Þorn Œuvre",
        "aero lodz izmir ilik thorn oeuvre",
    );
    is("ΌΣΟΣ όσος", "οσοσ οσοσ");
    is("Ёлка елка", "елка елка");
    is("ﬁlm x²", "film x2");
}

#[test]
fn hebrew_and_arabic_lose_their_points_and_other_marks_stay() {
    is("שָׁלוֹם", "שלום");
    is("كِتَـاب", "كتاب");
    // A Hindi word keeps its vowel signs and the mark that joins two letters
    is("हिन्दी", "हिन्दी");
    assert_eq!(of("कि").len(), 1);
    assert_ne!(of("कि"), of("की"));
}

#[test]
fn digits_and_letters_of_other_scripts_stay_what_they_are() {
    is("5corn", "5corn");
    assert_ne!(of("\u{430}pple"), of("apple"));
    is("100%25 &amp;", "100 25 amp");
}

#[test]
fn scripts_without_spaces_become_pairs() {
    is("あいう", "あい いう う");
    is("字", "字");
    is("第3話x", "第 3 話 x");
    // Two strokes behind a letter, or half its width, is the same letter; and it is another one without them
    is("か\u{3099}き", "がき き");
    is("ｶﾞｷ", "ガキ キ");
    assert_ne!(of("か"), of("が"));
    assert_eq!(of("ภาษา").len(), 4);
    // Korean is written with spaces
    is("한국어 책", "한국어 책");
}

#[test]
fn what_is_asked_is_in_what_is_found() {
    assert!(asked("Glass Road") == [word("glass"), word("road")]);
    assert!(asked("あいう") == [word("あい"), word("いう")]);
    assert!(asked("あ") == [Asked::Start("あ".into())]);
    assert!(asked(" -!").is_empty());
    // Any part of a run is found by its pairs, side by side
    let all: Vec<char> = "山川海空森林".chars().collect();
    let name = of(&all.iter().collect::<String>());
    for from in 0..all.len() {
        for to in from + 1..=all.len() {
            let asked = asked(&all[from..to].iter().collect::<String>());
            let found = name.windows(asked.len()).any(|there| {
                there.iter().zip(&asked).all(|(there, a)| match a {
                    Asked::Word(w) => there == w,
                    Asked::Start(s) => there.starts_with(s.as_str()),
                })
            });
            assert!(found, "{from}..{to}");
        }
    }
}

#[test]
fn a_word_is_whole_up_to_the_limit_and_cut_behind_it() {
    let (fits, over) = ("é".repeat(LONGEST), "é".repeat(LONGEST + 1));
    is(&fits, &"e".repeat(LONGEST));
    is(&over, &"e".repeat(LONGEST));
    assert!(asked(&over) == asked(&fits));
    // The rest is no word of its own, and the next word is
    is(
        &format!("{}b c", "a".repeat(5_000)),
        &format!("{} c", "a".repeat(LONGEST)),
    );
}

#[test]
fn hostile_names_give_words_of_bounded_length() {
    let marks = "a".to_owned() + &"\u{94d}".repeat(100_000);
    let hostile = [
        "\u{301}".repeat(50_000),
        marks,
        "\u{fdfa}".repeat(20_000),
        "字".repeat(50_000),
        "\u{200b}\u{3164}\u{e0101}".repeat(10_000),
        "\u{e31}".repeat(1_000),
        "a\u{202e}b ".repeat(10_000),
    ];
    for name in hostile {
        for word in of(&name) {
            assert!(!word.is_empty() && word.chars().count() <= LONGEST);
            assert!(!word.contains(char::is_whitespace));
        }
    }
    assert!(of(&"\u{200b}\u{3164}\u{e0101}".repeat(100)).is_empty());
}

/// Whitespace separates the words where the index keeps them, so none may be in one, and folding a word again gives it.
#[test]
fn every_character_gives_words_without_space_that_stay_themselves() {
    for c in '\0'..=char::MAX {
        for word in of(&format!("a{c}b")) {
            assert!(
                !word.contains(|c: char| c.is_whitespace() || c.is_control()),
                "{c:?}"
            );
            if !word.chars().any(without_spaces) {
                assert_eq!(of(&word).concat(), word, "{c:?}");
            }
        }
    }
}

#[test]
fn it_stops_when_told() {
    for text in ["a b c", "あいう"] {
        let mut n = 0;
        words(text, |_| {
            n += 1;
            n < 2
        });
        assert_eq!(n, 2);
    }
}

/// Another version of what this rests on may give other words, and then `VERSION` has to go up.
#[test]
fn the_words_of_this_version_are_known() {
    use sha2::{Digest, Sha256};
    let mut all = Sha256::new();
    for c in '\0'..=char::MAX {
        words(c.encode_utf8(&mut [0; 4]), |word| {
            all.update(word);
            true
        });
        all.update([0]);
    }
    let front: [u8; 8] = *all.finalize().first_chunk().unwrap();
    assert_eq!(
        (VERSION, u64::from_be_bytes(front)),
        (1, 16_559_664_210_195_230_681)
    );
}
