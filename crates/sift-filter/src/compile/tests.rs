//! Every word here is invented.

use super::*;
use crate::engine::Engine;
use crate::rules::MAX_RULES;
use sift_core::info::{Filter, Place};
use std::sync::Arc;

const SET: Set = Set {
    key: [9; 32],
    version: 7,
    oldest: [0, 0, 1],
};

fn made(lines: &str, ordinary: &str) -> Result<Compiled, Vec<Fault>> {
    compile(&[lines.as_bytes()], ordinary.as_bytes(), &SET)
}

fn engine(made: &Compiled) -> Engine {
    let rules = RuleSet::load(&made.file, SET.oldest).expect("a rule set");
    Engine::new(Arc::new(rules))
}

fn refuses(e: &mut Engine, name: &str) -> bool {
    e.read(Place::Name, [name.as_bytes(); 5]);
    !e.passes()
}

/// What is wrong with an entry of this kind, if anything is.
fn fault(kind: &str, pattern: &str) -> Option<Why> {
    let faults = made(&format!("a-1\tmarble\t{kind}\t{pattern}\n"), "").err()?;
    assert_eq!(faults.len(), 1);
    let (id, line) = (faults[0].id.as_deref(), At::Line { file: 1, line: 1 });
    // Some are only seen when all is put together
    assert!(faults[0].at == At::Set && id.is_none() || (id, faults[0].at) == (Some("a-1"), line));
    Some(faults[0].why)
}

/// An entry, names it has to refuse, and names it has to let through.
#[track_caller]
fn check(kind: &str, pattern: &str, refused: &[&str], kept: &[&str]) {
    let made = made(&format!("a-1\tmarble\t{kind}\t{pattern}"), "");
    let made = made.unwrap_or_else(|f| panic!("{pattern}: {f:?}"));
    let mut e = engine(&made);
    for name in refused {
        assert!(refuses(&mut e, name), "{pattern}: {name} passes");
    }
    for name in kept {
        assert!(!refuses(&mut e, name), "{pattern}: {name} is refused");
    }
}

#[test]
fn words_and_phrases_are_matched_whole() {
    check(
        "word",
        "Quökkel",
        &["a.quokkel.b", "QU0KKEL", "quok kel"],
        &["quokkels", "quokke", "qu ok kel"],
    );
    check(
        "phrase",
        "zorb blick",
        &["my_zorb-blick", "zorb (blick)"],
        &["zorbblick", "blick zorb", "zorb a blick", "zorb blicks"],
    );
    // Each letter is a token there
    check(
        "word",
        "夭夬夯",
        &["a夭夬夯b", "夭.夬.夯"],
        &["夭夬", "夬夭夯"],
    );
}

#[test]
fn every_sign_of_a_glob_means_what_it_should() {
    for (pattern, refused, kept) in [
        (
            "zorb(el|ix)",
            &["zorbel", "a zorbix b"][..],
            &["zorb", "zorbe", "zorbelix", "el"][..],
        ),
        ("quok|tazzig", &["quok", "tazzig"], &["quoktazzig", "quo"]),
        ("zorbl?", &["zorb", "zorbl"], &["zorbll", "zor", "zorbla"]),
        (
            "zorb(ix)?el",
            &["zorbel", "zorbixel"],
            &["zorbixixel", "zorbiel"],
        ),
        ("zorb#", &["zorb0", "zorb9"], &["zorb", "zorb10", "zorbx"]),
        ("zorb#?", &["zorb", "zorb5"], &["zorb55"]),
        (
            "zorb ?blick",
            &["zorb.blick", "zorbblick"],
            &["zorb x blick"],
        ),
        (
            "zorb*",
            &["zorb", "a.zorbel.b", "zorb9"],
            &["xzorb", "zor", "zo rbel"],
        ),
        ("*zorb", &["zorb", "a xzorb b"], &["zorbx", "zorba zor"]),
        ("*zorb*", &["zorb", "xzorbx"], &["zor", "xzo.rbx"]),
        (
            "zorb*blick",
            &["zorbblick", "zorbxblick", "zorbblickblick"],
            &[
                "zorb blick",
                "zorblick",
                "xzorbblick",
                "zorbblicks",
                "blickzorb",
            ],
        ),
        ("zorb**", &["zorbel"], &["xzorb"]),
        ("zorb\\el", &["zorbel"], &["zorb"]),
        ("(zorb|quok*) ?", &[], &[]),
    ] {
        if refused.is_empty() {
            // The space would stand at the edge
            assert_eq!(fault("glob", pattern), Some(Why::Spaces));
        } else {
            check("glob", pattern, refused, kept);
        }
    }
}

/// It goes the same way as a name.
#[test]
fn patterns_are_normalised_as_names_are() {
    // Cyrillic letters that look like others, capitals, accents, two letters for one
    for pattern in [
        "zоrb",
        "ZORB",
        "zórb",
        "zo\u{301}rb",
        "ｚｏｒｂ",
        "zo\u{200b}rb",
    ] {
        for kind in ["word", "glob"] {
            check(kind, pattern, &["zorb", "ZÖRB", "z0rb"], &["zrb", "zxrb"]);
        }
    }
    check("glob", "zorß*", &["zorssel", "zorßel"], &["zorsel"]);
    // A digit is a digit, and a name with that digit has a reading in which it is one
    check("glob", "z0rb*", &["z0rbel"], &["zorbel"]);
    // Vowel signs are kept
    check("glob", "कखगि*", &["कखगिब"], &["कखगब"]);
}

#[test]
fn what_cannot_be_said_exactly_fails() {
    // SPEC 13
    assert_eq!((MAX_ALTERNATIVES, MAX_PATTERN, MAX_ID), (4_096, 1_024, 32));
    assert_eq!(MAX_ALL_ALTERNATIVES, 240_000);
    use BadRule::*;
    let rule = |why| Some(Why::Rule(why));
    let most = "(ab|cd)".repeat(12);
    let long = "z".repeat(MAX_PATTERN);
    let z = |n: usize| "z".repeat(n);
    for (kind, pattern, why) in [
        // Fixed text beside a wildcard
        ("glob", "zor*", None),
        ("glob", "zo*", rule(WindowLength)),
        ("glob", "*zo", rule(WindowLength)),
        ("glob", "zorb*bl", rule(WindowLength)),
        ("glob", "zorb(el)?*zo", rule(WindowLength)),
        ("glob", "*", rule(NoText)),
        ("glob", "zorb|*", rule(NoText)),
        ("glob", &format!("{}*", z(64)), None),
        ("glob", &format!("{}*", z(65)), rule(WindowLength)),
        // Without one a text may be as short as it likes
        ("word", "z", None),
        // Windows
        ("glob", "*abc*def*ghi*jkl*", None),
        ("glob", "*abc*def*ghi*jkl*mno*", rule(ChainLength)),
        ("glob", "夭夬夯*", rule(WindowOfWords)),
        // Three characters are what a reader sees: neither the letters of a syllable nor vowel signs
        ("glob", "한*", rule(WindowLength)),
        ("glob", "한한*", rule(WindowLength)),
        ("glob", "한한한*", None),
        ("glob", "\u{1112}\u{1161}\u{11ab}*", rule(WindowLength)),
        ("glob", "कि*", rule(WindowLength)),
        ("glob", "*खगि", rule(WindowLength)),
        ("glob", "कखगि*", None),
        // Alternatives
        ("glob", &most, None),
        ("glob", &format!("{most}|quokkel"), Some(Why::Alternatives)),
        ("glob", &format!("{}quok", "z?".repeat(12)), None),
        (
            "glob",
            &format!("{}quok", "z?".repeat(13)),
            Some(Why::Alternatives),
        ),
        ("glob", "###", None),
        ("glob", "####", Some(Why::Alternatives)),
        ("glob", &"#".repeat(200), Some(Why::Alternatives)),
        // Length
        ("glob", &long, rule(LongText)),
        ("glob", &format!("{long}z"), Some(Why::LongPattern)),
        ("word", &z(128), None),
        ("word", &z(129), rule(LongText)),
        ("phrase", "a b c d e f g h", None),
        ("phrase", "a b c d e f g h i", rule(LongSequence)),
        // A wildcard and several words
        ("glob", "zorb* blick", Some(Why::WildcardInPhrase)),
        ("glob", "zorb *", Some(Why::WildcardInPhrase)),
        ("glob", "zorb( blick)?ix*", Some(Why::WildcardInPhrase)),
        // What has no hash
        ("glob", "zorb+", Some(Why::Repeated)),
        ("glob", "(zorb)+", Some(Why::Repeated)),
        // Grammar
        ("glob", "(zorb(el)?)", Some(Why::Nested)),
        ("glob", "(zorb", Some(Why::Syntax)),
        ("glob", "zorb)", Some(Why::Syntax)),
        ("glob", "zorb()", Some(Why::Syntax)),
        ("glob", "(zorb|)", Some(Why::Syntax)),
        ("glob", "zorb|", Some(Why::Syntax)),
        ("glob", "|zorb", Some(Why::Syntax)),
        ("glob", "zorb||quok", Some(Why::Syntax)),
        ("glob", "?zorb", Some(Why::Syntax)),
        ("glob", "zorb??", Some(Why::Syntax)),
        ("glob", "zorb*?", Some(Why::Syntax)),
        ("glob", "(?zorb)", Some(Why::Syntax)),
        ("glob", "zorb\\", Some(Why::Syntax)),
        // Alternatives that are nothing
        ("glob", "z?", Some(Why::Nothing)),
        ("glob", "(zorb)?", Some(Why::Nothing)),
        // Spaces
        ("glob", "zorb  blick", Some(Why::Spaces)),
        ("glob", " zorb", Some(Why::Spaces)),
        ("glob", "zorb (quok)? blick", Some(Why::Spaces)),
        ("phrase", "zorb blick ", Some(Why::Spaces)),
        ("phrase", "zorb  blick", Some(Why::Spaces)),
        // What the plain form drops, or makes a space of
        ("glob", "zorb-blick", Some(Why::Separator)),
        ("glob", "zorb\\*", Some(Why::Separator)),
        // One character with a full stop, a bracket or a fraction bar in it
        ("glob", "zorb⒈*", Some(Why::Separator)),
        ("word", "zorb⑴", Some(Why::Separator)),
        ("phrase", "zorb ½", Some(Why::Separator)),
        // Letters that are drawn like another one: Greek capitals, also with accents, and forms of `s` and `c`
        ("word", "ΝOXE", Some(Why::TwoLooks)),
        ("glob", "zorb(Η|quok)", Some(Why::TwoLooks)),
        ("phrase", "zorb Υel", Some(Why::TwoLooks)),
        ("word", "zorbΉ", Some(Why::TwoLooks)),
        ("word", "zorbΎ", Some(Why::TwoLooks)),
        ("word", "Υ\u{301}zorb", Some(Why::TwoLooks)),
        ("word", "zorbſ", Some(Why::TwoLooks)),
        ("glob", "zorb\\ϲ*", Some(Why::TwoLooks)),
        ("word", "Ϲzorb", Some(Why::TwoLooks)),
        ("word", "nzorbhy", None),
        ("glob", "zorb\\ blick", Some(Why::Separator)),
        ("glob", "z%6frb", Some(Why::Separator)),
        ("word", "zorb*", Some(Why::Separator)),
        ("word", "zorb++", Some(Why::Separator)),
        ("phrase", "zorb's blick", Some(Why::Separator)),
        ("word", "&#122;orb", Some(Why::Separator)),
        ("word", "$orb", rule(Signs)),
        ("glob", "zorb!*", rule(Signs)),
        ("word", "zorb|quok", rule(Signs)),
        // Marks
        ("word", "\u{301}zorb", Some(Why::Mark)),
        ("phrase", "zorb \u{93f}क", Some(Why::Mark)),
        ("glob", "कखग*\u{93f}कखग", Some(Why::Mark)),
        ("glob", "*\u{301}zorb", Some(Why::Mark)),
        // This one changes places with others behind the same letter
        ("glob", "కఖగ\u{c55}*", Some(Why::Mark)),
        ("glob", "కఖగ\u{c55}", None),
        // Kinds
        ("word", "zorb blick", Some(Why::NotOneWord)),
        ("phrase", "zorb", Some(Why::NotAPhrase)),
        ("word", "", Some(Why::NoPattern)),
        ("phrase", "", Some(Why::NoPattern)),
        ("glob", "", Some(Why::NoPattern)),
        ("Glob", "zorb", Some(Why::Kind)),
        ("run", "zorb", Some(Why::Kind)),
        ("", "zorb", Some(Why::Kind)),
    ] {
        assert_eq!(fault(kind, pattern), why, "{kind} {pattern}");
    }
}

#[test]
fn the_file_is_read_line_by_line_and_nothing_is_passed_over() {
    let one = "a-1\tmarble\tword\tzorb";
    let two = "b_2.x\tmarble\tphrase\tquok vel";
    let file = |text: &[u8]| compile(&[text], b"", &SET);
    let fine = file(format!("{one}\n{two}\n").as_bytes()).ok().unwrap();
    assert_eq!((fine.report.entries, fine.report.rules), (2, 2));
    for same in [
        format!("{one}\n{two}"),
        format!("{one}\r\n{two}\r\n"),
        format!("\u{feff}{one}\r\n{two}\n"),
    ] {
        assert!(file(same.as_bytes()).ok().unwrap().file == fine.file);
    }
    let line = |line| At::Line { file: 1, line };
    let of = |id: &str| Some(id.to_owned());
    let long = "z".repeat(MAX_ID);
    for (text, at, id, why) in [
        (format!("{one}\n\n{two}"), 2, None, Why::Columns),
        (format!("{one}\n\n"), 2, None, Why::Columns),
        ("# zorb".to_owned(), 1, None, Why::Columns),
        ("a-1\tword\tzorb".to_owned(), 1, None, Why::Columns),
        (format!("{one}\t"), 1, None, Why::Columns),
        (format!("{one}\n{one}"), 2, of("a-1"), Why::SameId),
        ("\tm\tword\tzorb".to_owned(), 1, None, Why::Id),
        ("zorb blick\tm\tword\tzorb".to_owned(), 1, None, Why::Id),
        ("zörb\tm\tword\tzorb".to_owned(), 1, None, Why::Id),
        (format!("{long}z\tm\tword\tzorb"), 1, None, Why::Id),
        (format!("{long}\tm\twort\tzorb"), 1, of(&long), Why::Kind),
        ("a\t\tword\tzorb".to_owned(), 1, of("a"), Why::NoSource),
        ("a\t \tword\tzorb".to_owned(), 1, of("a"), Why::NoSource),
        ("a\tm\tword\tzorb\rb".to_owned(), 1, None, Why::Control),
        ("a\tm\tword\tzorb\r".to_owned(), 1, None, Why::Control),
        ("a\tm\tword\tzo\0rb".to_owned(), 1, None, Why::Control),
        (String::new(), 1, None, Why::NoEntries),
        ("\u{feff}".to_owned(), 1, None, Why::NoEntries),
        // Only the first mark is one of the file
        (format!("\u{feff}\u{feff}{one}"), 1, None, Why::Id),
    ] {
        let faults = file(text.as_bytes()).err().unwrap();
        assert_eq!(
            faults,
            [Fault {
                at: line(at),
                id,
                why
            }],
            "{text:?}"
        );
    }
    let bad = [one.as_bytes(), b"\nb\tm\tword\tzorb\xff\n"].concat();
    let faults = file(&bad).err().unwrap();
    assert_eq!((faults[0].at, faults[0].why), (line(2), Why::NotUtf8));
    let wide: Vec<u8> = one.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(file(&wide).err().unwrap()[0].why, Why::Control);
}

#[test]
fn several_files_are_one_set() {
    let one = b"a\tmarble\tword\tzorb\n";
    let two = b"b\tmoss\tword\tquok\n";
    let both = compile(&[one, two], b"", &SET).ok().unwrap();
    let mut e = engine(&both);
    assert!(refuses(&mut e, "zorb") && refuses(&mut e, "quok"));
    // The same text twice is one rule
    let again = b"b\tmoss\tglob\t(zorb|z\xc3\xb6rb)\n";
    let made = compile(&[one, again], b"", &SET).ok().unwrap();
    assert_eq!((made.report.entries, made.report.rules), (2, 1));
    let place = |file, line| At::Line { file, line };
    let faults = compile(&[one, one, b""], b"", &SET).err().unwrap();
    let said: Vec<_> = faults.iter().map(|f| (f.at, f.why)).collect();
    let wanted = [(place(2, 1), Why::SameId), (place(3, 1), Why::NoEntries)];
    assert_eq!(said, wanted);
    let none = compile(&[], b"", &SET).err().unwrap();
    let why = Why::Rule(BadRule::Empty);
    assert_eq!((none[0].at, none[0].why), (At::Set, why));
}

/// One bad entry is enough, whatever else is there, and every bad one is named.
#[test]
fn every_fault_is_said_at_once_and_none_says_the_text() {
    let lines = "a-1\tmarble\tword\tzorb\n\
                 a-2\tmarble\tglob\tquokkel*vo\n\
                 a-3\tmarble\tword\tta$$ig\n\
                 quokkel mimble\n\
                 a 5\tmarble\tword\tquokkel\n\
                 a-6\tmarble\tquokkel\tmimble\n\
                 a-7\tquokkel\tword\t\n";
    let faults = made(lines, "").err().unwrap();
    let said: Vec<String> = faults.iter().map(Fault::to_string).collect();
    assert_eq!(
        said,
        [
            "file 1, line 2, id a-2: its fixed text is too short or too long",
            "file 1, line 3, id a-3: it has a sign that can stand for a letter",
            "file 1, line 4: a line has an id, a source, a kind and a pattern, with one tab between them",
            "file 1, line 5: an id has 1 to 32 ASCII letters, digits, '-', '_' and '.'",
            "file 1, line 6, id a-6: the kind is none of word, phrase and glob",
            "file 1, line 7, id a-7: the pattern is empty",
        ]
    );
    let all = format!("{faults:?} {faults:#?} {}", said.concat());
    for word in ["quokk", "mimb", "ta$$", "marble", "zorb"] {
        assert!(!all.contains(word), "{word}");
    }
}

#[test]
fn every_reason_has_words_of_its_own() {
    let all = [
        Why::NotUtf8,
        Why::NoEntries,
        Why::NoWords,
        Why::Columns,
        Why::Control,
        Why::Id,
        Why::SameId,
        Why::NoSource,
        Why::Kind,
        Why::NoPattern,
        Why::LongPattern,
        Why::NotOneWord,
        Why::NotAPhrase,
        Why::Separator,
        Why::TwoLooks,
        Why::Spaces,
        Why::Mark,
        Why::Syntax,
        Why::Nested,
        Why::Repeated,
        Why::Alternatives,
        Why::AllAlternatives,
        Why::Nothing,
        Why::WildcardInPhrase,
        Why::Rule(BadRule::Signs),
        Why::Unusable(Unusable::Damaged),
    ];
    let said: BTreeSet<String> = all.iter().map(Why::to_string).collect();
    assert_eq!(said.len(), all.len());
    assert!(
        Why::Alternatives
            .to_string()
            .contains(&MAX_ALTERNATIVES.to_string())
    );
    let all_together = Why::AllAlternatives.to_string();
    assert!(all_together.contains(&MAX_ALL_ALTERNATIVES.to_string()));
    assert!(Why::Id.to_string().contains(&MAX_ID.to_string()));
    let fault = |at| Fault {
        at,
        id: None,
        why: Why::NotUtf8,
    };
    assert_eq!(
        fault(At::Words).to_string(),
        "the ordinary words: this is not UTF-8"
    );
    assert_eq!(
        fault(At::Set).to_string(),
        "the rules together: this is not UTF-8"
    );
}

/// SPEC 4.2: a word that two ordinary ones make is not looked for in neighbours.
#[test]
fn what_two_ordinary_words_make_is_marked() {
    let ordinary = "\u{feff}Quok\r\nkel\nmim-ble\n$orb\n\nzorb\nfé\nx\n";
    let lines = "a\tm\tword\tquokkel\n\
                 b\tm\tglob\t(quok|vel)(kel|tir)\n\
                 c\tm\tword\tquokki\n\
                 d\tm\tglob\tquokkel*\n\
                 e\tm\tphrase\tquok kel\n\
                 f\tm\tword\tze\n\
                 g\tm\tword\tmimble\n\
                 h\tm\tword\tzorbfe\n\
                 i\tm\tglob\tzo|quokki\n\
                 k\tm\tword\txzorb\n";
    let made = made(lines, ordinary).ok().unwrap();
    assert_eq!(made.report.words, 5);
    // The first word of `k` has one letter
    assert_eq!(made.report.marked, ["a", "b", "h", "k"]);
    assert_eq!(made.report.windows, ["d"]);
    // Not only of the last alternative
    assert_eq!(made.report.short, ["f", "i"]);
    let without = "a\tm\tword\tquokkel\nb\tm\tglob\t(quok|vel)(kel|tir)\nc\tm\tword\tquokki";
    let with = compile(&[without.as_bytes()], ordinary.as_bytes(), &SET);
    let mut e = engine(&with.ok().unwrap());
    // Marked is only the one text, not the entry
    for (name, refused) in [
        ("quokkel", true),
        ("quok kel", false),
        ("q u o k k e l", true),
        ("vel kel", true),
        ("quok tir", true),
        ("quok ki", true),
    ] {
        assert_eq!(refuses(&mut e, name), refused, "{name}");
    }
    let bad = compile(&[b"a\tm\tword\tzorb"], b"quok\n\xff\n", &SET);
    let bad = bad.err().unwrap();
    assert_eq!((bad[0].at, bad[0].why), (At::Words, Why::NotUtf8));
}

/// What a rule writer should look at again. Each entry is named once, whichever of its alternatives it is.
#[test]
fn what_many_names_hold_by_accident_is_named() {
    let entries = [
        ("short", "phrase", "a b"),
        ("short", "phrase", "ze ba"),
        ("short", "word", "夭夬"),
        ("short", "glob", "ze|zorb"),
        ("short", "word", "한한"),
        ("", "word", "夭夬夭"),
        ("", "phrase", "zorb ze"),
        ("", "word", "한한한"),
        ("digits", "glob", "###"),
        ("digits", "glob", "zorb|7531"),
        ("digits", "phrase", "2020 777"),
        ("digits", "glob", "##7*777"),
        ("digits", "word", "７７７"),
        ("", "glob", "zorb###"),
        ("latin", "word", "zоrb"),
        ("latin", "glob", "zorb|quö*"),
        ("latin", "word", "ｚｏｒｂ"),
        ("", "word", "жzorb"),
        ("", "word", "ZORB"),
        // Not only of the last alternative
        ("digits", "glob", "7531|zorb"),
        ("latin", "glob", "zоrb|zorb"),
    ];
    let lines = entries.iter().enumerate();
    let lines = lines.map(|(n, (_, kind, pattern))| format!("e{n}\tm\t{kind}\t{pattern}\n"));
    let report = made(&lines.collect::<String>(), "").ok().unwrap().report;
    let ids = |what: &str| -> Vec<String> {
        let of = entries.iter().enumerate().filter(|(_, e)| e.0 == what);
        of.map(|(n, _)| format!("e{n}")).collect()
    };
    assert_eq!(report.short, ids("short"));
    let mut latin = ids("latin");
    // Written with wide digits
    latin.insert(0, "e12".to_owned());
    assert_eq!((report.digits, report.latin), (ids("digits"), latin));
}

#[test]
fn a_list_without_a_word_is_a_mistake() {
    let line = "a\tm\tword\tzorb";
    for empty in ["", "\u{feff}"] {
        assert_eq!(made(line, empty).ok().unwrap().report.words, 0);
    }
    for bad in ["\n", "$orb\n", "zorb blick\nquok-vel\n", "\u{feff}\r\n"] {
        let faults = made(line, bad).err().unwrap();
        assert_eq!((faults[0].at, faults[0].why), (At::Words, Why::NoWords));
    }
    assert_eq!(made(line, "zorb blick\nquok").ok().unwrap().report.words, 1);
}

/// Those that took the most of the limit are named, whichever entry was the last.
#[test]
fn what_is_wrong_with_all_together_names_who_brought_it() {
    let ids = |lines: &str, why: Why| -> Vec<String> {
        let faults = made(lines, "").err().unwrap();
        assert!(faults.iter().all(|f| f.why == why), "{faults:?}");
        faults.into_iter().map(|f| f.id.unwrap()).collect()
    };
    // One length more than there may be. Each counts three times
    let z = |n: usize| "z".repeat(n + 2);
    let glob = |n: usize| format!("a{n}\tm\tglob\t*{}*\n", z(n));
    let mut lines: String = (1..14).map(glob).collect();
    lines += &format!("b\tm\tglob\t*({}|{}|{})*\n", z(14), z(15), z(16));
    assert!(made(&lines, "").is_ok());
    lines += "none\tm\tword\tzorb\nc\tm\tglob\tquokkel*\nlater\tm\tword\tquok\n";
    let why = Why::Rule(BadRule::TooManyLengths);
    assert_eq!(ids(&lines, why), ["b", "a1", "a2", "a3", "a4"]);
    let first = &made(&lines, "").err().unwrap()[0];
    assert_eq!(
        first.to_string(),
        "file 1, line 14, id b: their fixed texts have too many different lengths"
    );
    // Texts beside wildcards, and beginnings of chains
    let few = "a\tm\tglob\tzorb#*\nb\tm\tglob\t*zorb*ve(l|k|m|n)###*\n";
    assert!(made(few, "").is_ok());
    let more = format!("{few}c\tm\tglob\t*mimble*ve(l|k|m|n)###*\n");
    // The same ends once more take nothing
    assert!(made(&more, "").is_ok());
    let many = format!("{more}d\tm\tword\tquok\ne\tm\tglob\tblick###*\n");
    let why = Why::Rule(BadRule::TooManyPartial);
    assert_eq!(ids(&many, why), ["b", "e", "a", "c"]);
    let few = "a\tm\tglob\t*zorb##*vel*\nb\tm\tglob\t*zorb##*vek*\nc\tm\tglob\t*vel*quok*\n";
    let stems = |more: &str| format!("{few}d\tm\tglob\t*zorb{more}*vel*\n");
    assert!(made(&stems("#7#"), "").is_ok());
    let why = Why::Rule(BadRule::TooManyStems);
    assert_eq!(ids(&stems("###"), why), ["d", "a", "c"]);
}

/// The example of SPEC 4.3.
#[test]
fn entries_with_the_same_end_fit_together() {
    let entry = |n: usize| {
        let word: String = [n / 5, n % 5]
            .map(|i| ["zo", "ve", "qui", "ta", "bli", "mu"][i])
            .concat();
        format!("e{n}\tm\tglob\t*{word:x<6}*(vel|vek|vem|ven)###*\n")
    };
    let mut lines: String = (0..28).map(entry).collect();
    assert_eq!(made(&lines, "").err(), None);
    lines += &entry(28);
    assert!(made(&lines, "").is_err());
}

/// The same text again takes no room, and time all the same.
#[test]
fn all_entries_together_have_only_so_many_alternatives() {
    let same = "(z|z)".repeat(12);
    let entry = |n: usize| format!("e{n}\tm\tglob\t{same}\n");
    let most = MAX_ALL_ALTERNATIVES / 4_096;
    let mut lines: String = (0..most).map(entry).collect();
    let left = MAX_ALL_ALTERNATIVES % 4_096;
    assert_eq!(left, 128 * 19);
    let rest = "(z|z)".repeat(7) + "(" + &"z|".repeat(18) + "z)";
    lines += &format!("rest\tm\tglob\t{rest}\n");
    assert!(made(&lines, "").is_ok());
    let faults = made(&(lines + "last\tm\tword\tzorb\n"), "").err().unwrap();
    assert_eq!(faults.len(), MAX_BLAMED);
    assert!(faults.iter().all(|f| f.why == Why::AllAlternatives));
    assert_eq!(faults[4].id.as_deref(), Some("e4"));
}

/// It ends at the entry that is one too many, before all the others take memory.
#[test]
fn there_are_only_so_many_rules() {
    let letter = |n: usize| char::from(b'a' + (n % 26) as u8);
    let line = |n: usize| {
        let word: String = [n / 676, n / 26, n].map(letter).iter().collect();
        format!("e{n}\tm\tglob\t{word}###\n")
    };
    let most = MAX_RULES / 1_000;
    let mut lines: String = (0..most).map(line).collect();
    let made_all = made(&lines, "").ok().unwrap();
    assert_eq!(made_all.report.rules, MAX_RULES);
    lines.push_str("last\tm\tword\tzorb\nmore\tm\tword\tta$$ig\n");
    let faults = made(&lines, "").err().unwrap();
    // Not that of the last line, which was never read
    assert_eq!(faults.len(), MAX_BLAMED);
    assert_eq!(faults[0].id.as_deref(), Some("e0"));
    assert!(faults.iter().all(|f| f.why == Why::Rule(BadRule::TooMany)));
}

#[test]
fn the_file_says_what_it_was_told() {
    let line = "a\tm\tword\tzorb";
    let first = made(line, "").ok().unwrap().file;
    assert!(first == made(line, "").ok().unwrap().file);
    assert_eq!(RuleSet::load(&first, [0, 0, 1]).unwrap().version(), 7);
    assert!(RuleSet::load(&first, [0, 0, 0]).is_err());
    let other = Set {
        key: [8; 32],
        ..SET
    };
    assert!(compile(&[line.as_bytes()], b"", &other).ok().unwrap().file != first);
    let has = |file: &[u8], word: &[u8]| file.windows(word.len()).any(|w| w == word);
    assert!(!has(&first, b"zorb") && has(b"a zorb", b"zorb"));
}

/// Every answer of a compiled entry against one that is worked out from the pattern as it is written, by trying
/// everything. Nothing here is shared with the compiler, only the normaliser, whose forms of a name are what both read.
mod reference {
    use super::*;

    /// What the letters of the generated patterns are in a name's form.
    fn plain(c: char) -> String {
        match c {
            'é' => "e".to_owned(),
            // Cyrillic
            'о' => "o".to_owned(),
            'ß' => "ss".to_owned(),
            c => c.to_string(),
        }
    }

    type Then<'a> = &'a mut dyn FnMut(&[char]) -> bool;

    /// Whether some beginning of `text` is one of the alternatives, so that what is left suits `then`.
    fn any(pattern: &[char], text: &[char], stars: bool, then: Then) -> bool {
        let (mut depth, mut from) = (0, 0);
        for at in 0..=pattern.len() {
            match pattern.get(at) {
                Some('(') => depth += 1,
                Some(')') => depth -= 1,
                None | Some('|') if depth == 0 => {
                    if row(&pattern[from..at], text, stars, then) {
                        return true;
                    }
                    from = at + 1;
                }
                _ => {}
            }
        }
        false
    }

    fn row(pattern: &[char], text: &[char], stars: bool, then: Then) -> bool {
        let Some((first, rest)) = pattern.split_first() else {
            return then(text);
        };
        if *first == '*' {
            let word = text.iter().take_while(|c| **c != ' ').count();
            return stars && (0..=word).any(|n| row(rest, &text[n..], stars, then));
        }
        let (inside, rest) = match first {
            '(' => {
                let end = rest.iter().position(|c| *c == ')').unwrap();
                (Some(&rest[..end]), &rest[end + 1..])
            }
            _ => (None, rest),
        };
        let (rest, may_miss) = match rest {
            ['?', rest @ ..] => (rest, true),
            rest => (rest, false),
        };
        if may_miss && row(rest, text, stars, then) {
            return true;
        }
        match (inside, first) {
            (Some(inside), _) => any(inside, text, stars, &mut |left| {
                row(rest, left, stars, then)
            }),
            (None, '#') => match text {
                ['0'..='9', left @ ..] => row(rest, left, stars, then),
                _ => false,
            },
            (None, c) => {
                let wanted: Vec<char> = plain(*c).chars().collect();
                let left = text.strip_prefix(&wanted[..]);
                left.is_some_and(|left| row(rest, left, stars, then))
            }
        }
    }

    fn is(pattern: &str, text: &str, stars: bool) -> bool {
        let pattern: Vec<char> = pattern.chars().collect();
        let text: Vec<char> = text.chars().collect();
        any(&pattern, &text, stars, &mut <[char]>::is_empty)
    }

    /// SPEC 4.2: whole words, in any reading. Two neighbours are also one word, unless both are ordinary, and so are
    /// single letters in a row; but no wildcard looks into those.
    fn finds(pattern: &str, name: &str, ordinary: &[&str]) -> bool {
        let mut n = Normaliser::new();
        n.read(name.as_bytes()).forms.iter().any(|form| {
            let tokens: Vec<&str> = form.tokens().collect();
            (0..tokens.len()).any(|from| {
                (from + 1..=tokens.len()).any(|to| {
                    let piece = &tokens[from..to];
                    let one = piece.concat();
                    let two = (1..one.len()).any(|at| {
                        one.is_char_boundary(at)
                            && ordinary.contains(&&one[..at])
                            && ordinary.contains(&&one[at..])
                    });
                    let joined = match piece.len() {
                        1 => false,
                        2 => !two,
                        _ => piece.iter().all(|t| t.chars().count() == 1),
                    };
                    is(pattern, &piece.join(" "), true) || joined && is(pattern, &one, false)
                })
            })
        })
    }

    /// How many alternatives it has.
    fn ways(pattern: &str) -> u64 {
        let (mut all, mut row, mut outer) = (0, 1, None);
        let mut last = 1;
        for c in pattern.chars() {
            match c {
                '(' => outer = Some((all, std::mem::replace(&mut row, 1))),
                ')' => {
                    last = all + row;
                    (all, row) = outer.take().unwrap();
                    row *= last;
                    continue;
                }
                '|' => {
                    all += row;
                    row = 1;
                }
                '#' => row *= 10,
                '?' => row = row / last * (last + 1),
                _ => {}
            }
            if c == '(' {
                all = 0;
            }
            last = if c == '#' { 10 } else { 1 };
        }
        all + row
    }

    struct Row(u64);

    impl Row {
        fn next(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % below
        }

        fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.next(of.len())]
        }

        /// Three letters or more, some of which may be alternatives, but none may be missing.
        fn fixed(&mut self) -> String {
            let mut all = String::new();
            for _ in 0..3 + self.next(2) {
                all.push_str(self.one(&[
                    "a",
                    "b",
                    "a",
                    "b",
                    "o",
                    "é",
                    "о",
                    "ж",
                    "(a|b)",
                    "(ab|o|ba)",
                    "#",
                    "4",
                    "ß",
                    "\\b",
                    "(b|a#)",
                ]));
            }
            // Before a `*` and behind one is room for what may be missing
            for _ in 0..self.next(3) {
                all.push_str(self.one(&["a?", "(ba|o)?", "#?", "b?", "é?"]));
            }
            all
        }

        /// A pattern that the compiler has to take, however it is put together.
        fn pattern(&mut self) -> String {
            let mut rows = Vec::new();
            for _ in 0..1 + self.next(2) {
                let row = match self.next(3) {
                    0 => self.fixed(),
                    1 => {
                        let words = 1 + self.next(3);
                        let words: Vec<String> = (0..words).map(|_| self.fixed()).collect();
                        let last = self.one(&["", "( ab)?", "( (a|b)|o)", " ?ab"]).to_owned();
                        // No group in another
                        let last = if last.contains("((") || last.contains("( (") {
                            "( a| b|o)".to_owned()
                        } else {
                            last
                        };
                        words.join(self.one(&[" ", " ", " ?"])) + &last
                    }
                    _ => {
                        let windows = 1 + self.next(4);
                        let windows: Vec<String> = (0..windows).map(|_| self.fixed()).collect();
                        let (start, end) = (self.one(&["*", ""]), self.one(&["*", "", "**"]));
                        format!("{start}{}{end}", windows.join("*"))
                    }
                };
                rows.push(row);
            }
            rows.join("|")
        }

        /// Any signs in any order. Mostly that is no pattern.
        fn wild(&mut self) -> String {
            let signs = 2 + self.next(10);
            (0..signs)
                .map(|_| {
                    self.one(&[
                        "a", "b", "a", "b", "ab", "ba", "o", "4", "(", ")", "|", "?", "#", "*",
                        " ", "é", "ß",
                    ])
                })
                .collect()
        }

        /// Something that the pattern matches: every choice is drawn.
        fn sample(&mut self, pattern: &[char]) -> String {
            let (mut depth, mut rows, mut from) = (0, Vec::new(), 0);
            for (at, c) in pattern.iter().enumerate() {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    '|' if depth == 0 => {
                        rows.push(&pattern[from..at]);
                        from = at + 1;
                    }
                    _ => {}
                }
            }
            rows.push(&pattern[from..]);
            let mut rest = rows[self.next(rows.len())];
            let mut all = String::new();
            while let Some((first, after)) = rest.split_first() {
                rest = after;
                let mut one = match first {
                    '(' => {
                        let end = rest.iter().position(|c| *c == ')').unwrap();
                        let inside = &rest[..end];
                        rest = &rest[end + 1..];
                        self.sample(inside)
                    }
                    '*' => self.one(&["", "", "a", "bob", "4", "aabb"]).to_owned(),
                    '#' => self.next(10).to_string(),
                    '\\' => {
                        let c = rest[0];
                        rest = &rest[1..];
                        c.to_string()
                    }
                    ' ' => self.one(&[" ", ".", "-", "_ "]).to_owned(),
                    c => c.to_string(),
                };
                if let ['?', after @ ..] = rest {
                    rest = after;
                    if self.next(2) == 0 {
                        one.clear();
                    }
                }
                all.push_str(&one);
            }
            all
        }

        /// The same with up to two small changes, which mostly make it something that must not be found.
        fn miss(&mut self, text: &str) -> String {
            let mut text: Vec<char> = text.chars().collect();
            for _ in 0..self.next(3) {
                let at = self.next(text.len() + 1);
                let c = self.one(&["a", "b", "o", "4", " ", ".", "0", "ж", "é", "/"]);
                match self.next(4) {
                    0 if at < text.len() => drop(text.remove(at)),
                    1 if at < text.len() => text[at] = c.chars().next().unwrap(),
                    2 if at + 1 < text.len() => text.swap(at, at + 1),
                    _ => text.insert(at, c.chars().next().unwrap()),
                }
            }
            let text: String = text.into_iter().collect();
            let before = self.one(&["", "", "a", "b ", "ab.", "x264-"]);
            before.to_owned() + &text + self.one(&["", "", "b", " a", ".ba", " 4"])
        }
    }

    /// How many answers there were: found and not found.
    fn compare(seed: u64, patterns: usize, ordinary: &[&str], wild: bool) -> ([usize; 2], usize) {
        let mut row = Row(seed);
        let mut counts = [0; 2];
        let mut taken = 0;
        for _ in 0..patterns {
            let pattern = if wild { row.wild() } else { row.pattern() };
            // Few of the largest: each of their alternatives takes its time
            if !wild && ways(&pattern) > 200 && row.next(20) > 0 {
                continue;
            }
            let line = format!("a\tm\tglob\t{pattern}");
            let made = match made(&line, &ordinary.join("\n")) {
                Ok(made) => made,
                Err(why) if wild => {
                    assert_ne!(why[0].why, Why::Columns);
                    continue;
                }
                Err(why) if ways(&pattern) > MAX_ALTERNATIVES => {
                    assert_eq!(why[0].why, Why::Alternatives);
                    continue;
                }
                Err(why) => panic!("{pattern}: {why:?}"),
            };
            assert!(ways(&pattern) <= MAX_ALTERNATIVES, "{pattern}");
            taken += 1;
            let mut e = engine(&made);
            let signs: Vec<char> = pattern.chars().collect();
            // The reference takes a letter behind `\` for itself
            let bare = pattern.replace('\\', "");
            for n in 0..12 {
                let sample = row.sample(&signs);
                let name = if n == 0 { sample } else { row.miss(&sample) };
                let wanted = finds(&bare, &name, ordinary);
                assert!(n > 0 || wanted, "{pattern} {name}");
                assert_eq!(refuses(&mut e, &name), wanted, "{pattern} against {name}");
                counts[usize::from(wanted)] += 1;
            }
        }
        (counts, taken)
    }

    #[test]
    fn the_compiled_pattern_says_what_the_written_one_says() {
        let (counts, _) = compare(0x51f7, 1_500, &[], false);
        assert!(counts.iter().all(|n| *n > 3_000), "{counts:?}");
        let ordinary = ["a", "ab", "ba", "aab", "bab", "abo"];
        let (counts, _) = compare(0xa11, 700, &ordinary, false);
        assert!(counts.iter().all(|n| *n > 1_000), "{counts:?}");
    }

    /// Whatever the compiler takes it takes for what it is.
    #[test]
    fn any_pattern_is_refused_or_exact() {
        let (counts, taken) = compare(0xb1c, 4_000, &[], true);
        assert!(taken > 300 && taken < 3_700, "{taken}");
        assert!(counts.iter().all(|n| *n > 1_000), "{counts:?}");
    }

    /// The reference itself, on cases one can check by eye.
    #[test]
    fn the_reference_is_right_where_it_is_easy_to_see() {
        for (pattern, name, found) in [
            ("ab(c|de)f", "abdef", true),
            ("ab(c|de)f", "abcdef", false),
            ("ab(c|de)?f", "x abf y", true),
            ("abc?", "abcc", false),
            ("ab#", "ab7", true),
            ("ab#", "ab77", false),
            ("ab*", "abzz.q", true),
            ("ab*", "a bzz", false),
            ("abc", "a bc", true),
            ("abc", "a b c", true),
            ("abc d", "abc d", true),
            ("abc d", "abcd", false),
            ("ab*cd", "abcd", true),
            ("ab*cd", "ab cd", false),
            ("abc|de", "de", true),
        ] {
            assert_eq!(finds(pattern, name, &[]), found, "{pattern} {name}");
        }
        for (pattern, count) in [
            ("abc", 1),
            ("a?b", 2),
            ("#?a", 11),
            ("(a|b)c?|#", 14),
            ("(a|b#)?(a|b|c)", 36),
        ] {
            assert_eq!(ways(pattern), count, "{pattern}");
        }
        assert!(!finds("abc", "a bc", &["a", "bc"]));
        assert!(finds("abc", "a b c", &["a", "bc"]) && finds("abc", "a bc", &["a"]));
    }
}
