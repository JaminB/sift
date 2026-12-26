//! Every word here is invented.

use super::*;

fn forms(raw: impl AsRef<[u8]>) -> Vec<Form> {
    Normaliser::new().read(raw.as_ref()).to_vec()
}

fn plain(raw: impl AsRef<[u8]>) -> String {
    forms(raw)[0].text().to_owned()
}

fn texts(raw: &str) -> Vec<String> {
    forms(raw).iter().map(|f| f.text().to_owned()).collect()
}

fn runs(raw: &str) -> Vec<String> {
    forms(raw).iter().map(|f| f.run().to_owned()).collect()
}

#[track_caller]
fn same(cases: &[(&str, &str)]) {
    for (raw, expected) in cases {
        assert_eq!(plain(raw), *expected, "{raw:?}");
    }
}

/// Whether some form of `raw` holds the plain form of `rule` as adjacent tokens, as the engine looks for it.
fn found(rule: &str, raw: &str) -> bool {
    let rule = &forms(rule)[0];
    assert!(!rule.is_empty());
    forms(raw).iter().any(|f| {
        (0..f.len()).any(|n| f.sequence(n, rule.len()) == Some(rule.text()))
            || f.run().contains(rule.run())
    })
}

#[test]
fn separators_collapse_and_case_goes() {
    same(&[
        ("", ""),
        (" ._-[]() ", ""),
        ("Zorb.BLICK_quen-Tam", "zorb blick quen tam"),
        ("  zorb ... blick  ", "zorb blick"),
        (
            "zorb/blick\\quen\ttam\nvel\0dro",
            "zorb blick quen tam vel dro",
        ),
        ("zorb\u{3000}blick\u{a0}quen", "zorb blick quen"),
        ("zorb’s «blick»…quen—tam", "zorb s blick quen tam"),
        ("STRAẞE straße", "strasse strasse"),
        ("ΖΛΟΣ ζλος", "zλoo zλoo"),
        ("ЖЛЁД жлёд", "жлeд жлeд"),
    ]);
}

#[test]
fn compatibility_forms_and_accents_are_undone() {
    same(&[
        ("Ｚｏｒｂ　２０", "zorb 20"),
        ("𝓩𝖔𝕣𝐛 𝟚𝟘", "zorb 20"),
        ("ⓩⓞⓡⓑ", "zorb"),
        ("🅩🅞🅡🅑 🆉🅾🆁🅱", "zorb zorb"),
        ("ﬁrzle ĳv", "firzle ijv"),
        ("zørþ żòrƀ ẑōɽɓ", "zorp zorb zorb"),
        ("z\u{301}o\u{308}\u{323}\u{489}r\u{336}b\u{20dd}", "zorb"),
        ("⑴⑵ zorb²", "1 2 zorb2"),
        ("zorb½", "zorb1 2"),
    ]);
    // One character that is many
    assert_eq!(plain("\u{fdfa}"), "صلى lللo علىo وسلم");
}

#[test]
fn what_stands_beside_a_word_does_not_join_it() {
    same(&[
        ("Zorb™ Blick℠", "zorb tm blick sm"),
        ("zorb🇩🇪blick", "zorb d e blick"),
        ("zorb€20 £5", "zorb 20 5"),
        ("zorb❤️blick", "zorb blick"),
    ]);
    // Letters spelt in flags are still in the run
    assert!(found("zorb", "🇿🇴🇷🇧"));
}

#[test]
fn look_alikes_become_the_plain_letter() {
    same(&[
        // Cyrillic, Greek, both cases, Armenian, Cherokee, small capitals, Lisu, Coptic mathematics
        ("ѕсоrа", "scora"),
        ("ВЕКТ вект", "bekt bekt"),
        ("ΒΙΚΤ βικτ", "bikt bikt"),
        ("ᴢᴏʀʙ", "zorb"),
        ("ƵΟᎡᏴ", "zorb"),
        ("ꓜꓳꓣꓐ", "zorb"),
        ("zοrb zоrb z০rb zסrb", "zorb zorb z0rb zorb"),
        // The Unicode table would turn this into "rn"
        ("mimble", "mimble"),
        ("ⅿіⅿЬⅼе", "mimble"),
        ("æther œrb", "aether oerb"),
    ]);
}

#[test]
fn a_letter_never_becomes_a_digit() {
    // These look like 3, 6 and 4
    for word in ["зобч", "Зобч", "ʒ", "ƻ", "Ƽ"] {
        assert!(
            !plain(word).contains(|c: char| c.is_ascii_digit()),
            "{word}"
        );
    }
}

#[test]
fn invisible_characters_leave_nothing() {
    for c in [
        '\u{200b}',
        '\u{200c}',
        '\u{200d}',
        '\u{2060}',
        '\u{feff}',
        '\u{ad}',
        '\u{34f}',
        '\u{202a}',
        '\u{202e}',
        '\u{202c}',
        '\u{2066}',
        '\u{2069}',
        '\u{200e}',
        '\u{61c}',
        '\u{fe0f}',
        '\u{e0101}',
        '\u{e0061}',
        '\u{3164}',
        '\u{180e}',
        '\u{640}',
        '\u{fffa}',
    ] {
        let raw = format!("{c}z{c}{c}or{c}b{c} {c}blick");
        assert_eq!(plain(&raw), "zorb blick", "{:x}", c as u32);
        // Also in front of the letter that settles what an `I` is
        assert_eq!(texts(&format!("zorb{c}Ie")), ["zorbie", "zorble"]);
    }
}

#[test]
fn bytes_that_are_no_text_separate() {
    assert_eq!(plain(b"zo\xffrb"), "zo rb");
    assert_eq!(forms(b"zo\xff\xfe\xc3rb")[0].run(), "zorb");
    assert_eq!(plain(b"\xc0\x80zorb\xed\xa0\x80\xf0\x9f"), "zorb");
    assert_eq!(plain("zo\u{fffd}rb\u{e000}x\u{ffff}y"), "zo rb x y");
    // A capital I after a small letter, but with rubbish between
    assert_eq!(forms(b"zorb\xffIe").len(), 1);
}

#[test]
fn numbers_stay_numbers() {
    same(&[
        ("Zorb.2020.1080p.S01E02", "zorb 2020 1080p s01e02"),
        ("zorb ٢٠٢٠ २०२० ๒๐๒๐ ２０", "zorb 2020 2020 2020 20"),
        ("❷ ➌", "2 3"),
    ]);
    // Every form but the last two keeps a year
    let all = texts("Z0rb 2020");
    assert_eq!(all, ["z0rb 2020", "zorb 2020", "zorb zozo"]);
}

#[test]
fn digits_and_signs_are_undone_in_the_other_forms() {
    assert_eq!(texts("zorb"), ["zorb"]);
    assert_eq!(texts("Z0RB"), ["z0rb", "zorb"]);
    assert_eq!(texts("bl1ck"), ["bl1ck", "blick", "bllck"]);
    // The number behind a word, and a word that is all digits
    assert_eq!(texts("z0rb3"), ["z0rb3", "zorb3", "zorbe"]);
    assert_eq!(texts("3z0rb"), ["3z0rb", "3zorb", "ezorb"]);
    assert_eq!(texts("5cora 20"), ["5cora 20", "scora 20", "scora zo"]);
    assert_eq!(texts("20"), ["20", "zo"]);
    assert_eq!(texts("0123456789").last().unwrap(), "olzeasgtbg");
    assert_eq!(texts("$c0ra bl@tt"), ["c0ra bl tt", "scora blatt"], "signs");
    assert_eq!(texts("v€l¥ x¢"), ["v l x", "vely xc"]);
    // Between letters these may be one, at the end of a word they are not
    assert_eq!(
        texts("bl!ck b|ick!!"),
        ["bl ck b ick", "blick biick", "bllck blick"]
    );
    assert_eq!(texts("zorb! | blick|"), ["zorb blick"]);
    assert_eq!(texts("!"), [""]);
    // Spaced out: only the run says it
    assert!(runs("z.0.r.b").contains(&"zorb".into()));
}

#[test]
fn a_capital_i_behind_a_small_letter_may_be_an_l() {
    assert_eq!(texts("veIdro"), ["veidro", "veldro"]);
    assert_eq!(texts("VEIDRO Ir"), ["veidro ir"]);
    // The same letter from the table is never open
    assert_eq!(texts("veｉdro"), ["veidro"]);
}

#[test]
fn a_disguised_word_is_found() {
    for raw in [
        "zorbel",
        "Z-O-R-B-E-L",
        "z0rb3l",
        "ＺＯＲＢＥＬ",
        "xx.z\u{200b}0rЬ3l.2020",
        "zorbeI",
        "zorbe1",
        "z\u{3099}o\u{e34}rb\u{94d}e\u{93f}l",
        "żørƀéł",
        "ᴢ𝟎𝐫𝐛ⓔ|x",
        "ʟevel zоrЬеl1",
    ] {
        assert!(found("zorbel", raw), "{raw:?}");
    }
    for raw in ["zorbet", "zor bat el", "zerbol", "", "2020"] {
        assert!(!found("zorbel", raw), "{raw:?}");
    }
    assert!(found("zorb 3", "Z0RB_3"));
    assert!(found("zorb3", "z0rb3"));
    assert!(!found("zorb 3", "zorb blick 3"));
}

#[test]
fn scripts_without_spaces_give_a_token_for_each_letter() {
    same(&[
        ("夭竹zorb龠20", "夭 竹 zorb 龠 20"),
        ("夭竹 龠", "夭 竹 龠"),
        ("ぬべ", "ぬ へ\u{3099}"),
        ("ﾇﾍﾞ ヌベ", "ヌ へ\u{3099} ヌ へ\u{3099}"),
        ("กิฬู่", "กิ ฬู"),
        // Written with spaces: words stay whole
        ("बिलू ज़ोर", "बिलू जोर"),
        ("זמק בָּלִיק", "זמק בליק"),
        ("ظبيق ظَبِیق", "ظبىق ظبىق"),
    ]);
    assert!(found("夭竹", "龠夭竹龠"));
    // Hangul, whole, in loose letters and in the letters of the keyboard
    assert_eq!(
        plain("쿰빌"),
        plain("\u{110f}\u{116e}\u{11b7}\u{1107}\u{1175}\u{11af}")
    );
    assert_eq!(plain("쿰빌"), plain("ㅋㅜㅁㅂㅣㄹ"));
    assert_eq!(forms("쿰빌 추")[0].len(), 2);
}

#[test]
fn marks_stay_only_where_they_spell() {
    // On a foreign letter, on nothing, behind a separator
    same(&[
        ("zo\u{3099}rb\u{7a6}", "zorb"),
        ("ब\u{e34}", "ब"),
        ("\u{93f}zorb \u{93f}", "zorb"),
        ("ब-\u{93f}", "ब"),
        ("ब\u{200b}\u{93f}", "ब\u{93f}"),
    ]);
    // The order of vowels that take their place in the text says something, and so does their number
    same(&[
        ("ब\u{940}\u{93f}\u{93f}", "ब\u{940}\u{93f}\u{93f}"),
        ("ब\u{93f}\u{940}", "ब\u{93f}\u{940}"),
    ]);
    // Marks that look the same in any order: any order, any number of times
    let [a, b] = ["\u{f71}", "\u{f72}"];
    let expected = format!("ཀ{a}{b}");
    for raw in [
        format!("ཀ{a}{b}"),
        format!("ཀ{b}{a}"),
        format!("ཀ{b}{a}{b}{b}{a}"),
        format!("ཀ{b}\u{301}{a}"),
        "ཀ\u{f73}".into(),
    ] {
        assert_eq!(plain(&raw), expected, "{raw:?}");
    }
}

#[test]
fn a_form_gives_pieces_ready_to_hash() {
    let form = &forms("Zorb.夭-blick")[0];
    assert_eq!((form.text(), form.run()), ("zorb 夭 blick", "zorb夭blick"));
    assert_eq!(form.tokens().collect::<Vec<_>>(), ["zorb", "夭", "blick"]);
    assert_eq!(form.len(), 3);
    assert_eq!(form.sequence(0, 2), Some("zorb 夭"));
    assert_eq!(form.sequence(1, 2), Some("夭 blick"));
    assert_eq!(form.sequence(0, 3), Some(form.text()));
    for (first, count) in [(0, 0), (2, 2), (3, 1), (usize::MAX, 1), (1, usize::MAX)] {
        assert_eq!(form.sequence(first, count), None, "{first} {count}");
    }
    let empty = &forms("...")[0];
    assert!(empty.is_empty() && empty.sequence(0, 1).is_none());
}

/// What every input must hold to. The fuzz target asks the same.
fn check(n: &mut Normaliser, again: &mut Normaliser, raw: &[u8]) {
    let forms = n.read(raw);
    assert!((1..=MAX_FORMS).contains(&forms.len()));
    for (at, f) in forms.iter().enumerate() {
        assert!(forms[..at].iter().all(|g| g.text != f.text));
        assert_eq!(f.tokens().collect::<Vec<_>>().join(" "), f.text);
        assert_eq!(f.tokens().collect::<String>(), f.run);
        assert!(f.tokens().all(|t| !t.is_empty()));
        assert!(f.run.chars().all(is_letter));
        // Once is as good as twice
        assert_eq!(&again.read(f.text.as_bytes())[0], f);
        assert_eq!(again.read(f.run.as_bytes())[0].run, f.run);
    }
}

#[test]
fn the_table_is_closed_over_every_character() {
    let (mut n, mut again) = (Normaliser::new(), Normaliser::new());
    for c in '\0'..=char::MAX {
        if let Kind::Text(text) = Kind::of(c) {
            for c in text.chars() {
                assert!(
                    c == ' ' || c == '!' || c.is_ascii_uppercase() || is_letter(c),
                    "{text:?}"
                );
            }
        }
        if is_letter(c) {
            assert!(!c.is_ascii() || ASCII.contains(c));
        }
        // Between letters, so that joining and separating show
        let mut utf8 = [0; 4];
        let raw = ["x", c.encode_utf8(&mut utf8), "कy"].concat();
        check(&mut n, &mut again, raw.as_bytes());
    }
    assert!(ASCII.chars().all(is_letter));
    assert!(!is_letter(' ') && !is_letter('A') && !is_letter('가'));
}

#[test]
fn any_mixture_holds() {
    // Characters that act on their neighbours, more often than chance would bring them together
    let pool: Vec<char> =
        "zorbIl10238!|$@€ .-ｚ𝟎\u{200b}\u{202e}\u{301}\u{3099}\u{309a}かカ가ᄋ夭กิู่ब\u{93f}\u{94d}ཀ\
                           \u{f71}\u{f72}\u{f74}\u{f80}ང္\u{fdfa}™🇿ßİſ\u{fffd}оΣʼー"
            .chars()
            .collect();
    let (mut n, mut again) = (Normaliser::new(), Normaliser::new());
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for _ in 0..20_000 {
        let mut raw = Vec::new();
        for _ in 0..random() % 24 {
            match random() % 16 {
                0 => raw.push(random() as u8),
                1 => raw.extend(
                    char::from_u32(random() as u32 % 0x11_0000)
                        .unwrap_or(' ')
                        .to_string()
                        .bytes(),
                ),
                _ => raw.extend(pool[random() % pool.len()].to_string().bytes()),
            }
        }
        check(&mut n, &mut again, &raw);
    }
}

#[test]
fn a_name_does_not_depend_on_the_one_before() {
    let mut n = Normaliser::new();
    let names = [
        "z0rb I",
        "\u{93f}ब",
        "Ie",
        "夭",
        "\u{f72}",
        "x!",
        "",
        "zorb",
    ];
    for before in names {
        for name in names {
            n.read(before.as_bytes());
            assert_eq!(n.read(name.as_bytes()), forms(name), "{before:?} {name:?}");
        }
    }
}

/// Each of these would grow with the square of its length if something looked back or ahead too far. A million
/// characters would then take hours, so the test would not end.
#[test]
fn huge_inputs_cost_no_more_than_their_length() {
    let mut n = Normaliser::new();
    for (unit, times) in [
        ("\u{f72}\u{f71}\u{f80}\u{f74}", 500_000),
        ("\u{301}\u{323}", 500_000),
        ("!", 1_000_000),
        ("a!", 500_000),
        ("1", 1_000_000),
        ("夭\u{3099}", 300_000),
        ("\u{fdfa}", 100_000),
        ("\u{ff}", 1_000_000),
        (".", 1_000_000),
    ] {
        let raw = format!("ཀ{}", unit.repeat(times));
        for f in n.read(raw.as_bytes()) {
            assert!(f.text.len() <= raw.len() * 11);
        }
    }
    assert!(n.read(&vec![0xff; 1_000_000])[0].is_empty());
}

#[test]
fn a_name_of_the_longest_length_never_outgrows_its_room() {
    let mut n = Normaliser::new();
    let rooms = |n: &Normaliser| {
        let mut all = vec![n.spelt.out.capacity()];
        all.extend(
            n.forms
                .iter()
                .flat_map(|f| [f.text.capacity(), f.run.capacity()]),
        );
        all
    };
    let before = rooms(&n);
    for c in '\0'..=char::MAX {
        // The characters that grow. The digit makes all seven forms
        if matches!(Kind::of(c), Kind::Text(t) if t.len() > 2 * c.len_utf8())
            || matches!(c, '1' | '夭' | '가' | '각')
        {
            let raw = format!("1{}", c.to_string().repeat(1024 / c.len_utf8()));
            n.read(raw.as_bytes());
        }
    }
    assert_eq!(rooms(&n), before);
}

#[test]
fn wiping_leaves_nothing_and_keeps_the_room() {
    let mut bytes = b"zorb blick".to_vec();
    bytes.truncate(4);
    let (place, room) = (bytes.as_ptr(), bytes.capacity());
    let bytes = zeroed(bytes);
    assert_eq!((bytes.as_ptr(), bytes.len()), (place, room));
    assert!(bytes.iter().all(|b| *b == 0));

    let mut n = Normaliser::new();
    n.read(b"z0rb bl1ck zorb blick");
    let places = |n: &Normaliser| {
        let mut all = vec![n.spelt.out.as_ptr()];
        all.extend(
            n.forms
                .iter()
                .flat_map(|f| [f.text.as_ptr(), f.run.as_ptr()]),
        );
        all
    };
    let before = places(&n);
    n.wipe();
    assert!(n.spelt.out.is_empty() && n.forms.iter().all(|f| *f == Form::default()));
    assert_eq!(places(&n), before);
    assert_eq!(n.read(b"zorb")[0].text(), "zorb");
}

#[test]
fn nothing_prints_what_a_stranger_wrote() {
    let mut n = Normaliser::new();
    n.read(b"zorb blick");
    assert_eq!(format!("{n:?}"), "Normaliser");
    assert_eq!(
        format!("{:?}", n.read(b"zorb blick")[0]),
        "2 tokens, 10 bytes"
    );
}

/// The standard library has Unicode tables of its own, which change with the compiler.
#[test]
fn every_fact_about_characters_comes_from_the_table() {
    let foreign = |source: &str| {
        let asks = [
            "to_lowercase",
            "to_uppercase",
            "is_lowercase",
            "is_uppercase",
            "is_alpha",
            "is_numeric",
            "is_whitespace",
            "is_control",
            "trim()",
        ];
        asks.into_iter().find(|a| source.contains(a))
    };
    assert_eq!(foreign(include_str!("../normalise.rs")), None);
    assert_eq!(foreign("c.to_lowercase()"), Some("to_lowercase"));
}

/// When this fails, some input now gives something else, and every rule set compiled before is wrong about it: raise
/// [`VERSION`], then put the new digest here.
#[test]
fn a_change_of_the_results_is_a_new_version() {
    let mut digest = 0xcbf2_9ce4_8422_2325_u64;
    let mut n = Normaliser::new();
    let mut add = |raw: &[u8]| {
        for f in n.read(raw) {
            for b in f.text.bytes().chain([0xff]) {
                digest = (digest ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    };
    for c in '\0'..=char::MAX {
        add(format!("x{c}कy").as_bytes());
    }
    for raw in [
        "z0rb3 20 b!1ck| $1",
        "veIdro 0123456789",
        "ཀ\u{f72}\u{f71}\u{f72}",
    ] {
        add(raw.as_bytes());
    }
    assert_eq!(
        (VERSION, UNICODE, digest),
        (1, "18.0.0", 9_711_122_239_619_952_674)
    );
}

/// Unicode's own cases: spellings that are the same text must give the same forms. Not in CI, since the file is large:
/// `SIFT_UCD=<folder with NormalizationTest.txt> cargo test -p sift-filter -- --ignored`.
#[test]
#[ignore = "needs NormalizationTest.txt of the Unicode version in use"]
fn spellings_unicode_calls_the_same_are_the_same() {
    let folder = std::env::var("SIFT_UCD").expect("SIFT_UCD names the folder");
    let file = std::path::Path::new(&folder).join("NormalizationTest.txt");
    let file = std::fs::read_to_string(file).unwrap();
    assert!(file.contains(UNICODE));
    let (mut n, mut other) = (Normaliser::new(), Normaliser::new());
    let mut cases = 0;
    for line in file
        .lines()
        .filter(|l| l.starts_with(|c: char| c.is_ascii_hexdigit()))
    {
        let column = |f: &str| -> String {
            f.split(' ')
                .map(|c| char::from_u32(u32::from_str_radix(c, 16).unwrap()).unwrap())
                .collect()
        };
        let c: Vec<String> = line.split(';').take(5).map(column).collect();
        // The two marks of trade are kept apart from the word before them, so they are not the letters they stand for
        let c = if matches!(c[0].as_str(), "\u{2120}" | "\u{2122}") {
            &c[..3]
        } else {
            &c[..]
        };
        // A mark counts only behind a letter, so each case is tried behind one as well
        for lead in ["", "か", "ཀ", "ก"] {
            let first = n.read(format!("{lead}{}", c[0]).as_bytes());
            for spelling in &c[1..] {
                let raw = format!("{lead}{spelling}");
                assert_eq!(first, other.read(raw.as_bytes()), "{line}");
            }
        }
        cases += 1;
    }
    assert!(cases > 19_000, "{cases}");
}
