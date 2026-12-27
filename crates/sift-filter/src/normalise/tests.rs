//! Every word here is invented.

use super::*;

mod sample;

fn forms(raw: impl AsRef<[u8]>) -> Vec<Form> {
    Normaliser::new().read(raw.as_ref()).forms.to_vec()
}

fn plain(raw: impl AsRef<[u8]>) -> String {
    forms(raw)[0].text().to_owned()
}

fn texts(raw: &str) -> Vec<String> {
    forms(raw).iter().map(|f| f.text().to_owned()).collect()
}

#[track_caller]
fn same(cases: &[(&str, &str)]) {
    for (raw, expected) in cases {
        assert_eq!(plain(raw), *expected, "{raw:?}");
    }
}

/// What the engine is to look up (SPEC 4.2), and no more: tokens and sequences, and as one token every two neighbours
/// and every piece of a stretch of single letters. Windows are not in here.
fn found(rule: &str, raw: impl AsRef<[u8]>) -> bool {
    let rule = &forms(rule)[0];
    assert!(!rule.is_empty());
    forms(raw).iter().any(|f| {
        let mut starts = 0..f.len();
        if rule.len() > 1 {
            return starts.any(|n| f.sequence(n, rule.len()) == Some(rule.text()));
        }
        let single = |n| f.sequence(n, 1).is_some_and(|t| t.chars().count() == 1);
        starts.any(|n| {
            let stretch = (n..f.len()).take_while(|n| single(*n)).count();
            (1..=stretch.max(2)).any(|count| f.joined(n, count) == Some(rule.text()))
        })
    })
}

/// Whether some form has exactly this text.
fn reads(raw: &str, text: &str) -> bool {
    forms(raw).iter().any(|f| f.text() == text)
}

#[test]
fn separators_collapse_and_case_goes() {
    // Control characters, and what shows as empty space
    for c in (0..0x20).chain(0x7f..0xa0).chain([0x2800, 0x3164, 0xffa0]) {
        let c = char::from_u32(c).unwrap();
        assert_eq!(plain(format!("zorb{c}quokkel")), "zorb quokkel", "{c:?}");
        assert!(found("quokkel", format!("zorb{c}qu0kkel")), "{c:?}");
        assert!(found("quokkel", format!("quo{c}kkel")), "{c:?}");
    }
    assert_eq!(plain("zorb&#0;quokkel%0b"), "zorb quokkel");
    same(&[
        ("", ""),
        (" ._-[]() ", ""),
        ("Zorb.BLICK_quen-Tam", "zorb blick quen tam"),
        ("  zorb ... blick  ", "zorb blick"),
        (
            "zorb/blick\\quen\ttam\nvel\rdro",
            "zorb blick quen tam vel dro",
        ),
        ("zorb\u{3000}blick\u{a0}quen", "zorb blick quen"),
        ("zorb’s «blick»…quen—tam", "zorb s blick quen tam"),
        ("STRAẞE straße", "strasse strasse"),
        ("ΖΛΟΣ ζλος", "zλoo zλoo"),
        ("ΝΗΥΕ νηυε", "vnue vnue"),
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
fn a_name_that_is_no_utf8_is_read_in_old_encodings_too() {
    let mut n = Normaliser::new();
    let mut read = |raw: &[u8]| {
        let names = n.read(raw);
        let texts: Vec<_> = names.forms.iter().map(|f| f.text().to_owned()).collect();
        (texts, names.utf8)
    };
    assert_eq!(read(b"zorb blick"), (vec!["zorb blick".into()], true));
    // "Quökkel" in Latin-1, and "жлёд" in Windows-1251
    let (texts, utf8) = read(b"Qu\xf6kkel");
    assert_eq!(texts, ["qu kkel", "quokkel", "quцkkel"]);
    assert!(!utf8);
    let (texts, utf8) = read(b"\xe6\xeb\xb8\xe4 zorb");
    assert!(!utf8 && texts.contains(&"жлeд zorb".into()));
    // One bad byte does not hide what is good, digits are undone in every encoding
    let (texts, _) = read("жлёд z0rb\u{fffd}".as_bytes());
    assert!(texts.contains(&"жлeд zorb".into()));
    let (texts, utf8) = read(&["жлёд z0rb".as_bytes(), b"\xff"].concat());
    assert!(!utf8 && texts.contains(&"жлeд zorb".into()));
    let (texts, _) = read(b"qu\xf60kkel");
    assert!(texts.contains(&"quookkel".into()), "{texts:?}");
    // Nothing is said about other encodings, and the flag says that
    assert!(!read(b"\x83\x5c\x83\x7b").1);
    // Characters that are no text separate
    assert_eq!(plain("zo\u{fffd}rb\u{e000}x\u{ffff}y"), "zo rb x y");
    assert_eq!(plain(b"zo\xff\xfe\xc3rb"), "zo rb");
    // A capital I after a small letter, but with rubbish between
    assert_eq!(read(b"zorb\xffIe").0[0], "zorb ie");
    assert!(!read(b"zorb\xffIe").0.contains(&"zorb le".into()));
}

#[test]
fn the_old_encodings_are_the_ones_their_names_say() {
    let all = |page: Page| (0x80..=0xff).map(|b| page.char(b)).collect::<String>();
    let western = all(Page::Windows1252);
    assert!(
        western.starts_with(
            "€\u{fffd}‚ƒ„…†‡ˆ‰Š‹Œ\u{fffd}Ž\u{fffd}\u{fffd}‘’“”•–—˜™š›œ\u{fffd}žŸ\u{a0}¡"
        )
    );
    assert!(western.ends_with("ðñòóôõö÷øùúûüýþÿ"));
    let cyrillic = all(Page::Windows1251);
    assert!(cyrillic.starts_with("ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ"));
    assert!(cyrillic.ends_with(
        "°±Ііґµ¶·ё№є»јЅѕїАБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя"
    ));
    assert_eq!(western.chars().count() + cyrillic.chars().count(), 256);
}

#[test]
fn escapes_are_undone() {
    same(&[
        ("Zorb%20Blick%2Equen", "zorb blick quen"),
        ("qu%6F%6bkel", "quokkel"),
        ("qu&#111;kk&#x65;l &#X7a;orb", "quokkel zorb"),
        ("&#0000000122;orb &#x000000007A;orb", "zorb zorb"),
        ("%D0%B6%d0%bb", "жл"),
        ("%F0%9D%93%A9orb", "zorb"),
        // Escaped again, and no more than three times
        (
            "qu%256fkkel qu%25256fkkel qu&#37;6fkkel",
            "quokkel quokkel quokkel",
        ),
        ("%2525256f", "6f"),
        // No escape, or none of a whole character
        ("100%beef 50% %zz %4", "100 beef 50 zz 4"),
        ("%D0zorb%D0%20%e2%82", "d0zorb d0 e2 82"),
        (
            "&#; &#x; &#xzorb; &#12ab; &#1114112; &#xd800; &#123456789; &",
            "x xzorb 12ab 1114112 xd800 123456789",
        ),
        ("&zorb; &#122", "zorb 122"),
        ("&#122.orb &#122zorb &#x7a orb", "122 orb 122zorb x7a orb"),
    ]);
}

#[test]
fn numbers_stay_numbers() {
    same(&[
        ("Zorb.2020.1080p.S01E02", "zorb 2020 1080p s01e02"),
        ("zorb ٢٠٢٠ २०२० ๒๐๒๐ ２０", "zorb 2020 2020 2020 20"),
        ("❷ ➌", "2 3"),
    ]);
    assert_eq!(texts("Z0rb 2020"), ["z0rb 2020", "zorb 2020", "zorb zozo"]);
}

#[test]
fn digits_are_undone_in_the_other_forms() {
    assert_eq!(texts("zorb"), ["zorb"]);
    assert_eq!(texts("Z0RB"), ["z0rb", "zorb"]);
    assert_eq!(texts("bl1ck"), ["bl1ck", "blick", "bllck"]);
    // A number behind a word, before it, and a word that is all digits
    assert_eq!(texts("z0rb3"), ["z0rb3", "zorb3", "zorbe"]);
    assert_eq!(texts("3z0rb"), ["3z0rb", "3zorb", "ezorb"]);
    assert!(reads("7z0", "7zo") && reads("7zok1", "7zoki") && reads("7zok1", "7zokl"));
    assert_eq!(texts("5cora 20"), ["5cora 20", "scora 20", "scora zo"]);
    assert_eq!(texts("20"), ["20", "zo"]);
    assert_eq!(
        texts("0123456789"),
        ["0123456789", "oizeasgtbg", "olzeasgtbg"]
    );
    // Without a 1 there is no second reading for the sake of 6 and 9
    assert_eq!(texts("69"), ["69", "gg"]);
}

#[test]
fn signs_separate_in_some_forms_and_are_letters_in_others() {
    assert_eq!(
        texts("$c0ra bl@tt"),
        ["c0ra bl tt", "cora bl tt", "scora blatt"]
    );
    assert_eq!(texts("v€l¥ x¢"), ["v l x", "vely xc"]);
    assert_eq!(texts("z○rb ● quen"), ["z rb quen", "zorb o quen"]);
    assert!(reads("bl!ck b|ick!!", "blick biick") && reads("bl!ck b|ick!!", "bllck blick"));
    // At the end of a word these are what they look like, at its start they may be a letter
    assert_eq!(texts("zorb! | blick|"), ["zorb blick"]);
    assert_eq!(texts("!vel"), ["vel", "ivel", "lvel"]);
    assert_eq!(texts("!"), [""]);
    // A sign beside a word does not keep its digits from being undone
    for raw in [
        "zorb|qu0kkel|blick",
        "qu0kkel@zorb.example",
        "!qu0kkel",
        "@qu0kkel",
        "$qu0kkel$",
        "20€|qu0kkel20|",
    ] {
        assert!(found("quokkel", raw) || reads(raw, "20 quokkel20"), "{raw}");
    }
}

/// Every look is there with every other that one name may need at the same time.
#[test]
fn one_look_does_not_shut_out_another() {
    for (word, raws) in [
        ("goldle", &["9o1d1e", "6old1e", "6o!d|e", "9oIdle"][..]),
        ("zorgel", &["zor9e1", "z0r6e1", "zoR9|el"]),
        ("zorglel", &["zor61e1"]),
        // What only looks like a capital "I" is an "i" beside a "1", a sign or an "I" that is an "l"
        (
            "golzib",
            &["go1zІb", "go|zІb", "goIzІb", "goIzÍb", "goIzib", "goɫzІb"],
        ),
        ("gillob", &["ɡIl1ob", "gІ1lob", "gΊ!lob"]),
        // The small letter of a capital with two looks, and that of an old "s"
        ("zorvel", &["z0rΝ3l", "ZΟRΝΕ1"]),
        ("zornel", &["z0rΝ3l", "ZΟRΝΕ1"]),
        ("scora", &["ſc0ra", "ſcor4"]),
        // An ornament beside a word that holds a sign, and in it
        ("yrnst", &["yrn$t○", "●yrn$t", "○yrn5t●"]),
        (
            "zorb",
            &["z○rb", "2○rb", "zorb𐌠", "yrn$t⍵zorb", "yrn$t⍹zorb"],
        ),
    ] {
        for raw in raws {
            assert!(found(word, raw), "{word} {raw}");
        }
    }
}

#[test]
fn a_name_with_escapes_is_also_read_as_it_was_written() {
    assert!(found("scora", "%5cora") && found("tazzig", "100%7azzig"));
    assert!(found("scora", b"%5c0ra \xff") && found("scora", "%5c○ra|%5cora●"));
    assert_eq!(texts("zorb%7a"), ["zorbz", "zorb 7a", "zorb ta"]);
    // Its tokens lie elsewhere, so none of them counts as looked up, but the next one has them from the same place
    let all = forms("zorb%7a blick");
    let known = |f: &Form| -> Vec<_> { (0..f.len()).map(|n| f.known(n) > 0).collect() };
    assert_eq!(all[1].text(), "zorb 7a blick");
    assert_eq!(known(&all[1]), [false; 3]);
    assert_eq!(all[2].text(), "zorb ta blick");
    assert_eq!(known(&all[2]), [true, false, true]);
    // Nothing undone, nothing read twice
    assert_eq!(texts("50% &zorb;"), ["50 zorb", "so zorb"]);
}

/// 120 names that random disguises of invented words gave, all found by the first version of this code. The second lost
/// the last 60 of them. A change that loses one is to be explained, not accepted.
#[test]
fn what_was_found_once_is_found_still() {
    for (word, raw) in sample::SAMPLE {
        assert!(found(word, raw), "{word} {}", raw.escape_ascii());
    }
}

#[test]
fn a_greek_capital_is_also_what_it_looks_like() {
    for raw in ["ZORΝEL", "ΖΟRΝΕL", "ZOR𝚴EL", "ΖΟᎡ𝞜Εꓡ"] {
        assert!(reads(raw, "zornel"), "{raw}");
        assert_eq!(plain(raw), "zorvel", "{raw}");
    }
    assert!(reads("ZORΗEL", "zorhel") && reads("ZOR𝛨EL", "zorhel"));
    assert!(reads("ZORΥEL", "zoryel") && reads("ZOR𝞤EL", "zoryel"));
    assert!(reads("ϹORA ϲora", "cora cora"));
    assert!(reads("ZORΉEL ZORΗ\u{301}EL ZORἨEL", "zorhel zorhel zorhel"));
    assert!(reads("ZORΫEL", "zoryel"));
    assert!(reads("Z0RΝE1", "zornel"));
    // Case makes no difference to the plain form, which is what a rule in Greek has
    assert_eq!(plain("ΝΗΣΥ"), plain("νησυ"));
    assert_eq!(texts("νησυ").len(), 1);
}

/// Every entry of Unicode's list that stands for one ASCII letter, and why some do not become it here.
#[test]
fn every_look_alike_unicode_lists_becomes_its_letter() {
    const EXCEPTIONS: [(&str, &str); 4] = [
        (
            "digits have their value",
            "\u{665}\u{6f5}\u{667}\u{6f7}\u{118e3}\u{118e5}\u{118e6}\u{118e9}\u{1e145}",
        ),
        (
            "ends a sentence or breaks a line, and so separates",
            "\u{a1}\u{5c0}\u{964}\u{104a}\u{166e}\u{a8ce}\u{aa5d}\u{fe31}\u{11047}\u{110c0}\u{11141}\u{111c5}\u{113d4}\
             \u{1144b}\u{115c5}\u{11641}\u{11c41}",
        ),
        (
            "vowel signs, which count only in their own script",
            "\u{c02}\u{c82}\u{d02}\u{d82}\u{11302}\u{1bea}\u{1bec}",
        ),
        ("a capital sharp s", "\u{a7b4}"),
    ];
    let mut excepted = 0;
    let mut entries = 0;
    for line in include_str!("looks.txt").lines().skip(1) {
        let mut fields = line.split(' ');
        let letter = fields.next().unwrap();
        for code in fields {
            let c = char::from_u32(u32::from_str_radix(code, 16).unwrap()).unwrap();
            // In front of a letter, since a sign at the end of a word is none
            let there = reads(&format!("x{c}x"), &format!("x{letter}x"));
            let exception = EXCEPTIONS.iter().any(|(_, all)| all.contains(c));
            assert_ne!(there, exception, "{letter} {code}");
            excepted += usize::from(exception);
            entries += 1;
        }
    }
    assert!(entries > 1400, "{entries}");
    assert_eq!(
        excepted,
        EXCEPTIONS.iter().map(|e| e.1.chars().count()).sum()
    );
    // Not in the list, or there with another target
    assert!(["ĸ", "κ"].iter().all(|c| plain(c) == "k"));
    assert!(["ə", "ε", "є", "ɛ"].iter().all(|c| plain(c) == "e"));
    assert_eq!(plain("ωԛ"), "wq");
}

#[test]
fn a_capital_i_behind_a_small_letter_may_be_an_l() {
    assert_eq!(texts("veIdro"), ["veidro", "veldro"]);
    assert_eq!(texts("VEIDRO Ir"), ["veidro ir"]);
    // The same with every capital that looks like it, and behind every small letter
    for i in ["Ι", "І", "Ｉ", "𝐈", "Ⓘ"] {
        assert_eq!(texts(&format!("ve{i}dro")), ["veidro", "veldro"], "{i}");
        assert_eq!(
            texts(&format!("vе{i}dro {i}r")),
            ["veidro ir", "veldro ir"],
            "{i}"
        );
    }
    assert_eq!(texts("veｉdro"), ["veidro"]);
    assert_eq!(texts("vel Ir 3I"), ["vel ir 3i", "vel ir ei"]);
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
        "ᴢ𝟎𝐫𝐛ⓔⓛ",
        "ʟevel zоrЬеl z1",
        "z.o.r.b.e.l",
        "1 Z 0 R B 3 L 2020",
        "zor-bel",
        "zor💚bel",
        "zor\0bel",
        "zorb\u{2800}el",
        "zorb%65l",
        "[zorbeΙ]@quen",
    ] {
        assert!(found("zorbel", raw), "{raw:?}");
    }
    for raw in [
        "zorbet",
        "zor bat el",
        "zerbol",
        "",
        "2020",
        "z.or.bel",
        "xzorbel",
        "zorbel20",
    ] {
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
    assert!(!found("夭竹", "竹夭 龠竹"));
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
    assert_eq!(form.joined(0, 2), Some("zorb夭"));
    assert_eq!(form.joined(1, 2), Some("夭blick"));
    assert_eq!(form.joined(2, 1), Some("blick"));
    assert_eq!(form.joined(0, 3), Some(form.run()));
    for (first, count) in [(0, 0), (2, 2), (3, 1), (usize::MAX, 1), (1, usize::MAX)] {
        assert_eq!(form.sequence(first, count), None, "{first} {count}");
        assert_eq!(form.joined(first, count), None, "{first} {count}");
    }
    let empty = &forms("...")[0];
    assert!(empty.is_empty() && empty.sequence(0, 1).is_none());
}

#[test]
fn a_form_says_what_an_earlier_one_has() {
    let known = |raw: &str, text: &str| -> Vec<bool> {
        let all = forms(raw);
        let f = all.iter().find(|f| f.text() == text).expect("a form");
        (0..f.len()).map(|n| f.known(n) > 0).collect()
    };
    let raw = "z0rb blick 20 a@b quen";
    assert_eq!(known(raw, "z0rb blick 20 a b quen"), [false; 6]);
    assert_eq!(
        known(raw, "zorb blick 20 a b quen"),
        [false, true, true, true, true, true]
    );
    assert_eq!(
        known(raw, "zorb blick 20 aab quen"),
        [true, true, true, false, true]
    );
    // Not one of them from the first form: each has another one before it
    assert_eq!(known(raw, "zorb blick zo aab quen"), [true; 5]);
    // The same word from another place is not the same token
    assert_eq!(known("zo 20", "zo zo"), [true, false]);
    assert_eq!(known("x @x x", "x ax x"), [true, false, true]);
    assert_eq!(forms("zorb")[0].known(1), 0);
    // Another encoding has other places
    let other = forms(b"zorb \xf6");
    assert!(other[1..].iter().all(|f| f.known(0) == 0));
}

/// For each token how many up to it an earlier one of these forms has too, from the same places and side by side: what
/// [`Form::known`] has to say, worked out by looking at every word of every form.
fn rows(form: &[(usize, &str)], earlier: &[Vec<(usize, &str)>]) -> Vec<usize> {
    let row = |last: usize| {
        let longest = |other: &Vec<(usize, &str)>| {
            let at = other.iter().position(|t| *t == form[last])?;
            let pairs = form[..=last].iter().rev().zip(other[..=at].iter().rev());
            Some(pairs.take_while(|(a, b)| a == b).count())
        };
        earlier.iter().filter_map(longest).max().unwrap_or(0)
    };
    (0..form.len()).map(row).collect()
}

/// Side by side here is not side by side there: what lay between them, or one half from each of two forms.
#[test]
fn the_reference_for_what_is_known_is_right() {
    let form = |text: &'static str| -> Vec<(usize, &str)> {
        let words = text.split(' ').enumerate();
        words.filter(|(_, word)| *word != ".").collect()
    };
    let known = |text, others: &[&'static str]| {
        let others: Vec<_> = others.iter().map(|o| form(o)).collect();
        rows(&form(text), &others)
    };
    assert_eq!(known("zorb blick quen", &["zorb blick quen"]), [1, 2, 3]);
    assert_eq!(known("zorb . quen", &["zorb blick quen"]), [1, 1]);
    assert_eq!(known("zorb blick quen", &["zorb . quen"]), [1, 0, 1]);
    let halves = ["zorb blick drax", "vel blick quen"];
    assert_eq!(known("zorb blick quen", &halves), [1, 2, 2]);
    assert_eq!(known("zorb blick quen", &[]), [0; 3]);
    assert_eq!(known("zorb blick", &["zorn blick"]), [0, 1]);
}

/// Called with every form that is kept, in every test, and those of the same source before it. Compares what it says is
/// known with the reference.
pub(super) fn read(forms: &[Form]) {
    let tokens = |f: &Form| -> Vec<(usize, String)> {
        let words = f.tokens().map(str::to_owned);
        f.tokens.iter().map(|t| t.from).zip(words).collect()
    };
    // Long names take this too long, and say nothing that short ones do not
    let Some((form, earlier)) = forms.split_last().filter(|(f, _)| f.len() <= 24) else {
        return;
    };
    let earlier: Vec<_> = earlier.iter().take(COMPARED).map(tokens).collect();
    let earlier: Vec<Vec<(usize, &str)>> = (earlier.iter())
        .map(|f| f.iter().map(|(at, word)| (*at, word.as_str())).collect())
        .collect();
    let own = tokens(form);
    let own: Vec<_> = own.iter().map(|(at, word)| (*at, word.as_str())).collect();
    let known: Vec<_> = (0..form.len()).map(|n| form.known(n)).collect();
    assert_eq!(known, rows(&own, &earlier), "{:?}", form.text);
}

/// Long words that differ only behind their first eight bytes, and words that signs cut up in one form alone.
#[test]
fn what_is_known_agrees_with_the_reference() {
    let words = [
        "zorbelas0",
        "zorbelas1",
        "z0rb",
        "vel",
        "v",
        "$1",
        "1$x",
        "!",
        "a|b",
        "|",
        "○",
        "a○b",
        "x!y!z",
        "aÍ",
        "2",
        "quokkel50",
        "%7A",
        "$$",
        "I1",
    ];
    let mut seed = 29_u64;
    let mut random = || {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        seed >> 33
    };
    let mut n = Normaliser::new();
    let mut tail = Tail::NONE;
    let mut most = 0;
    for _ in 0..6_000 {
        let count = 1 + random() as usize % 7;
        let name: Vec<_> = (0..count)
            .map(|_| words[random() as usize % words.len()])
            .collect();
        // Each read is compared, see `read`
        let forms = n.read_behind(&tail, name.join(" ").as_bytes()).forms;
        let known = |f: &Form| (0..f.len()).map(|n| f.known(n)).max();
        most = most.max(forms.iter().filter_map(known).max().unwrap_or(0));
        n.tail(random() as usize % 9, &mut tail);
    }
    assert!(most > 6);
}

#[test]
fn a_form_counts_characters_that_stand_alone() {
    let all = forms("a b zo c 夭 ж d");
    let singles: Vec<_> = (0..8).map(|n| all[0].singles(n)).collect();
    assert_eq!(singles, [1, 2, 0, 1, 2, 3, 4, 0]);
    // One character may have up to four bytes
    let all = forms("a \u{20000} \u{20001}");
    assert_eq!([0, 1, 2].map(|n| all[0].singles(n)), [1, 2, 3]);
}

/// What every input must hold to. The fuzz target asks the same.
fn check(n: &mut Normaliser, again: &mut Normaliser, raw: &[u8]) {
    let forms = n.read(raw).forms;
    assert!((1..=MAX_FORMS).contains(&forms.len()));
    for (at, f) in forms.iter().enumerate() {
        assert!(forms[..at].iter().all(|g| g.text != f.text));
        assert_eq!(f.tokens().collect::<Vec<_>>().join(" "), f.text);
        assert_eq!(f.tokens().collect::<String>(), f.run);
        assert!(f.tokens().all(|t| !t.is_empty()));
        assert!(f.run.chars().all(is_letter));
        // Once is as good as twice
        assert_eq!(again.read(f.text.as_bytes()).forms[0].text, f.text);
        assert_eq!(again.read(f.run.as_bytes()).forms[0].run, f.run);
        known(&forms[..at], f);
    }
}

/// What is known already is in an earlier form too, and ends there in the name and not in what is before it.
fn known(earlier: &[Form], f: &Form) {
    for last in f.before()..f.len() {
        let count = f.known(last);
        assert!(count <= last + 1);
        if count > 0 {
            let it = f.sequence(last + 1 - count, count);
            let has = |e: &Form| {
                (e.before().max(count - 1)..e.len()).any(|n| e.sequence(n + 1 - count, count) == it)
            };
            assert!(earlier.iter().any(has), "{it:?}");
        }
    }
}

#[test]
fn the_table_is_closed_over_every_character() {
    let (mut n, mut again) = (Normaliser::new(), Normaliser::new());
    for c in '\0'..=char::MAX {
        if let Kind::Text(text) = Kind::of(c) {
            for c in text.chars() {
                assert!(c == ' ' || is_open(c) || is_letter(c), "{text:?}");
                assert!(c != AMBIGUOUS || text == "I");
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
        "zorbIl10238!|$@€ %&#;6ΝΥІ○\0.-ｚ𝟎\u{200b}\u{202e}\u{301}\u{3099}\u{309a}かカ가ᄋ夭กิู่ब\u{93f}\u{94d}ཀ\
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
            assert_eq!(
                n.read(name.as_bytes()).forms,
                forms(name),
                "{before:?} {name:?}"
            );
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
        ("%", 1_000_000),
        ("%2", 500_000),
        ("%25", 400_000),
        ("&#1", 400_000),
        ("&#", 500_000),
        ("&#11111111111111111111", 50_000),
        ("a b@", 250_000),
        (".", 1_000_000),
    ] {
        let raw = format!("ཀ{}", unit.repeat(times));
        for f in n.read(raw.as_bytes()).forms {
            assert!(f.text.len() <= raw.len() * 11);
        }
    }
    assert!(n.read(&vec![0xff; 1_000_000]).forms[0].is_empty());
}

#[test]
fn a_name_of_the_longest_length_never_outgrows_its_room() {
    let mut n = Normaliser::new();
    // What makes the most forms
    n.read(b"1a1 1 a$1 $ 1a \xc5\xc6");
    let made = n.forms.len();
    let full = |n: &Normaliser| {
        let texts = n.forms.iter().flat_map(|f| [&f.text, &f.run]);
        n.bytes.capacity() == ROOM
            && texts
                .chain(n.spelt.iter().map(|s| &s.text.out))
                .all(|s| s.capacity() == ROOM)
    };
    assert!(full(&n));
    for c in '\0'..=char::MAX {
        // The characters that grow
        if matches!(Kind::of(c), Kind::Text(t) if t.len() > 2 * c.len_utf8())
            || matches!(c, '1' | '夭' | '가' | '각')
        {
            let raw = format!("1${}", c.to_string().repeat(1022 / c.len_utf8()));
            n.read(raw.as_bytes());
        }
    }
    for b in 0x80..=0xff {
        n.read(&[b; 1024]);
    }
    assert!(full(&n));
    assert!(n.forms.len() >= made);
}

/// The numbers the documentation gives.
#[test]
fn the_number_of_forms_is_bounded() {
    let count = |raw: &str| forms(raw).len();
    assert_eq!(count("Zorb Blick - Vel Dro"), 1);
    assert_eq!(count("Zorb.Blick.2020.720p.x264-QUEN"), 4);
    assert_eq!(count("Zorb.Blick.S01E02.1080p.WEB.x264-QUEN"), 7);
    assert_eq!(count("Zorb.Blick.2020.S01E02.1080p.WEB.x264-QUEN"), 9);
    // Every way to differ in one name: signs, circles, "1", a capital that looks like "I", and one with two looks
    let most = "1a1aÍ1 1a1 1 $1○a1Ν1 b$1 ●";
    assert_eq!(count(most), 49);
    let bad = [most.as_bytes(), b" 5%20x \xe6 aI1$1a1\xcd\xcd"].concat();
    let n = forms(&bad).len();
    assert!((100..=MAX_FORMS).contains(&n), "{n}");
    // The number the documentation gives
    let every = Open {
        digit: true,
        sign: true,
        ornament: true,
        one: true,
        alike: true,
        drawn: true,
    };
    let [undone, written, page] = [
        Source::Undone,
        Source::Written,
        Source::Page(Page::Windows1252),
    ]
    .map(|source| Reading::all(every, source).count());
    assert_eq!((undone, written, page), (49, 25, 25));
    assert_eq!(undone + written + 2 * page, MAX_FORMS);
}

#[test]
fn wiping_leaves_nothing_and_keeps_the_room() {
    let mut bytes = b"zorb blick".to_vec();
    bytes.truncate(4);
    let (place, room) = (bytes.as_ptr(), bytes.capacity());
    let bytes = zeroed(bytes);
    assert_eq!((bytes.as_ptr(), bytes.len()), (place, room));
    assert!(bytes.iter().all(|b| *b == 0));
    let mut tokens = forms("zorb blick quen").remove(0).tokens;
    tokens.truncate(1);
    let tokens = zeroed(tokens);
    assert!(tokens.len() >= 3 && tokens.iter().all(|t| *t == Token::default()));

    let mut n = Normaliser::new();
    n.read(EVERYWHERE);
    let mut before = Vec::new();
    texts_of(&n, |s| before.push((s.as_ptr(), s.capacity())));
    assert!(!is_wiped(&n));
    n.wipe();
    assert!(is_wiped(&n));
    let mut after = Vec::new();
    texts_of(&n, |s| after.push((s.as_ptr(), s.capacity())));
    assert_eq!(after, before);
    assert_eq!(n.read(b"zorb").forms[0].text(), "zorb");
}

/// Fills every buffer: an escape for the name as it was written, and a bad byte for the old encodings.
const EVERYWHERE: &[u8] = b"z%6Frb bl1ck \xf6 quen";

/// Every buffer that holds text.
fn texts_of(n: &Normaliser, mut see: impl FnMut(&String)) {
    n.spelt.iter().for_each(|s| see(&s.text.out));
    n.forms.iter().flat_map(|f| [&f.text, &f.run]).for_each(see);
}

/// Whether nothing is left in any buffer. That those are zeroed too, `wipe` itself checks.
pub(super) fn is_wiped(n: &Normaliser) -> bool {
    let forms = n.forms.iter().all(|f| {
        f.text.is_empty() && f.run.is_empty() && f.tokens.is_empty() && f.parts.is_empty()
    });
    forms && n.bytes.is_empty() && n.spelt.iter().all(|s| s.text == Spelling::default())
}

thread_local! {
    static DROPPED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static MOVED: std::cell::RefCell<Vec<(usize, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Called at the end of `Drop`, before the buffers go: whether they are empty.
pub(super) fn dropped(wiped: bool) {
    DROPPED.set(Some(wiped));
}

impl Normaliser {
    /// For the tests of the engine, which holds one.
    pub(crate) fn holds_nothing(&self) -> bool {
        is_wiped(self)
    }
}

/// Called when a buffer moved, with where it was and where it is.
pub(super) fn moved(from: usize, to: usize) {
    MOVED.with_borrow_mut(|all| all.push((from, to)));
}

#[test]
fn what_is_pushed_never_moves_without_a_wipe() {
    let mut buffer = Vec::new();
    let mut at = buffer.as_ptr() as usize;
    MOVED.take();
    for n in 0..100_u64 {
        push(&mut buffer, n);
        for (from, to) in MOVED.take() {
            assert_eq!(from, at);
            at = to;
        }
        assert_eq!(buffer.as_ptr() as usize, at);
    }
    assert!(buffer.into_iter().eq(0..100));
}

#[test]
fn dropping_wipes() {
    let mut n = Normaliser::new();
    let mut tail = Tail::NONE;
    n.read(EVERYWHERE);
    n.tail(99, &mut tail);
    assert!(
        n.spelt
            .iter()
            .all(|s| !s.text.out.is_empty() && !s.text.words.is_empty())
    );
    assert!(
        [&tail.undone, &tail.written]
            .iter()
            .all(|s| !s.out.is_empty() && !s.words.is_empty())
    );
    assert!(tail.undone != tail.written);
    DROPPED.set(None);
    drop(n);
    assert_eq!(DROPPED.replace(None), Some(true));
    drop(tail);
    assert_eq!(DROPPED.get(), Some(true));
}

/// A buffer that moves leaves nothing in the old one, and none moves in any other way.
#[test]
fn a_buffer_that_grows_wipes_the_one_it_was() {
    let mut buffer = Vec::with_capacity(4);
    buffer.extend_from_slice(b"zorb");
    let place = buffer.as_ptr();
    let old = grow(&mut buffer, 3);
    assert_eq!((buffer.as_slice(), buffer.capacity()), (&b"zorb"[..], 8));
    assert_eq!((old.as_ptr(), old.len()), (place, 0));
    assert!(zeroed(old).iter().all(|b| *b == 0));

    let (mut n, mut tail) = (Normaliser::new(), Tail::NONE);
    // Where all buffers are and what room they have. A new form brings new ones, which nothing was in
    let places = |n: &Normaliser, tail: &Tail| {
        let mut all = vec![(n.bytes.as_ptr() as usize, n.bytes.capacity())];
        let spellings = n
            .spelt
            .iter()
            .map(|s| &s.text)
            .chain([&tail.undone, &tail.written]);
        for s in spellings {
            all.push((s.out.as_ptr() as usize, s.out.capacity()));
            all.push((s.words.as_ptr() as usize, s.words.capacity()));
        }
        for f in &n.forms {
            all.extend([&f.text, &f.run].map(|s| (s.as_ptr() as usize, s.capacity())));
            all.push((f.tokens.as_ptr() as usize, f.tokens.capacity()));
            all.push((f.parts.as_ptr() as usize, f.parts.capacity()));
        }
        all
    };
    // As many as there can be
    n.read(b"1a1a\xc3\x8d1 1a1 1 $1\xe2\x97\x8ba1\xce\x9d1 b$1 %41 \xcd\xe6I");
    // Follows each buffer through all moves that were told: if it is anywhere else, it moved by itself
    let follow = |before: &[(usize, usize)], after: &[(usize, usize)]| {
        let moves = MOVED.take();
        // One without room is nowhere yet
        let some = before.iter().zip(after).filter(|((_, room), _)| *room > 0);
        for ((from, _), (to, _)) in some {
            let mut at = *from;
            for (old, new) in &moves {
                if at == *old {
                    at = *new;
                }
            }
            assert_eq!(at, *to);
        }
        moves.len()
    };
    MOVED.take();
    let mut seen = 0;
    for len in [3, 40, 9, 700, 30, 5_000, 1_000, 30_000, 2] {
        for unit in [
            "zorb",
            "z ",
            "\u{fdfa}",
            "1$a ",
            "%41",
            "\u{e01}\u{e31}",
            "\u{ac01}",
        ] {
            let raw = [unit.repeat(len).as_bytes(), b"\xf6"].concat();
            for letters in [len, 4] {
                let before = places(&n, &tail);
                n.read_behind(&tail, &raw);
                n.tail(letters, &mut tail);
                seen += follow(&before, &places(&n, &tail));
            }
        }
    }
    assert!(seen > 20, "{seen}");
    // Behind a tail that is longer than all it ever held
    let mut other = Normaliser::new();
    other.read(b"1 a%41 \xf6");
    n.read(&b"z1rb ".repeat(9_000));
    n.tail(usize::MAX, &mut tail);
    MOVED.take();
    let before = places(&other, &tail);
    other.read_behind(&tail, b"a%41 \xf6");
    assert!(follow(&before, &places(&other, &tail)) > 6);
    // Then all have the room they need
    let before = places(&n, &tail);
    for raw in ["quokkel", "zorb blick quen veldro mimble 1234 tazzig"] {
        n.read_behind(&tail, raw.as_bytes());
        n.tail(9, &mut tail);
    }
    assert_eq!(places(&n, &tail), before);
}

#[test]
fn nothing_prints_what_a_stranger_wrote() {
    let mut n = Normaliser::new();
    n.read(b"zorb blick");
    assert_eq!(format!("{n:?}"), "Normaliser");
    assert_eq!(
        format!("{:?}", n.read(b"zorb blick").forms[0]),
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
    let mut add = |bytes: &[u8]| {
        for b in bytes.iter().chain(&[0xff]) {
            digest = (digest ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    // All the table says of each character: a mark, for one, does nothing in most names
    for c in '\0'..=char::MAX {
        add(&(value(c) & (SMALL | 511)).to_le_bytes());
        if let Kind::Text(text) = Kind::of(c) {
            add(text.as_bytes());
        }
        add(&[spelling(c).unwrap_or(0xfe)]);
    }
    for (plain, drawn) in LOOKS {
        add(format!("{plain}{drawn}").as_bytes());
    }
    // What is done with it
    let mut n = Normaliser::new();
    let mut add_name = |raw: &[u8]| {
        n.read(raw)
            .forms
            .iter()
            .for_each(|f| add(f.text.as_bytes()));
    };
    for raw in [
        "z0rb3 20 b!1ck| $1 7z0",
        "veIdro ZΝΗΥ 0123456789",
        "zorb%20blick &#122; %5cora",
        "aÍ1$○xΝ2 yrn$t𐌠",
        "가각夭竹zorb",
        // Two marks each: with a class, in both orders, and without
        "ཀ\u{f71}\u{f72} ཀ\u{f72}\u{f71}\u{f72} ཀ\u{f74}\u{f72}\u{f80}",
        "ब\u{93f}\u{940} ब\u{940}\u{93f}\u{93f} ก\u{e35}\u{e38} ก\u{e38}\u{e35}",
        "क\u{bbf} ཀ\u{e35} か\u{3099}\u{309a} カ\u{309a}\u{3099}",
    ] {
        add_name(raw.as_bytes());
    }
    let page: Vec<u8> = (0x80..=0xff).flat_map(|b| [b, b'x']).collect();
    add_name(&page);
    assert_eq!(
        (VERSION, UNICODE, digest),
        (1, "18.0.0", 3_400_134_761_747_401_649)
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
            let first = n.read(format!("{lead}{}", c[0]).as_bytes()).forms;
            for (at, spelling) in c.iter().enumerate().skip(1) {
                let forms = other.read(format!("{lead}{spelling}").as_bytes()).forms;
                assert_eq!(first[0], forms[0], "{line}");
                // The last two spellings may be drawn otherwise, so the letter may have other looks
                assert!(at > 2 || first == forms, "{line}");
            }
        }
        cases += 1;
    }
    assert!(cases > 19_000, "{cases}");
}

/// Makes the next number of a fixed row.
struct Row(u64);

impl Row {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % below
    }

    /// A short name of what the readings, the fast paths and the escapes turn on.
    fn name(&mut self) -> Vec<u8> {
        #[rustfmt::skip]
        const PIECES: [&str; 52] = [
            "a", "b", "z", "l", "I", "L", "A", "Z", "S", "+", "0", "1", "2", "5", "9", "!", "$", "@", "|", " ", ".", "-",
            "_", "/", "%7A", "%25", "%", "&#111;", "&#x31;", "zorb", "Quokkel", "2020", "x264", "Í", "Ν", "○", "●", "é",
            "\u{301}", "\u{200b}", "夭", "각", "ཀ\u{f72}", "\u{f71}", "ﷺ", "ก", "ж", "ⅿ", "½", "ß", "🄰", "№",
        ];
        let mut raw = Vec::new();
        for _ in 0..self.next(16) {
            match self.next(20) {
                0 => raw.push(self.next(256) as u8),
                1 => {
                    let c = char::from_u32(self.next(0x20000) as u32).unwrap_or('a');
                    raw.extend_from_slice(c.to_string().as_bytes());
                }
                _ => raw.extend_from_slice(PIECES[self.next(PIECES.len())].as_bytes()),
            }
        }
        raw
    }
}

/// The two passes without their short cuts: every character goes through the table, and every word through
/// [`Reading::letter`]. This is how they were first written, before a torrent of 100,000 names had to be quick.
fn slow(raw: &[u8]) -> Vec<(String, String)> {
    let utf8 = std::str::from_utf8(raw).is_ok();
    let mut undone = raw.to_vec();
    unescape(&mut undone);
    let sources = [
        (Source::Undone, true),
        (Source::Written, undone.len() < raw.len()),
        (Source::Page(Page::Windows1252), !utf8),
        (Source::Page(Page::Windows1251), !utf8),
    ];
    let mut all: Vec<(String, String)> = Vec::new();
    for (source, _) in sources.into_iter().filter(|(_, wanted)| *wanted) {
        let bytes = if source == Source::Written {
            raw
        } else {
            &undone
        };
        let mut spelt = Spelt::default();
        if let Source::Page(page) = source {
            bytes.iter().for_each(|b| spelt.char(page.char(*b)));
        } else {
            for chunk in bytes.utf8_chunks() {
                chunk.valid().chars().for_each(|c| spelt.char(c));
                if !chunk.invalid().is_empty() {
                    spelt.small = None;
                    spelt.apart = true;
                }
            }
        }
        let open = spelt.text.out.chars().map(Open::of);
        for r in Reading::all(open.fold(Open::default(), Open::or), source) {
            let words = spelt.text.out.split(|c| c == ' ' || r.signs.separate(c));
            let words = words.map(|w| w.trim_end_matches(['!', 'L']));
            let read = |word: &str| -> String {
                let letters = r.digits.letters(word);
                let letter = |(at, c)| r.letter(c, letters.contains(&at));
                word.char_indices().map(letter).collect()
            };
            let words: Vec<_> = words.filter(|w| !w.is_empty()).map(read).collect();
            let form = (words.join(" "), words.concat());
            if !all.contains(&form) {
                all.push(form);
            }
        }
    }
    all
}

#[test]
fn the_short_cuts_change_nothing() {
    let (mut n, mut row) = (Normaliser::new(), Row(0x5eed));
    let mut compare = |raw: &[u8]| {
        let fast = n.read(raw).forms.iter();
        let fast: Vec<_> = fast.map(|f| (f.text.clone(), f.run.clone())).collect();
        assert_eq!(fast, slow(raw), "{raw:?}");
    };
    (0..=0x7f_u8).for_each(|b| {
        for around in ["", "a", "Z", "1", "夭", "$"] {
            compare(&[around.as_bytes(), &[b], around.as_bytes()].concat());
        }
    });
    // Both sides of the lengths where the way of copying changes
    for len in [3, 4, 5, 31, 32, 33] {
        compare(
            &b"a1Zb0!L5"[..]
                .iter()
                .copied()
                .cycle()
                .take(len)
                .collect::<Vec<_>>(),
        );
    }
    for _ in 0..60_000 {
        compare(&row.name());
    }
}

/// Both ends of a number are its start: this was once a slice that ended before it began.
#[test]
fn a_word_of_digits_alone_is_read_in_every_way() {
    for word in [
        "1",
        "20",
        "2020",
        "5007",
        "10101010101010101010101010101010101010",
    ] {
        assert_eq!(Digits::Inner.letters(word), word.len()..word.len());
        assert!(reads(word, word));
    }
    assert!(reads("2020", "zozo") && reads("zorb 20", "zorb zo"));
}

/// The name's own part of a form.
fn own(f: &Form) -> &str {
    f.sequence(f.before(), f.len() - f.before()).unwrap_or("")
}

#[test]
fn a_word_cut_by_a_separator_is_whole_behind_a_tail() {
    let (mut n, mut tail) = (Normaliser::new(), Tail::NONE);
    n.read(b"Blick/vel quok");
    n.tail(20, &mut tail);
    let f = &n.read_behind(&tail, b"kel.dro").forms[0];
    assert_eq!((f.text(), f.before()), ("blick vel quok kel dro", 3));
    assert_eq!(f.joined(2, 2), Some("quokkel"));
    // Whole words, as few as hold enough
    n.read(b"Blick/vel quok");
    n.tail(5, &mut tail);
    assert_eq!(n.read_behind(&tail, b"kel").forms[0].text(), "vel quok kel");
    // Over more than two parts, one letter each
    let mut tail = Tail::NONE;
    for part in ["q", "u", "o", "k", "k", "e"] {
        n.read_behind(&tail, part.as_bytes());
        n.tail(20, &mut tail);
    }
    let f = &n.read_behind(&tail, b"l").forms[0];
    assert_eq!((f.joined(0, 7), f.before()), (Some("quokkel"), 6));
    // Nothing of its own, and nothing before
    assert_eq!(n.read_behind(&tail, b"..").forms[0].before(), 6);
    assert_eq!(n.read_behind(&Tail::NONE, b"l").forms[0].before(), 0);
}

#[test]
fn a_tail_is_read_as_its_name_is() {
    let (mut n, mut tail) = (Normaliser::new(), Tail::NONE);
    let mut behind = |before: &[u8], raw: &[u8], wanted: &str| {
        n.read(before);
        n.tail(20, &mut tail);
        let forms = n.read_behind(&tail, raw).forms;
        forms.iter().any(|f| f.joined(0, f.len()) == Some(wanted))
    };
    // Digits, signs and escapes on either side
    assert!(behind(b"qu0k", b"kel", "quokkel"));
    assert!(behind(b"quok", b"k3l", "quokkel"));
    assert!(behind(b"qu%6Fk", b"kel", "quokkel"));
    assert!(behind(b"quok", b"k&#101;l", "quokkel"));
    assert!(behind(b"%5co", b"ra", "5cora"));
    // One way of reading for all of it: escapes are undone on both sides or on neither
    assert!(!behind(b"%5co", b"&#114;a", "5cora"));
    // What is not there in every reading does not count: signs here stand between two halves
    let signs = [&b"quok "[..], &[b'$'; 60]].concat();
    assert!(behind(&signs, b"kel", "quokkel"));
}

/// What a name says alone it also says behind any other: a tail only adds.
#[test]
fn a_tail_takes_no_form_away() {
    let (mut n, mut alone) = (Normaliser::new(), Normaliser::new());
    let (mut row, mut tail) = (Row(0x7a11), Tail::NONE);
    for turn in 0..40_000 {
        let (before, raw) = (row.name(), row.name());
        // Bad bytes are read in other encodings, which a name before it need not be in
        let utf8 = String::from_utf8_lossy(&raw).into_owned();
        n.read(&before);
        let letters = [0, 1, 7, 30][turn % 4];
        n.tail(letters, &mut tail);
        let behind = n.read_behind(&tail, utf8.as_bytes()).forms;
        for f in alone.read(utf8.as_bytes()).forms {
            let same = behind.iter().any(|b| own(b) == f.text());
            assert!(same, "{before:?} {utf8:?} {:?}", f.text());
        }
        for (at, f) in behind.iter().enumerate() {
            assert!(
                f.tokens[..f.before]
                    .iter()
                    .all(|t| t.from < f.tokens.get(f.before).map_or(usize::MAX, |t| t.from))
            );
            assert_eq!(f.tokens().collect::<Vec<_>>().join(" "), f.text);
            known(&behind[..at], f);
        }
    }
}

/// Behind a tail a name has the very forms it has behind the whole name, seen from its own first word. For names that
/// are UTF-8: the next test has the others.
#[test]
fn a_tail_is_as_good_as_the_whole_name_before() {
    let (mut n, mut whole) = (Normaliser::new(), Normaliser::new());
    let (mut row, mut tail) = (Row(0xd1f), Tail::NONE);
    const LETTERS: usize = 6;
    for _ in 0..40_000 {
        let [before, raw] =
            [row.name(), row.name()].map(|r| String::from_utf8_lossy(&r).into_owned());
        n.read(before.as_bytes());
        n.tail(LETTERS, &mut tail);
        // The last letters before the name, and all of the name
        let ends = |f: &Form, before: usize| -> (String, String) {
            let run = f.joined(0, before).unwrap_or("");
            let from = run
                .char_indices()
                .rev()
                .nth(LETTERS - 1)
                .map_or(0, |(at, _)| at);
            let own = f.sequence(before, f.len() - before).unwrap_or("");
            (run[from..].to_owned(), own.to_owned())
        };
        let behind = n.read_behind(&tail, raw.as_bytes()).forms.iter();
        let behind: Vec<_> = behind.map(|f| ends(f, f.before())).collect();
        let path = format!("{before}/{raw}");
        for f in whole.read(path.as_bytes()).forms {
            // Where the name begins in this form is where some form behind the tail has it
            let found = (0..=f.len()).any(|at| behind.contains(&ends(f, at)));
            assert!(found, "{path:?} {:?}", f.text());
        }
    }
}

/// The one thing a tail loses, and what says so.
#[test]
fn a_tail_holds_no_old_encoding() {
    let has = |names: Names, word: &str| names.forms.iter().any(|f| f.run().contains(word));
    let (mut n, mut tail) = (Normaliser::new(), Tail::NONE);
    assert!(has(n.read(b"qu\xf6k/kel"), "quokkel"));
    let first = n.read(b"qu\xf6k");
    assert!(!first.utf8);
    assert!(has(first, "quok"));
    n.tail(20, &mut tail);
    assert!(!has(n.read_behind(&tail, b"kel"), "quokkel"));
    assert!(has(n.read_behind(&tail, b"kel"), "kkel"));
}

#[test]
fn the_work_is_counted_and_follows_the_input() {
    let mut n = Normaliser::new();
    let mut work = |raw: &[u8]| n.read(raw).work;
    let (short, long) = (work(b"zorb blick"), work(&b"zorb blick ".repeat(100)));
    assert!(short >= 10 && long > 50 * short);
    // Readings that give nothing new are paid for as well
    assert!(work(b"1$1$1$1$1$") > 2 * work(b"zzzzzzzzzz"));
    // The budget of the engine is counted in these: whoever changes them must look at it again
    let most = "1a1aÍ1 1a1 1 $1○a1Ν1 b$1 ●";
    let counted = ["zorb blick", "z0rb.blick.2020", most].map(|raw| work(raw.as_bytes()));
    assert_eq!(counted, [159, 904, 37_468]);
    assert_eq!(
        [work(b"zorb\xf6blick"), work("\u{fdfa}".as_bytes())],
        [973, 377]
    );
    // One character that becomes many, and bytes that are no text
    assert!(work("\u{fdfa}".as_bytes()) > 3 * work("\u{4e00}".as_bytes()));
    assert!(work(&[0xff; 60]) > 3 * work(&[b' '; 60]));
    let mut tail = Tail::NONE;
    n.read(&b"zorb ".repeat(50));
    assert_eq!(
        [5, 200].map(|letters| n.tail(letters, &mut tail)),
        [152, 3_032]
    );
    assert!(n.read_behind(&tail, b"a").work > 2 * n.read(b"a").work);
}

#[test]
fn a_tail_says_nothing_and_is_wiped() {
    let (mut n, mut tail) = (Normaliser::new(), Tail::NONE);
    n.read(b"z%6Frb");
    n.tail(9, &mut tail);
    assert_eq!(format!("{tail:?}"), "Tail");
    assert!(tail != Tail::NONE);
    tail.wipe();
    assert_eq!(tail, Tail::NONE);
}

#[test]
fn what_a_reader_sees_is_counted() {
    let mut n = Normaliser::new();
    for (text, count) in [
        ("", 0),
        ("zorb", 4),
        ("zörb7", 5),
        ("夭夬", 2),
        // Syllables, with a consonant at the end or two or none, and letters that are none
        ("한", 1),
        ("하", 1),
        ("한하닭한", 4),
        ("ㅋㅋㅋ", 3),
        ("ㅏ", 1),
        ("ㅏㅏ", 2),
        ("한z한", 3),
        // Vowel signs, which belong to the letter before them
        ("कि", 1),
        ("कखगि", 3),
    ] {
        let form = n.plain(text).unwrap();
        assert_eq!(shown(form.run()), count, "{text}");
    }
}

#[test]
fn a_character_can_have_a_separator_in_it() {
    for c in ['-', ' ', '⒈', '⑴', '½'] {
        assert!(separates(c), "{c}");
    }
    for c in ['z', 'é', 'ß', '7', '한', '夭', '\u{301}', 'Ν'] {
        assert!(!separates(c), "{c}");
    }
}
