use super::*;

fn cleaned(raw: &[u8]) -> (String, bool, bool) {
    let mut out = String::new();
    let odd = clean(raw, |c| out.push(c));
    (out, odd.direction, odd.control)
}

#[test]
fn ordinary_text_is_left_alone() {
    for s in [
        "Night Harbor (2019)",
        " two  spaces ",
        "Ночная гавань",
        "夜の港",
        "می\u{200c}خواهم",
        "👩\u{200d}🚀",
        "..",
        "a\\b",
        "<b>",
        "",
    ] {
        assert_eq!(cleaned(s.as_bytes()), (s.to_owned(), false, false));
    }
}

#[test]
fn what_could_do_harm_is_replaced_or_left_out() {
    // A terminal's escape
    assert_eq!(
        cleaned(b"a\x1b[31mb\0\x7f\xc2\x9b"),
        ("a\u{fffd}[31mb\u{fffd}\u{fffd}\u{fffd}".into(), false, true)
    );
    // Reads as "harbor-exe.mkv" on a screen
    assert_eq!(
        cleaned("harbor-\u{202e}vkm.exe".as_bytes()),
        ("harbor-vkm.exe".into(), true, false)
    );
    assert_eq!(
        cleaned("\u{2067}a\u{2069}".as_bytes()),
        ("a".into(), true, false)
    );
    assert_eq!(
        cleaned("a\r\n\tb\u{2028}c\u{85}d".as_bytes()),
        ("a   b c d".into(), false, false)
    );
    assert_eq!(
        cleaned("\u{feff}a\u{200b}\u{200e}\u{ad}b\u{e0041}".as_bytes()),
        ("ab".into(), false, false)
    );
    assert_eq!(cleaned(b"a/b").0, "a\u{fffd}b");
    assert_eq!(cleaned(b"a\xffb\xe2\x82").0, "a\u{fffd}b\u{fffd}");
}

#[test]
fn what_nobody_sees_is_left_out() {
    for c in [
        '\u{34f}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180b}',
        '\u{180e}',
        '\u{200b}',
        '\u{2064}',
        '\u{3164}',
        '\u{fe0f}',
        '\u{ffa0}',
        '\u{fff9}',
        '\u{fffa}',
        '\u{fffb}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{e0001}',
        '\u{e0100}',
        '\u{e01ef}',
    ] {
        let got = cleaned(format!("a{c}b").as_bytes());
        assert_eq!(got, ("ab".into(), false, false), "{:x}", c as u32);
    }
    for c in ('\u{202a}'..='\u{202e}').chain('\u{2066}'..='\u{2069}') {
        let got = cleaned(format!("a{c}b").as_bytes());
        assert_eq!(got, ("ab".into(), true, false), "{:x}", c as u32);
    }
    // Their neighbours are letters or marks that show
    for c in [
        '\u{350}', '\u{1161}', '\u{180a}', '\u{2010}', '\u{3165}', '\u{fe10}', '\u{fffc}',
    ] {
        assert_eq!(cleaned(format!("a{c}b").as_bytes()).0, format!("a{c}b"));
    }
}

fn ways(raw: &str) -> [String; 5] {
    let r = Readings::of(raw.as_bytes());
    r.all(raw.as_bytes())
        .map(|w| String::from_utf8_lossy(w).into_owned())
}

#[test]
fn a_string_is_given_in_all_the_ways_it_may_be_met() {
    assert_eq!(ways("Glass Road"), ["Glass Road"; 5]);
    assert_eq!(
        ways("a\\b/c"),
        ["a\\b/c", "a\\b\u{fffd}c", "abc", "abc", "abc"]
    );
    assert_eq!(
        ways("x/\u{202e}lm/k.exe"),
        [
            "x/\u{202e}lm/k.exe",
            "x\u{fffd}lm\u{fffd}k.exe",
            "x\u{202e}lmk.exe",
            "xexe.kml",
            "xlmk.exe"
        ]
    );
    assert_eq!(ways("ä\0"), ["ä\0", "ä\u{fffd}", "ä\0", "ä\0", "ä\0"]);
}

#[test]
fn turned_text_reads_as_on_a_screen() {
    let shown = |s: &str| ways(s)[3].clone();
    for (raw, want) in [
        ("\u{202e}akkouq", "quokka"),
        ("a \u{202e}cba\u{202c} d", "a abc d"),
        ("\u{202e}äöü", "üöä"),
        // Words change places
        ("\u{2067}kka\u{61c}quo\u{2069}", "quokka"),
        ("\u{202b}kka\u{200f}quo", "quokka"),
        // Upright again inside, twice, and two that touch are one
        ("\u{202e}c\u{202d}12\u{202c}a", "a12c"),
        ("\u{202e}c\u{202d}12\u{202c}\u{202d}34\u{202c}a", "a1234c"),
        ("\u{202e}c\u{202e}b\u{202c}a", "abc"),
        // Isolates stay apart
        ("\u{202e}c\u{2066}12\u{2069}\u{2066}34\u{2069}a", "a3412c"),
        // Letters keep their direction where nothing overrides it
        ("\u{202b}ab\u{202e}dc", "abcd"),
        // These close nothing
        ("\u{202e}akk\u{2069}ouq", "quokka"),
        ("\u{2069}\u{202c}\u{202e}akkouq", "quokka"),
        ("\u{2067}\u{202e}kka\u{2069}ouq", "akkouq"),
        ("\u{202e}\u{2068}ab\u{202c}cd\u{2069}e", "eabcd"),
    ] {
        assert_eq!(shown(raw), want, "{raw:?}");
    }
    // Marks past the deepest level change nothing, and neither do their ends
    let deep = |n: usize| {
        let marks = "\u{202e}".repeat(n);
        shown(&format!("{marks}cb{}a", "\u{202c}".repeat(n - 1)))
    };
    for n in [1, 2, 62, 63, 64, 65, 150] {
        assert_eq!(deep(n), "abc", "{n}");
    }
    let isolates = format!(
        "\u{202e}{}b{}a",
        "\u{2067}".repeat(150),
        "\u{2069}".repeat(150)
    );
    assert_eq!(shown(&isolates), "ab");
    // For a program that leaves only the isolates in
    let raw = "\u{2067}kka\u{61c}\u{202e}quo\u{202c}";
    assert_eq!(ways(raw)[3..], ["ouqkka", "quokka"]);
    // Bytes that are no text keep their place
    let raw = [&b"a\xff"[..], "\u{202e}".as_bytes(), b"c\xfeb"].concat();
    assert_eq!(
        Readings::of(&raw).all(&raw)[3],
        "a\u{fffd}b\u{fffd}c".as_bytes()
    );
}

#[test]
fn every_mark_is_seen() {
    let all = ['\u{61c}', '\u{200e}', '\u{200f}'].into_iter();
    for c in all
        .chain('\u{202a}'..='\u{202e}')
        .chain('\u{2066}'..='\u{2069}')
    {
        assert!(is_mark(c) && has_marks(format!("ab{c}c").as_bytes()));
    }
    let others = "aä\u{61b}\u{61d}\u{200d}\u{2010}\u{2029}\u{202f}\u{2065}\u{206a}\u{34f}";
    assert!(!has_marks(others.as_bytes()) && !others.chars().any(is_mark));
    // A slash inside a mark hides it until it is taken out
    let hidden = b"\xe2/\x80\\\xaeakkouq";
    assert_eq!(Readings::of(hidden).all(hidden)[3], b"quokka");
}

#[test]
fn clean_text_is_known_as_such() {
    for good in ["", "Glass Harbour", "ü", "a\u{200d}b", "\u{fffd}", "a\\b"] {
        assert!(is_clean(good, 13), "{good:?}");
    }
    for bad in [
        "a/b",
        "a\tb",
        "\n",
        "\u{1b}[31m",
        "a\0",
        "\u{85}",
        "\u{202e}",
        "a\u{202e}",
        "\u{2028}",
        "\u{feff}a",
        "a\u{ad}b",
    ] {
        assert!(!is_clean(bad, 99), "{bad:?}");
    }
    // As many bytes as it may have come from at least
    assert!(!is_clean("abcd", 3));
    assert!(!is_clean("üü", 3));
    assert!(is_clean("ab\u{fffd}", 3));
    assert!(!is_clean("abc\u{fffd}", 3));
    // Whatever comes out of `clean` passes, and at the length it came from
    let mut n = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..20_000 {
        let raw: Vec<_> = (0..8)
            .flat_map(|_| {
                n ^= n << 13;
                n ^= n >> 7;
                n ^= n << 17;
                let c = char::from_u32(n as u32 % 0x3000).unwrap_or('/');
                match n >> 60 {
                    0..=3 => vec![(n >> 40) as u8],
                    _ => c.to_string().into_bytes(),
                }
            })
            .collect();
        let mut kept = String::new();
        clean(&raw, |c| kept.push(c));
        assert!(is_clean(&kept, raw.len()), "{raw:?}");
    }
}
