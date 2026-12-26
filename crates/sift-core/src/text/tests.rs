use super::*;

fn cleaned(raw: &[u8]) -> (String, bool, bool) {
    let mut out = String::new();
    let odd = clean(raw, &mut out);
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
fn the_scratch_never_grows_and_is_wiped() {
    let mut s = Scratch::new(100);
    let (at, room) = (s.0.as_ptr(), s.0.capacity());
    // The worst there is: every byte becomes three
    for raw in [[1u8; 100], [0xff; 100], [b'a'; 100]] {
        assert_eq!(s.clean(&raw).len(), if raw[0] == b'a' { 100 } else { 300 });
        assert_eq!((s.0.as_ptr(), s.0.capacity()), (at, room));
    }
    s.wipe();
    assert_eq!(s.0.capacity(), 0);
}
