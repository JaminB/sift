use super::*;

#[test]
fn an_argument_stays_one() {
    let line = |argument| command_line(Path::new(r"C:\a b\sift.exe"), argument);
    let fine = String::from_utf16(&line(r"role:x y@C:\d").unwrap()).unwrap();
    assert_eq!(fine, "\"C:\\a b\\sift.exe\" \"role:x y@C:\\d\"\0");
    for bad in ["a\"b", r"a\", "a\0b"] {
        assert!(line(bad).is_err(), "{bad:?}");
    }
}
