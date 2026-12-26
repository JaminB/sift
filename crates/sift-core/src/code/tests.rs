use super::*;
use crate::{guess, record::Attributes};

fn file(path: &str, executable: bool) -> File {
    File {
        path: path.into(),
        length: 1,
        attributes: Attributes {
            executable,
            ..Attributes::default()
        },
    }
}

#[test]
fn by_the_ending() {
    for (path, want) in [
        ("Quill.exe", Some(Code::Program)),
        ("a/b/Quill.EXE", Some(Code::Program)),
        ("Glass Road.mkv.exe", Some(Code::Program)),
        ("Quill.exe. .", Some(Code::Program)),
        ("Quill.msixbundle", Some(Code::Installer)),
        ("a.SettingContent-ms", Some(Code::Script)),
        (".bat", Some(Code::Script)),
        ("Prices.xlsm", Some(Code::Macros)),
        ("Quill.exe/read me", None),
        ("Quill.exe.txt", None),
        ("Glass Road.mkv", None),
        ("Quill.iso", None),
        ("exe", None),
        ("a.", None),
        ("", None),
        ("a.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaexe", None),
    ] {
        assert_eq!(code(&file(path, false)), want, "{path}");
    }
}

#[test]
fn the_mark_counts_only_without_an_ending() {
    assert_eq!(code(&file("bin/quill", true)), Some(Code::Program));
    assert_eq!(code(&file("bin/quill", false)), None);
    assert_eq!(code(&file("Glass Road.mkv", true)), None);
    assert_eq!(code(&file("quill.sh", true)), Some(Code::Script));
}

/// `guess.rs` calls fewer endings software, but none that is missing here.
#[test]
fn whatever_counts_as_software_can_run_code() {
    let letters = || (b'a'..=b'z').chain(b'0'..=b'9').map(char::from);
    let mut endings = vec!["msix".to_owned(), "appimage".to_owned()];
    for a in letters() {
        for b in letters() {
            endings.extend(letters().map(|c| String::from_iter([a, b, c])));
        }
    }
    let software: Vec<_> = endings.iter().filter(|e| guess::is_software(e)).collect();
    assert!(software.len() > 10);
    for e in software {
        assert!(of(e).is_some(), "{e}");
    }
}
