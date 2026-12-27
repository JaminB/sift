use super::*;
use crate::{guess, record::Attributes, text::Oddities};

fn file(path: &str, executable: bool) -> File {
    File {
        path: path.into(),
        length: 1,
        attributes: Attributes {
            executable,
            ..Attributes::default()
        },
        oddities: Oddities::default(),
        beside: crate::code::Beside::Same,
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
        ("a.SettingContent-ms", Some(Code::Shortcut)),
        (".bat", Some(Code::Script)),
        ("Prices.xlsm", Some(Code::Macros)),
        ("Quill.exe/read me", None),
        ("Quill.exe.txt", None),
        ("Glass Road.mkv", None),
        ("Quill.iso", None),
        ("exe", None),
        ("a.", None),
        ("Quill.dll", Some(Code::Library)),
        ("libquill.so", Some(Code::Library)),
        ("libquill.so.6", Some(Code::Library)),
        ("libquill.SO.6.0.21", Some(Code::Library)),
        // A part of a split file, or an old copy
        ("Quill.exe.001", None),
        ("quill-2.1", None),
        ("site.url", Some(Code::Link)),
        ("a.msixbundles", None),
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
    // A version is no ending
    assert_eq!(code(&file("bin/quill-2.1", true)), Some(Code::Program));
    assert_eq!(code(&file("quill-2.1.14", true)), Some(Code::Program));
    assert_eq!(code(&file("Glass Road.mkv.001", true)), None);
    assert_eq!(code(&file("libquill.so.6", true)), Some(Code::Library));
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

/// Said once more, so that no line of the list goes or comes by accident: each one changes a label that people see.
#[test]
fn the_list_is_this_one() {
    let want = [
        (
            Code::Program,
            "appimage com cpl efi elf exe gadget jar jnlp pif scr wll xll",
        ),
        (
            Code::Installer,
            "aab air apk apkm apks appinstaller application appx appxbundle crx deb diagcab dmg flatpak flatpakref inf \
             ipa mpkg msi msix msixbundle msp mst msu pkg rpm run snap vsix vsto whl xap xapk xpi",
        ),
        (
            Code::Library,
            "asi ax class dex dll drv dylib ko ocx pyd so sys",
        ),
        (
            Code::Script,
            "a3x ahk applescript au3 bash bat chm cmd command csh fish hta js jse ksh lua mjs msc php pl ps1 ps1xml psc1 psd1 psm1 py pyc pyw pyz pyzw rb reg scpt sct sh tcl \
             terminal vbe vbs workflow wsb wsc wsf wsh zsh",
        ),
        (
            Code::Shortcut,
            "appref-ms desktop lnk scf settingcontent-ms",
        ),
        (
            Code::Link,
            "inetloc library-ms searchconnector-ms url webloc",
        ),
        (
            Code::Macros,
            "accdb accde ade docm dotm mdb mde potm ppam ppsm pptm sldm xla xlam xlsb xlsm xltm",
        ),
    ];
    for ((kind, list), (is, words)) in ENDINGS.into_iter().zip(want) {
        assert_eq!(kind, is);
        let mut list = list.to_vec();
        list.sort_unstable();
        assert_eq!(list.join(" "), words);
        for ending in list {
            // Each is found, so none is in another kind too, or longer than what is looked up
            assert_eq!(of(ending), Some(kind), "{ending}");
        }
        let started = [Code::Program, Code::Installer].contains(&kind);
        assert_eq!(kind.is_started(), started);
    }
}

#[test]
fn what_the_labels_of_a_torrent_are_made_of() {
    let files = [
        "site.url",
        "Glass Road.mkv",
        "a/quill.dll",
        "Quill.exe",
        "b/quill.dll",
        "Quill.lnk",
    ];
    let files = files.map(|path| file(path, false));
    let found: Vec<_> = kinds(&files)
        .iter()
        .map(|k| (k.code, k.files, k.first))
        .collect();
    let want = [
        (Code::Program, 1, 3),
        (Code::Shortcut, 1, 5),
        (Code::Library, 2, 2),
        (Code::Link, 1, 0),
    ];
    assert_eq!(found, want);
    assert!(kinds(&files[1..2]).is_empty());
}

#[test]
fn what_the_other_name_says() {
    for (n, code) in CODES.into_iter().enumerate() {
        assert_eq!(code as usize, n);
        assert_eq!(Beside::of(None, Some(code)), Beside::Runs(code));
        assert_eq!(Beside::of(Some(code), Some(code)), Beside::Same);
        assert_eq!(Beside::of(Some(code), None), Beside::Nothing);
    }
    assert_eq!(Beside::of(None, None), Beside::Same);
    let read = (0..=255).filter_map(Beside::from_byte);
    assert_eq!(
        read.map(Beside::byte).collect::<Vec<_>>(),
        Vec::from_iter(0..9)
    );

    let mut two = file("a.url", false);
    assert_eq!(worst(&two), Some(Code::Link));
    two.beside = Beside::Runs(Code::Program);
    assert_eq!(worst(&two), Some(Code::Program));
    let found: Vec<_> = kinds(&[two]).iter().map(|k| (k.code, k.files)).collect();
    assert_eq!(found, [(Code::Program, 1), (Code::Link, 1)]);
    let mut two = file("a.exe", false);
    two.beside = Beside::Nothing;
    assert_eq!(worst(&two), Some(Code::Program));
}

/// A torrent with nothing but a link to a web site does not "run code".
#[test]
fn a_shortcut_has_a_label_of_its_own() {
    for (code, _) in ENDINGS {
        let shortcut = [Code::Shortcut, Code::Link].contains(&code);
        assert_eq!(code.label() == Label::HasShortcut, shortcut, "{code:?}");
    }
    assert_eq!(Label::RunsCode.words(), "can run code");
    assert_eq!(Label::HasShortcut.words(), "has a shortcut");
    // The two kinds of shortcut are told apart
    assert_ne!(Code::Shortcut.words(), Code::Link.words());
}
