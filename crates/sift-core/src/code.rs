//! Which files can run code, and which are shortcuts, by the endings of their names (SPEC 5.4).
//!
//! The one list of this, for the labels "can run code" and "has a shortcut", the signals of SPEC 5 and the choice of files
//! that keep an identity. That a file is on it says nothing against it, and that one is not says nothing for it: an
//! archive or a disc image can hold anything.

use crate::record::File;

/// In the order in which a torrent's labels are shown, the worst first. The number of each goes over the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Code {
    Program,
    Installer,
    /// Holds no code, but can start any program with any arguments, and often does not show its ending.
    Shortcut,
    Script,
    /// A document or database of a format that has macros. The older formats of Word, Excel and PowerPoint can have them
    /// too, but most files do not and the ending does not tell.
    Macros,
    /// A part that a program loads. Opening it alone starts nothing.
    Library,
    /// A shortcut that names an address. So many torrents carry one to a web site that it says next to nothing.
    Link,
}

/// What a label says of a torrent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    RunsCode,
    HasShortcut,
}

/// The files of one kind in a torrent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub code: Code,
    pub files: u32,
    /// The place of the first of them in [`Record::files`](crate::record::Record::files).
    pub first: u32,
}

/// What the other spelling of a file's name says. A torrent can give each path twice, as `path` and `path.utf-8`, and its
/// own name likewise. Sift keeps the second, and some programs write the file under the first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Beside {
    /// There is none, or it says the same.
    #[default]
    Same,
    /// By that name it runs nothing, and by the kept one it does.
    Nothing,
    /// By that name it is of this kind, and by the kept one of another or none.
    Runs(Code),
}

const CODES: [Code; 7] = [
    Code::Program,
    Code::Installer,
    Code::Shortcut,
    Code::Script,
    Code::Macros,
    Code::Library,
    Code::Link,
];

impl Beside {
    pub(crate) fn of(kept: Option<Code>, other: Option<Code>) -> Self {
        match other {
            _ if kept == other => Self::Same,
            None => Self::Nothing,
            Some(code) => Self::Runs(code),
        }
    }

    /// Whether [`Self::of`] can have given it for a file that is of this kind by the kept name.
    pub(crate) fn fits(self, kept: Option<Code>) -> bool {
        match self {
            Self::Same => true,
            Self::Nothing => kept.is_some(),
            Self::Runs(code) => kept != Some(code),
        }
    }

    pub(crate) fn byte(self) -> u8 {
        match self {
            Self::Same => 0,
            Self::Nothing => 1,
            Self::Runs(code) => 2 + code as u8,
        }
    }

    pub(crate) fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Same,
            1 => Self::Nothing,
            n => Self::Runs(*CODES.get(usize::from(n - 2))?),
        })
    }
}

impl Code {
    /// Whether it is what a person opens to start or install a program.
    pub fn is_started(self) -> bool {
        matches!(self, Code::Program | Code::Installer)
    }

    /// A shortcut can start a program, but it is told apart: otherwise "can run code" would stand on most torrents and
    /// say nothing any more.
    pub fn label(self) -> Label {
        match self {
            Code::Shortcut | Code::Link => Label::HasShortcut,
            _ => Label::RunsCode,
        }
    }

    /// With its article, as it stands in a sentence.
    pub fn words(self) -> &'static str {
        match self {
            Code::Program => "a program",
            Code::Installer => "an installer",
            Code::Shortcut => "a shortcut that can start a program",
            Code::Script => "a script",
            Code::Macros => "a document that can hold macros",
            Code::Library => "a program library",
            Code::Link => "a link to an address",
        }
    }
}

impl Label {
    pub fn words(self) -> &'static str {
        match self {
            Label::RunsCode => "can run code",
            Label::HasShortcut => "has a shortcut",
        }
    }
}

/// What the labels of a torrent are made of: every kind that is there, in the order of [`Code`]. Counts every file, and one
/// whose two names are of two kinds in both.
pub fn kinds(files: &[File]) -> Vec<Kind> {
    let mut kinds: Vec<Kind> = Vec::new();
    for (n, file) in (0..).zip(files) {
        for code in both(file).into_iter().flatten() {
            match kinds.iter_mut().find(|k| k.code == code) {
                Some(kind) => kind.files += 1,
                None => kinds.push(Kind {
                    code,
                    files: 1,
                    first: n,
                }),
            }
        }
    }
    kinds.sort_unstable_by_key(|k| k.code);
    kinds
}

/// In small letters.
#[rustfmt::skip]
const ENDINGS: [(Code, &[&str]); 7] = [
    (
        Code::Program,
        &[
            // Windows
            "exe", "com", "scr", "pif", "cpl", "efi", "xll", "wll", "gadget",
            // Linux, and Java
            "elf", "appimage", "jar", "jnlp",
        ],
    ),
    (
        Code::Installer,
        &[
            "msi", "msp", "mst", "msu", "msix", "msixbundle", "appx", "appxbundle", "appinstaller",
            "application", "diagcab", "inf", "vsto",
            "dmg", "pkg", "mpkg",
            "deb", "rpm", "snap", "flatpak", "flatpakref", "run",
            "apk", "apks", "apkm", "xapk", "aab", "ipa", "xap", "air",
            // Into a browser, an editor or Python
            "crx", "xpi", "vsix", "whl",
        ],
    ),
    (
        Code::Library,
        &[
            "dll", "ocx", "sys", "drv", "ax", "asi", "so", "ko", "dylib", "pyd", "class", "dex",
        ],
    ),
    (
        Code::Script,
        &[
            "bat", "cmd", "ps1", "psm1", "psd1", "ps1xml", "psc1", "vbs", "vbe", "js", "jse", "mjs",
            "wsf", "wsh", "wsc", "sct", "hta", "ahk", "au3", "a3x", "reg", "chm", "msc", "wsb",
            "sh", "bash", "zsh", "csh", "ksh", "fish", "command", "terminal", "workflow",
            "applescript", "scpt",
            "py", "pyw", "pyc", "pyz", "pyzw", "pl", "rb", "php", "lua", "tcl",
        ],
    ),
    (Code::Shortcut, &["lnk", "scf", "desktop", "appref-ms", "settingcontent-ms"]),
    // A place on the web or on another machine
    (Code::Link, &["url", "webloc", "inetloc", "library-ms", "searchconnector-ms"]),
    (
        Code::Macros,
        &[
            "docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "xla", "pptm", "potm", "ppsm", "ppam",
            "sldm", "mdb", "mde", "ade", "accdb", "accde",
        ],
    ),
];

const LONGEST: usize = {
    let (mut longest, mut kind) = (0, 0);
    while kind < ENDINGS.len() {
        let mut n = 0;
        while n < ENDINGS[kind].1.len() {
            let len = ENDINGS[kind].1[n].len();
            if len > longest {
                longest = len;
            }
            n += 1;
        }
        kind += 1;
    }
    longest
};

/// By the kept name and by the other one, where that says something else.
fn both(file: &File) -> [Option<Code>; 2] {
    let other = match file.beside {
        Beside::Runs(code) => Some(code),
        Beside::Same | Beside::Nothing => None,
    };
    [code(file), other]
}

/// What a file is by whichever of its names is worse: nobody knows which one a program goes by.
pub fn worst(file: &File) -> Option<Code> {
    both(file).into_iter().flatten().min()
}

/// What kind of code a file can run, going by its kept name.
///
/// Dots and spaces at the end do not count: Windows leaves them out when it writes the file. Numbers at the end are no
/// ending but a version (`quill-2.1`, `libquill.so.6`). The mark for programs (BEP 47) counts only for a name without any
/// ending, which is how Linux and macOS have them. On other files it says little, since a torrent made on a disk without
/// permissions can have it on every file.
pub fn code(file: &File) -> Option<Code> {
    by_name(&file.path, file.attributes.executable)
}

pub(crate) fn by_name(path: &str, executable: bool) -> Option<Code> {
    let name = path.rsplit('/').next().unwrap_or_default();
    let mut name = name.trim_end_matches(['.', ' ']);
    let mut version = false;
    while let Some((stem, end)) = name.rsplit_once('.') {
        if end.is_empty() || !end.bytes().all(|b| b.is_ascii_digit()) {
            // Only libraries have a version behind their ending: `Quill.exe.1` does not run
            return of(end).filter(|_| !version || end.eq_ignore_ascii_case("so"));
        }
        (name, version) = (stem, true);
    }
    executable.then_some(Code::Program)
}

fn of(ending: &str) -> Option<Code> {
    if ending.len() > LONGEST {
        return None;
    }
    let ending = ending.to_ascii_lowercase();
    let mut kinds = ENDINGS.iter();
    let (kind, _) = kinds.find(|(_, list)| list.contains(&ending.as_str()))?;
    Some(*kind)
}

#[cfg(test)]
mod tests;
