//! Which files can run code, by the endings of their names (SPEC 5.4).
//!
//! The one list of this, for the label "can run code", the signals of SPEC 5 and the choice of files that keep an
//! identity. That a file is on it says nothing against it, and that one is not says nothing for it: an archive or a disc
//! image can hold anything.

use crate::record::File;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Program,
    Installer,
    /// A part that a program loads. Opening it alone starts nothing.
    Library,
    /// Also what only says which program to start, or where to find it, as shortcuts do.
    Script,
    /// A document or database of a format that has macros. The older formats of Word, Excel and PowerPoint can have them
    /// too, but most files do not and the ending does not tell.
    Macros,
}

impl Code {
    /// Whether it is what a person opens to start or install a program.
    pub fn is_started(self) -> bool {
        matches!(self, Code::Program | Code::Installer)
    }
}

/// In small letters.
#[rustfmt::skip]
const ENDINGS: [(Code, &[&str]); 5] = [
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
            // Shortcuts, which can name a program or a place on another machine
            "lnk", "url", "scf", "desktop", "inetloc", "webloc", "appref-ms", "library-ms", "searchconnector-ms",
            "settingcontent-ms",
        ],
    ),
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

/// What kind of code a file can run, going by its name.
///
/// Dots and spaces at the end do not count: Windows leaves them out when it writes the file. Numbers at the end are no
/// ending but a version (`quill-2.1`, `libquill.so.6`). The mark for programs (BEP 47) counts only for a name without any
/// ending, which is how Linux and macOS have them. On other files it says little, since a torrent made on a disk without
/// permissions can have it on every file.
pub fn code(file: &File) -> Option<Code> {
    let name = file.path.rsplit('/').next().unwrap_or_default();
    let mut name = name.trim_end_matches(['.', ' ']);
    let mut version = false;
    while let Some((stem, end)) = name.rsplit_once('.') {
        if end.is_empty() || !end.bytes().all(|b| b.is_ascii_digit()) {
            // Only libraries have a version behind their ending: `Quill.exe.1` does not run
            return of(end).filter(|_| !version || end.eq_ignore_ascii_case("so"));
        }
        (name, version) = (stem, true);
    }
    file.attributes.executable.then_some(Code::Program)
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
