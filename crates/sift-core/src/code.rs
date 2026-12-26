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
    Script,
    /// A document of a format made for macros. The older formats can have them too, but there the ending does not tell.
    Macros,
}

/// The longest ending in the list.
const LONGEST: usize = 19;

/// What kind of code a file can run, going by its name.
///
/// Dots and spaces at the end do not count: Windows leaves them out when it writes the file. The mark for programs
/// (BEP 47) counts only for a name without any ending, which is how Linux and macOS have them. On other files it says
/// little, since a torrent made on a disk without permissions can have it on every file.
pub fn code(file: &File) -> Option<Code> {
    let name = file.path.rsplit('/').next().unwrap_or_default();
    let name = name.trim_end_matches(['.', ' ']);
    match name.rsplit_once('.') {
        Some((_, end)) if end.len() <= LONGEST => of(&end.to_ascii_lowercase()),
        Some(_) => None,
        None => file.attributes.executable.then_some(Code::Program),
    }
}

/// `ending` in small letters.
fn of(ending: &str) -> Option<Code> {
    Some(match ending {
        // Windows, and what it loads as a part of a program
        "exe" | "com" | "scr" | "pif" | "cpl" | "dll" | "ocx" | "sys" | "drv" | "efi" | "ax"
        | "xll" | "wll" | "gadget"
        // Linux and macOS
        | "elf" | "so" | "dylib" | "appimage"
        // Java
        | "jar" | "jnlp" => Code::Program,
        "msi" | "msp" | "msix" | "msixbundle" | "appx" | "appxbundle" | "appinstaller"
        | "application" | "diagcab" | "inf"
        | "dmg" | "pkg" | "mpkg"
        | "deb" | "rpm" | "snap" | "flatpak" | "flatpakref" | "run"
        | "apk" | "apks" | "apkm" | "xapk" | "aab" | "ipa" | "xap"
        // Into a browser or an editor
        | "crx" | "xpi" | "vsix" => Code::Installer,
        "bat" | "cmd" | "ps1" | "psm1" | "psd1" | "ps1xml" | "psc1" | "vbs" | "vbe" | "js"
        | "jse" | "mjs" | "wsf" | "wsh" | "wsc" | "sct" | "hta" | "ahk" | "au3" | "a3x"
        // What they start is written in them
        | "lnk" | "scf" | "msc" | "chm" | "reg" | "library-ms" | "settingcontent-ms"
        | "sh" | "bash" | "zsh" | "csh" | "ksh" | "fish" | "command" | "desktop" | "workflow"
        | "applescript" | "scpt"
        | "py" | "pyw" | "pyc" | "pyz" | "pyzw" | "pl" | "rb" | "php" | "lua" | "tcl" => {
            Code::Script
        }
        "docm" | "dotm" | "xlsm" | "xltm" | "xlam" | "xlsb" | "pptm" | "potm" | "ppsm"
        | "ppam" | "sldm" => Code::Macros,
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
