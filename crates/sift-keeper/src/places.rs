//! Where the config and the data of this user are (SPEC 11).

use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf, Prefix},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    Windows,
    Mac,
    Other,
}

impl System {
    pub const HERE: System = if cfg!(windows) {
        System::Windows
    } else if cfg!(target_os = "macos") {
        System::Mac
    } else {
        System::Other
    };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// `sift.toml`, which need not be there.
    pub config: PathBuf,
    /// The data directory, which need not be there either.
    pub data: PathBuf,
}

/// Whether this is a full path that is not written as a share, such as `\\host\share`: opening one makes Windows send
/// packets that no egress covers. A mapped drive, a link or a mount can still lead to another machine.
pub fn local(path: &Path) -> bool {
    let share = matches!(path.components().next(), Some(Component::Prefix(p))
        if !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    path.is_absolute() && !share
}

/// Reads the environment through `var`. `None` when it does not say where this user's files are, or names a share: there
/// is no guess, since keys would end up in it.
pub fn find(system: System, var: impl Fn(&str) -> Option<OsString>) -> Option<Places> {
    // A relative path would depend on where Sift was started. The XDG rules say to pass one over.
    let dir = |name| var(name).map(PathBuf::from).filter(|p| local(p));
    let home = |rest: &str| dir("HOME").map(|h| h.join(rest));
    let (config, data) = match system {
        System::Windows => (dir("APPDATA")?, dir("LOCALAPPDATA")?),
        System::Mac => {
            let both = home("Library/Application Support")?;
            (both.clone(), both)
        }
        System::Other => (
            dir("XDG_CONFIG_HOME").or_else(|| home(".config"))?,
            dir("XDG_DATA_HOME").or_else(|| home(".local/share"))?,
        ),
    };
    Some(Places {
        config: config.join("sift").join("sift.toml"),
        data: data.join("sift"),
    })
}

#[cfg(test)]
mod tests;
