//! `sift setup <file>`: imports a WireGuard config (SPEC 6.4).
//!
//! It reads a file, asks, and writes one. Nothing is sent and no name is looked up, so it cannot say whether the tunnel
//! works. What it shows is Sift's own words and values it parsed, never text of the file, which could hold a key or
//! characters that steer the terminal.

use crate::{
    config::{self, Config, Egress},
    files::{self, Data},
    places::{self, Places},
};
use sift_wire::tunnel::{self, Tunnel};
use std::{
    fmt,
    io::{self, BufRead, Write},
    path::{self, Component, Path, PathBuf, Prefix},
};

/// Why it stopped. A path is not repeated, since it is the owner's typing and could hold anything.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The environment does not say where this user's files are.
    NoPlaces,
    /// The path of the copy could not be written in `sift.toml`, or a path could not be shown.
    OddPlace,
    Share,
    NoFile,
    /// No file on a disk, or a larger one than any config.
    NotAConfig,
    /// The file is the imported copy itself, or what is left of one.
    Same,
    /// Another Sift holds the data directory.
    Busy,
    Tunnel(tunnel::Error),
    Files(files::Error),
    /// The owner did not say yes to replacing.
    Kept,
    Terminal(io::ErrorKind),
    /// Imported, but what is left to do could not be shown.
    Unsaid(io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Error::Unsaid(kind) = self {
            return write!(f, "Imported, but the rest could not be shown ({kind})");
        }
        f.write_str("Nothing was imported: ")?;
        match self {
            Error::NoPlaces => f.write_str("the environment does not say where your files are"),
            Error::OddPlace => f.write_str(
                "the path of your files has characters that sift.toml cannot hold",
            ),
            Error::Share => f.write_str(
                "the file is on a network share, and reading it would send packets. Copy it to this machine first",
            ),
            Error::NotAConfig => f.write_str(
                "this is not a config: it is a folder, a device or a pipe, or larger than 64 KiB",
            ),
            Error::NoFile => f.write_str("there is no file with this name"),
            Error::Busy => f.write_str(
                "Sift is running, or another sift setup waits for an answer. End it, then try again",
            ),
            Error::Same => f.write_str("this file is the imported copy itself"),
            Error::Tunnel(e) => e.fmt(f),
            Error::Files(e) => e.fmt(f),
            Error::Kept => f.write_str("the tunnel that is set up stays as it is"),
            Error::Terminal(kind) | Error::Unsaid(kind) => write!(f, "cannot write here ({kind})"),
        }
    }
}

impl std::error::Error for Error {}

impl From<files::Error> for Error {
    fn from(e: files::Error) -> Error {
        match e {
            files::Error::Busy => Error::Busy,
            e => Error::Files(e),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Terminal(e.kind())
    }
}

/// Copies the config at `source` to the data directory and says what the owner has to do next. `sift.toml` is the
/// owner's, so it is read and not written.
pub fn run(
    source: &Path,
    places: Option<Places>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<(), Error> {
    let places = places.ok_or(Error::NoPlaces)?;
    let copy = places.data.join(files::TUNNEL_NAME);
    let quoted = quoted(&copy)
        .filter(|_| quoted(&places.config).is_some())
        .ok_or(Error::OddPlace)?;
    let source = on_disk(source)?;
    let bytes = match files::load_import(&source) {
        Err(files::Error::Io(_, io::ErrorKind::NotFound)) => return Err(Error::NoFile),
        read => read?.ok_or(Error::NotAConfig)?,
    };
    let (tunnel, notes) = tunnel::parse(&bytes).map_err(Error::Tunnel)?;
    write!(out, "{}", summary(&tunnel))?;
    for note in notes {
        writeln!(out, "{note}")?;
    }

    // Held to the end, so what was asked about is what is replaced
    let _data = Data::open(&places.data)?;
    // The advice below, to delete the source, would delete the copy. The other one is about to go.
    if same(&source, &copy) || same(&source, &files::temporary(&copy)) {
        return Err(Error::Same);
    }
    files::drop_tunnel_left(&copy)?;
    if files::there(&copy) {
        write!(
            out,
            "\nA tunnel is already set up. Its file, with its key, will be replaced and cannot be brought back.\n\
             Replace it? [y/N] "
        )?;
        out.flush()?;
        if !yes(input) {
            return Err(Error::Kept);
        }
    }
    files::save_tunnel(&copy, &bytes)?;

    let next = match config::load(&places.config) {
        Ok(c) => next(&c, &copy, &quoted),
        Err(e) => format!("{}\nIt has a mistake now. {e}.\n", wanted(&quoted)),
    };
    write!(
        out,
        "\nImported. The copy is only for your account, and for administrators, who can read everything:\n  {}\n\
         The file you gave was not changed and still holds your private key. Sift does not need it any more: delete \
         it, or keep it where only you can open it.\n\
         Nothing was sent, so whether the tunnel works is not known yet.\n\
         Whoever runs the tunnel sees your address and what goes through it.\n\n\
         To use the tunnel, sift.toml has to say so. It is yours to write, and belongs here:\n  {}\n{next}",
        copy.display(),
        places.config.display()
    )
    .map_err(|e| Error::Unsaid(e.kind()))
}

fn summary(t: &Tunnel) -> String {
    let dns: Vec<_> = t.dns.iter().map(|r| r.addr().ip().to_string()).collect();
    let or_none = |s: String| if s.is_empty() { "none".into() } else { s };
    format!(
        "Endpoint        {}\n\
         Address         {}\n\
         DNS             {}\n\
         MTU             {}\n\
         Keepalive       {}\n\
         Preshared key   {}\n\n",
        t.endpoint.addr(),
        t.address,
        or_none(dns.join(", ")),
        t.mtu,
        or_none(
            t.keepalive
                .map_or(String::new(), |s| format!("every {s} s"))
        ),
        if t.preshared_key.is_some() {
            "yes"
        } else {
            "no"
        },
    )
}

/// The full path of the file to import. Only this one is opened: Windows reads the path as typed in more ways than std
/// does, and `\??\UNC\host\share` is a share to it.
fn on_disk(source: &Path) -> Result<PathBuf, Error> {
    // Against the folder Sift was started in, which can be on a share too
    let full = path::absolute(source).map_err(|_| Error::NoFile)?;
    if places::local(&full) {
        return Ok(full);
    }
    // `NUL` and `CON` are devices in every folder
    Err(match full.components().next() {
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::DeviceNS(_)) => Error::NotAConfig,
        _ => Error::Share,
    })
}

/// Whether both names lead to one file, whatever the case of the letters where that does not matter.
fn same(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Only a line that is a yes and nothing else. An end of the input, or one that cannot be read, is a no.
fn yes(input: &mut impl BufRead) -> bool {
    let mut answer = String::new();
    // However much comes, no more is held. A line that long is no yes, whatever it starts with.
    let read = io::Read::take(input, 16).read_line(&mut answer);
    read.is_ok_and(|n| n < 16 || answer.ends_with('\n'))
        && matches!(&*answer.trim().to_ascii_lowercase(), "y" | "yes")
}

/// What is left to do in `sift.toml`.
fn next(config: &Config, copy: &Path, quoted: &str) -> String {
    match &config.egress {
        Egress::WireGuard { config } if same(config, copy) => {
            "It already names this tunnel as the way out.\n".into()
        }
        Egress::Unset => format!(
            "{}Until then no way out is chosen, and Sift sends nothing.\n",
            wanted(quoted)
        ),
        _ => format!(
            "{}Now it names another way out, which stays in use until you change it.\n",
            wanted(quoted)
        ),
    }
}

fn wanted(quoted: &str) -> String {
    format!("\n[egress]\nmode = \"wireguard\"\nwireguard = {quoted}\n\n")
}

/// The path as a TOML string. `None` when it is no text or has control characters, which `sift.toml` refuses.
fn quoted(path: &Path) -> Option<String> {
    let s = path.to_str().filter(|s| !s.contains(char::is_control))?;
    Some(if s.contains('\'') {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        format!("'{s}'")
    })
}

#[cfg(test)]
mod tests;
