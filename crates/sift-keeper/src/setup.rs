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
    path::{self, Path},
};

/// Why it stopped. A path is not repeated, since it is the owner's typing and could hold anything.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The environment does not say where this user's files are.
    NoPlaces,
    /// The path of the copy could not be written in `sift.toml`, or a path could not be shown.
    OddPlace,
    Share,
    /// No file, or a larger one than any config.
    NotAConfig,
    /// The file is the imported copy itself.
    Same,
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
            Error::NotAConfig => f.write_str("this is no file, or one larger than 64 KiB"),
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
        Error::Files(e)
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
    // Against the folder Sift was started in, which can be on a share too
    if !path::absolute(source).is_ok_and(|p| places::local(&p)) {
        return Err(Error::Share);
    }
    let bytes = files::load_import(source)?.ok_or(Error::NotAConfig)?;
    let (tunnel, notes) = tunnel::parse(&bytes).map_err(Error::Tunnel)?;
    write!(out, "{}", summary(&tunnel))?;
    for note in notes {
        writeln!(out, "{note}")?;
    }

    // Held to the end, so what was asked about is what is replaced
    let data = Data::open(&places.data)?;
    if files::there(&copy) {
        // The advice below, to delete the source, would delete the copy
        if let (Ok(a), Ok(b)) = (source.canonicalize(), copy.canonicalize())
            && a == b
        {
            return Err(Error::Same);
        }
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
    drop(data);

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
    let dns: Vec<_> = t.dns.iter().map(|a| a.to_string()).collect();
    let or_none = |s: String| if s.is_empty() { "none".into() } else { s };
    format!(
        "Endpoint        {}\n\
         Address         {}\n\
         DNS             {}\n\
         MTU             {}\n\
         Keepalive       {}\n\
         Preshared key   {}\n\n",
        t.endpoint,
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

/// Only a plain yes. An end of the input, or one that cannot be read, is a no.
fn yes(input: &mut impl BufRead) -> bool {
    let mut answer = String::new();
    // A few letters are enough, however much comes
    let read = io::Read::take(input, 16).read_line(&mut answer);
    read.is_ok() && matches!(&*answer.trim().to_ascii_lowercase(), "y" | "yes")
}

/// What is left to do in `sift.toml`.
fn next(config: &Config, copy: &Path, quoted: &str) -> String {
    match &config.egress {
        Egress::WireGuard { config } if config == copy => {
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
