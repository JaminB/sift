//! What the program does, but for the arguments and the terminal.

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use sift_filter::compile::{Compiled, Fault, Report, Set, compile};
use sift_sys::owner_only;
use sift_wire::wiped::Wiped;
use std::{
    ffi::OsString,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub const HELP: &str = "\
Usage: sift-rules key <new file>
       sift-rules check --words <file> <rules>...
       sift-rules build --words <file> --key <file> --version <number> --oldest <x.y.z>
                        --out <new file> <rules>...

  key     make a key to sign rule sets with, and print its public half
  check   compile the rules and say what there is to know of them. Nothing is written
  build   compile and sign them. The version must be higher than that of every set before;
          --oldest is the first Sift that may use it

A line of a rules file has an id, a source, a kind (word, phrase or glob) and a pattern, with a
tab between them. --words is a list of ordinary words, one a line: a rule for a word that two of
them make side by side does not refuse the two. Messages name ids, never patterns.
";

/// Of a file with rules or words. Far more than any list there is.
const MAX_SOURCE: u64 = 16 << 20;
/// A key in PKCS #8 takes 85.
const MAX_KEY: u64 = 1_024;

/// Why nothing was made. It holds no text of a rule, and no path either.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Usage(&'static str),
    Rules(Vec<Fault>),
    /// Which file, and what the system said.
    Read(What, io::ErrorKind),
    TooLarge(What),
    Write(What, io::ErrorKind),
    /// Other accounts can open the file with the key.
    LooseKey,
    NotAKey,
    Random,
    Said(io::ErrorKind),
}

/// Rules files are counted from 1, as the compiler counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Rules(usize),
    Words,
    Key,
    Out,
}

impl Error {
    pub fn code(&self) -> u8 {
        match self {
            Error::Usage(_) => 2,
            _ => 1,
        }
    }
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            What::Rules(n) => write!(f, "rules file {n}"),
            What::Words => f.write_str("the list of ordinary words"),
            What::Key => f.write_str("the file with the key"),
            What::Out => f.write_str("the new rule set"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(why) => write!(f, "{why}\n\n{HELP}"),
            Error::Rules(faults) => {
                for fault in faults {
                    writeln!(f, "{fault}")?;
                }
                write!(f, "No rule set was made.")
            }
            Error::Read(what, why) => write!(f, "{what} cannot be read: {why}"),
            Error::TooLarge(what) => write!(f, "{what} is too large"),
            Error::Write(what, why) => write!(f, "{what} cannot be written: {why}"),
            Error::LooseKey => f.write_str(
                "other accounts can open the file with the key. Make it owner-only, and think about a new key",
            ),
            Error::NotAKey => f.write_str("the file with the key holds none that this program made"),
            Error::Random => f.write_str("the system gives no random numbers"),
            Error::Said(why) => write!(f, "the output is closed: {why}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Key(PathBuf),
    Check(Sources),
    Build {
        sources: Sources,
        key: PathBuf,
        version: u64,
        oldest: [u16; 3],
        out: PathBuf,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Sources {
    words: PathBuf,
    rules: Vec<PathBuf>,
}

pub fn run(args: impl IntoIterator<Item = OsString>, said: &mut impl Write) -> Result<(), Error> {
    let text = match parse(args).map_err(Error::Usage)? {
        Action::Help => HELP.to_owned(),
        Action::Key(path) => new_key(&path)?,
        Action::Check(sources) => {
            // Nothing of it is kept, so none of this is seen
            let set = Set {
                key: [0; 32],
                version: 1,
                oldest: [0; 3],
            };
            tell(&sources.compiled(&set)?.report)
        }
        Action::Build {
            sources,
            key,
            version,
            oldest,
            out,
        } => {
            let pair = read_key(&key)?;
            let mut salt = [0; 32];
            SystemRandom::new()
                .fill(&mut salt)
                .map_err(|_| Error::Random)?;
            let set = Set {
                key: salt,
                version,
                oldest,
            };
            let Compiled { mut file, report } = sources.compiled(&set)?;
            let signature = pair.sign(&file);
            file.extend_from_slice(signature.as_ref());
            // Never over a file that is there: it could be the rules
            let new = File::options().write(true).create_new(true).open(&out);
            fill(new, &out, What::Out, &file)?;
            format!(
                "{}{} bytes were written, version {version}, signed with the key {}\n",
                tell(&report),
                file.len(),
                public(&pair)
            )
        }
    };
    (said.write_all(text.as_bytes()).and_then(|()| said.flush())).map_err(|e| Error::Said(e.kind()))
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Action, &'static str> {
    let mut args = args.into_iter();
    let command = args.next().ok_or("No command given.")?;
    let command = command.to_str().unwrap_or_default();
    let build = match command {
        "--help" | "-h" => return Ok(Action::Help),
        "key" => {
            return match (args.next(), args.next()) {
                (Some(file), None) if !is_option(&file) => Ok(Action::Key(file.into())),
                _ => Err("key takes the name of a new file."),
            };
        }
        "check" => false,
        "build" => true,
        // Never repeated: it could be anything
        _ => return Err("Unknown command."),
    };
    let mut rules = Vec::new();
    let mut given: [Option<OsString>; 5] = Default::default();
    while let Some(arg) = args.next() {
        if !is_option(&arg) {
            rules.push(PathBuf::from(arg));
            continue;
        }
        let names = ["--words", "--key", "--version", "--oldest", "--out"];
        let known = if build { &names[..] } else { &names[..1] };
        let n = known.iter().position(|name| arg == *name);
        let place = &mut given[n.ok_or("Unknown option.")?];
        if place.is_some() {
            return Err("An option is given twice.");
        }
        let value = args.next().filter(|v| !is_option(v));
        *place = Some(value.ok_or("An option has no value.")?);
    }
    let [words, key, version, oldest, out] = given;
    let sources = Sources {
        words: words.ok_or("--words is missing.")?.into(),
        rules,
    };
    if sources.rules.is_empty() {
        return Err("No file with rules is given.");
    }
    if !build {
        return Ok(Action::Check(sources));
    }
    let version = version.ok_or("--version is missing.")?;
    let oldest = oldest.ok_or("--oldest is missing.")?;
    Ok(Action::Build {
        sources,
        key: key.ok_or("--key is missing.")?.into(),
        version: (version.to_str().and_then(number).filter(|n| *n > 0))
            .ok_or("--version is a whole number from 1 on.")?,
        oldest: (oldest.to_str().and_then(three)).ok_or("--oldest is three numbers: 0.1.0")?,
        out: out.ok_or("--out is missing.")?.into(),
    })
}

fn is_option(arg: &OsString) -> bool {
    arg.as_encoded_bytes().starts_with(b"-")
}

/// Digits only: `parse` alone would take a sign too.
fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    text.parse().ok().filter(|_| digits)
}

fn three(text: &str) -> Option<[u16; 3]> {
    let all: Option<Vec<u16>> = text.split('.').map(number).collect();
    all?.try_into().ok()
}

impl Sources {
    fn compiled(&self, set: &Set) -> Result<Compiled, Error> {
        let words = read(&self.words, What::Words)?;
        let files = (1..).zip(&self.rules);
        let files: Vec<Vec<u8>> = files
            .map(|(n, path)| read(path, What::Rules(n)))
            .collect::<Result<_, _>>()?;
        let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        compile(&files, &words, set).map_err(Error::Rules)
    }
}

fn read(path: &Path, what: What) -> Result<Vec<u8>, Error> {
    let bad = |e: io::Error| Error::Read(what, e.kind());
    let mut bytes = Vec::new();
    let file = File::open(path).map_err(bad)?;
    file.take(MAX_SOURCE + 1)
        .read_to_end(&mut bytes)
        .map_err(bad)?;
    match bytes.len() as u64 > MAX_SOURCE {
        true => Err(Error::TooLarge(what)),
        false => Ok(bytes),
    }
}

fn tell(report: &Report) -> String {
    let mut text = format!(
        "{} entries make {} rules. {} ordinary words were given.\n",
        report.entries, report.rules, report.words
    );
    for (ids, what) in [
        (
            &report.marked,
            "consist of two ordinary words, so they are missed when written apart",
        ),
        (
            &report.windows,
            "have a '*', so they are missed when written apart",
        ),
        (
            &report.short,
            "have a word of one or two characters, which many names hold by accident",
        ),
    ] {
        text += &format!("{} {what}", ids.len());
        text += if ids.is_empty() { "" } else { ": " };
        text += &ids.join(" ");
        text += "\n";
    }
    text
}

/// Makes a key and says its public half.
fn new_key(path: &Path) -> Result<String, Error> {
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| Error::Random)?;
    let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).map_err(|_| Error::NotAKey)?;
    fill(owner_only::create(path), path, What::Key, key.as_ref())?;
    Ok(format!(
        "The key was written. Keep it, and give it to nobody. This is its public half:\n{}\n",
        public(&pair)
    ))
}

fn read_key(path: &Path) -> Result<Ed25519KeyPair, Error> {
    let bad = |e: io::Error| Error::Read(What::Key, e.kind());
    let mut file = File::open(path).map_err(bad)?;
    if !owner_only::is(&file).map_err(bad)? {
        return Err(Error::LooseKey);
    }
    // Of one size, so that no copy is left behind when it grows
    let mut bytes = Wiped::from(vec![0; MAX_KEY as usize]);
    let mut length = 0;
    while let Some(room) = bytes.get_mut(length..).filter(|r| !r.is_empty()) {
        match file.read(room) {
            Ok(0) => break,
            Ok(n) => length += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(bad(e)),
        }
    }
    Ed25519KeyPair::from_pkcs8(&bytes[..length]).map_err(|_| Error::NotAKey)
}

/// Writes a file that was just made, and takes it away again if that fails.
fn fill(new: io::Result<File>, path: &Path, what: What, bytes: &[u8]) -> Result<(), Error> {
    let bad = |e: io::Error| Error::Write(what, e.kind());
    let mut file = new.map_err(bad)?;
    let done = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    done.map_err(|e| {
        let _ = fs::remove_file(path);
        bad(e)
    })
}

/// As it stands in the file of the keys that count.
fn public(pair: &Ed25519KeyPair) -> String {
    let bytes = pair.public_key().as_ref().iter();
    bytes.map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
