//! What the program does, but for the arguments and the terminal.

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use sift_filter::{
    compile::{Compiled, Fault, Report, Set, compile},
    normalise,
    rules::{self, RuleSet, Unusable},
};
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
                        (--after <rule set> | --first) --out <new file> <rules>...

  key     make a key to sign rule sets with, and print its public half
  check   compile the rules and say what there is to know of them. Nothing is written
  build   compile and sign them. --after is the last rule set that was published: a Sift that
          used one takes no older one, so the version must be higher, by 1,000 at most.
          --first says that there is none yet. --oldest is the first Sift that may use the
          set, and no newer one than this program

A line of a rules file has an id, a source, a kind (word, phrase or glob) and a pattern, with a
tab between them. --words is a list of ordinary words, one a line: a rule for a word that two of
them make side by side does not refuse the two. Messages name ids, never patterns.
";

/// Of a file with rules or words. Far more than any list there is.
const MAX_SOURCE: u64 = 16 << 20;
/// A key in PKCS #8 takes 85.
const MAX_KEY: u64 = 1_024;
/// Behind the rule set, as the keeper wants it.
const SIGNATURE: usize = 64;
/// How far a version may be from the last one, or from none. A slip such as a digit too many can never be taken back: no
/// Sift that has seen that version takes a lower one.
const MAX_STEP: u64 = 1_000;
/// Whose signature counts, for a word about the key that signs. It decides nothing here.
const KNOWN: &str = include_str!("../../../rules-keys.txt");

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
    /// The file that `--after` names.
    NoRuleSet,
    /// Not above the last one, which had this version, or too far above it.
    Version(u64),
    /// No Sift like this one could use what was made.
    Useless(Unusable),
    BadSignature,
    Said(io::ErrorKind),
}

/// Rules files are counted from 1, as the compiler counts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Rules(usize),
    Words,
    Key,
    /// The rule set before.
    After,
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
            What::After => f.write_str("the rule set before"),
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
            Error::NoRuleSet => f.write_str("the file of --after is no rule set, or is damaged"),
            Error::Version(last) => write!(
                f,
                "the last version was {last}, so this one must be from {} to {}",
                last.saturating_add(1),
                last.saturating_add(MAX_STEP)
            ),
            Error::Useless(why) => write!(f, "no rule set was made: Sift would not use it, since {why}"),
            Error::BadSignature => f.write_str("no rule set was made: its signature does not fit"),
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
        /// The last rule set, if there is one.
        after: Option<PathBuf>,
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
            after,
            out,
        } => {
            // Before all that takes time
            let before = after.map(|path| before(&path)).transpose()?;
            let last = before.as_ref().map_or(0, |b| b.version);
            if !follows(last, version) {
                return Err(Error::Version(last));
            }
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
            check(&file, pair.public_key().as_ref())?;
            // Never over a file that is there: it could be the rules
            let new = File::options().write(true).create_new(true).open(&out);
            fill(new, &out, What::Out, &file)?;
            let own = public(&pair);
            let before = match before {
                None => "There was no rule set before.".to_owned(),
                Some(before) => {
                    let who = before.signer(&own, KNOWN);
                    format!("The rule set before has version {last}, {who}.")
                }
            };
            let counts = match is_known(&own, KNOWN) {
                true => "It is one of the keys that Sift knows",
                false => {
                    "SIFT DOES NOT KNOW THIS KEY: no Sift uses the rule set until it is built with the key"
                }
            };
            format!(
                "{}{} bytes were written, version {version}, for version {} of the normaliser, \
                 signed with the key {own}\n{counts}\n{before}\n",
                tell(&report),
                file.len(),
                normalise::VERSION,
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
    let mut given: [Option<OsString>; 6] = Default::default();
    let mut first = false;
    while let Some(arg) = args.next() {
        if !is_option(&arg) {
            rules.push(PathBuf::from(arg));
            continue;
        }
        if build && arg == "--first" {
            if std::mem::replace(&mut first, true) {
                return Err("An option is given twice.");
            }
            continue;
        }
        let names = [
            "--words",
            "--key",
            "--version",
            "--oldest",
            "--out",
            "--after",
        ];
        let known = if build { &names[..] } else { &names[..1] };
        let n = known.iter().position(|name| arg == *name);
        let place = &mut given[n.ok_or("Unknown option.")?];
        if place.is_some() {
            return Err("An option is given twice.");
        }
        let value = args.next().filter(|v| !is_option(v));
        *place = Some(value.ok_or("An option has no value.")?);
    }
    let [words, key, version, oldest, out, after] = given;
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
    if after.is_some() == first {
        return Err(
            "Either --after or --first has to be given: the rule set before, or that there is none.",
        );
    }
    let oldest = (oldest.to_str().and_then(three)).ok_or("--oldest is three numbers: 0.1.0")?;
    if oldest > sift_core::VERSION {
        return Err("--oldest is newer than this program, which could not check what it makes.");
    }
    Ok(Action::Build {
        sources,
        key: key.ok_or("--key is missing.")?.into(),
        version: (version.to_str().and_then(number).filter(|n| *n > 0))
            .ok_or("--version is a whole number from 1 on.")?,
        oldest,
        after: after.map(PathBuf::from),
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
        let words = read(&self.words, What::Words, MAX_SOURCE)?;
        let files = (1..).zip(&self.rules);
        let files: Vec<Vec<u8>> = files
            .map(|(n, path)| read(path, What::Rules(n), MAX_SOURCE))
            .collect::<Result<_, _>>()?;
        let files: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        compile(&files, &words, set).map_err(Error::Rules)
    }
}

/// The last rule set. A signature that does not fit is no reason to stop: it may be of a key that is gone. It is said.
struct Before {
    version: u64,
    body: Vec<u8>,
    signature: [u8; SIGNATURE],
}

fn before(path: &Path) -> Result<Before, Error> {
    let most = (rules::MAX_FILE + SIGNATURE) as u64;
    let file = read(path, What::After, most)?;
    let (body, signature) = file.split_last_chunk().ok_or(Error::NoRuleSet)?;
    Ok(Before {
        version: rules::version_of(body).ok_or(Error::NoRuleSet)?,
        body: body.to_vec(),
        signature: *signature,
    })
}

impl Before {
    /// `own` is the public half of the key given now, and `keys` the text of `rules-keys.txt`.
    fn signer(&self, own: &str, keys: &str) -> &'static str {
        let signed = |key: &str| {
            let key = bytes_of(key.trim());
            let key = key.map(|key| UnparsedPublicKey::new(&ED25519, key));
            key.is_some_and(|key| key.verify(&self.body, &self.signature).is_ok())
        };
        match (keys.lines().any(signed), signed(own)) {
            (true, true) => "signed with the key given now, which Sift knows",
            (true, false) => "signed with another key that Sift knows",
            (false, true) => "signed with the key given now, which Sift does not know",
            (false, false) => {
                "BUT NOT SIGNED with the key given now or one that Sift knows: make sure it is the last one"
            }
        }
    }
}

/// A key as it stands in the list.
fn bytes_of(digits: &str) -> Option<Vec<u8>> {
    let (pairs, []) = digits.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let digit = |c: u8| char::from(c).to_digit(16);
    let byte = |two: &[u8; 2]| Some((digit(two[0])? << 4 | digit(two[1])?) as u8);
    pairs.iter().map(byte).collect()
}

fn follows(last: u64, version: u64) -> bool {
    version > last && version - last <= MAX_STEP
}

/// What the keeper does with the finished file, but that it asks for its own keys: the signature first, then all the rest.
fn check(file: &[u8], public: &[u8]) -> Result<(), Error> {
    let (body, signature) = (file.split_last_chunk::<SIGNATURE>()).ok_or(Error::BadSignature)?;
    let key = UnparsedPublicKey::new(&ED25519, public);
    key.verify(body, signature)
        .map_err(|_| Error::BadSignature)?;
    RuleSet::load(body, sift_core::VERSION).map_err(Error::Useless)?;
    Ok(())
}

/// `keys` is the text of `rules-keys.txt`.
fn is_known(public: &str, keys: &str) -> bool {
    keys.lines()
        .any(|line| line.trim().eq_ignore_ascii_case(public))
}

fn read(path: &Path, what: What, most: u64) -> Result<Vec<u8>, Error> {
    let bad = |e: io::Error| Error::Read(what, e.kind());
    let mut bytes = Vec::new();
    let file = File::open(path).map_err(bad)?;
    file.take(most + 1).read_to_end(&mut bytes).map_err(bad)?;
    match bytes.len() as u64 > most {
        true => Err(Error::TooLarge(what)),
        false => Ok(bytes),
    }
}

fn tell(report: &Report) -> String {
    let mut text = format!(
        "{} entries make {} rules. {} ordinary words were given.\n",
        report.entries, report.rules, report.words
    );
    if report.words == 0 {
        text += "WITHOUT ORDINARY WORDS a rule for one word also refuses two that make it side by side.\n";
    }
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
            "have a text whose words have one or two characters, which many names hold by accident",
        ),
        (
            &report.digits,
            "have a text of digits only, which many names hold by accident",
        ),
        (
            &report.latin,
            "are written with letters outside ASCII and mean the same as in plain ASCII",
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
