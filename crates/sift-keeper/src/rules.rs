//! Which rule set is in use, and whether there is one at all (SPEC 4.3, 4.9).
//!
//! `rules/rules.bin` is the file that the rule compiler makes, and behind it 64 bytes: an Ed25519 signature over exactly
//! those bytes. Until it is checked, nothing in the file is read, its version least of all.
//!
//! There are two places a rule set can come from: that file, and the one built into the program. Of those that hold, the
//! newer is used. Never one that is older than what was in use before: `rules/seen` remembers its version, also when the
//! file is deleted or an older one is put back. When none is left there is no crawler and no search.
//!
//! **There is no way around this.** The keys are those in `rules-keys.txt`, built in. No option, no key of the config and no
//! environment variable is asked. A key made by a test counts only in the crate's own tests and behind `testkit`, a
//! feature that a release build does not compile with.

use crate::{
    files::{self, Data, Kept, Loaded},
    log::Event,
};
use ring::signature::{ED25519, UnparsedPublicKey};
use sift_filter::rules::{self, RuleSet, Unusable};
use std::{fmt, io::Write, sync::Arc, time::SystemTime};

const SIGNATURE: usize = 64;
/// The file with its signature (SPEC 13).
pub const MAX_FILE: usize = rules::MAX_FILE + SIGNATURE;

/// The rule set that comes with the program, signed as any other. There is none until the first one is made (issue #40).
const BUILT_IN: Option<&[u8]> = None;

/// The public keys whose signature on a rule set counts. Not those that sign releases (SPEC 16.3).
pub(crate) struct Keys(Vec<[u8; 32]>);

impl Keys {
    pub(crate) fn built_in() -> Keys {
        Keys::read(include_str!("../../../rules-keys.txt"))
    }

    /// 64 hex digits a line. Comments and empty lines are passed over, and so is a line that is no key: that leaves fewer
    /// keys, never another one.
    pub(crate) fn read(text: &str) -> Keys {
        let lines = text.lines().map(str::trim);
        Keys(lines.filter_map(key).collect())
    }
}

fn key(line: &str) -> Option<[u8; 32]> {
    let digits = line.as_bytes().as_chunks::<2>();
    let bytes = digits.0.iter().map(|two| {
        let digit = |c: u8| char::from(c).to_digit(16);
        Some((digit(two[0])? << 4 | digit(two[1])?) as u8)
    });
    let bytes: Vec<u8> = bytes.collect::<Option<_>>()?;
    bytes.try_into().ok().filter(|_| digits.1.is_empty())
}

/// Where a rule set came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    File,
    BuiltIn,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Source::File => "rules/rules.bin",
            Source::BuiltIn => "the built-in rule set",
        })
    }
}

/// Why it is not used. Never what is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Missing,
    /// Too large, or not a file.
    Unreadable,
    /// This program knows no key, so it can believe nobody.
    NoKey,
    /// Not signed by one of the keys, or not the bytes that were signed.
    Signature,
    /// The signature is good and the rule set is not for this Sift.
    Unusable(Unusable),
    /// Another was in use before that is newer, or a newer one is built in.
    Older,
    /// It is good, but the file beside it is not, and nothing says how new that was.
    Unknown,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::Missing => "there is none",
            Refused::Unreadable => "it is too large, or no file",
            Refused::NoKey => "this Sift was built without a key to check it with",
            Refused::Signature => "it is damaged, or not signed with a key this Sift knows",
            Refused::Unusable(why) => return why.fmt(f),
            Refused::Older => "it is older than what was used before",
            Refused::Unknown => {
                "it may be older than what was used before, since the file cannot be read"
            }
        })
    }
}

/// No rule set, so no crawler; and a search answers [`Self::STATUS`] with [`Self::CODE`] (SPEC 4.9, 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoRules {
    pub file: Refused,
    pub built_in: Refused,
}

impl NoRules {
    pub const STATUS: u16 = 503;
    pub const CODE: &str = "rules";
}

impl fmt::Display for NoRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "no rule set can be used, and without one nothing is crawled. {}: {}. {}: {}",
            Source::File,
            self.file,
            Source::BuiltIn,
            self.built_in
        )
    }
}

impl std::error::Error for NoRules {}

/// A rule set whose signature is good and that this Sift can use. Only [`check`] makes one.
pub struct Signed {
    rules: Arc<RuleSet>,
    /// The file without the signature.
    bytes: Vec<u8>,
}

impl Signed {
    pub fn rules(&self) -> &Arc<RuleSet> {
        &self.rules
    }

    /// For the crawler, which reads them once more.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    fn at_least(self, version: u64) -> Result<Signed, Refused> {
        match self.rules.version() >= version {
            true => Ok(self),
            false => Err(Refused::Older),
        }
    }
}

impl fmt::Debug for Signed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.rules.fmt(f)
    }
}

/// The signature over the bytes as they are comes first. Only then is anything of them read.
fn check(mut file: Vec<u8>, keys: &Keys) -> Result<Signed, Refused> {
    if keys.0.is_empty() {
        return Err(Refused::NoKey);
    }
    let at = file.len().checked_sub(SIGNATURE);
    let signature = file.split_off(at.ok_or(Refused::Signature)?);
    let signed_by =
        |key: &[u8; 32]| UnparsedPublicKey::new(&ED25519, key).verify(&file, &signature);
    if !keys.0.iter().any(|key| signed_by(key).is_ok()) {
        return Err(Refused::Signature);
    }
    let rules = RuleSet::load(&file, sift_core::VERSION).map_err(Refused::Unusable)?;
    Ok(Signed {
        rules: Arc::new(rules),
        bytes: file,
    })
}

/// Decides between the two. `seen` is the newest version that was ever in use here, if any was.
///
/// The built-in one takes the place of a file that cannot be used only if it is not older than that. When there is a file
/// and no word of what was used, that cannot be known, and the answer is no. With it comes what was wrong with the file.
fn choose(
    file: Result<Signed, Refused>,
    built_in: Result<Signed, Refused>,
    seen: Option<u64>,
) -> Result<(Signed, Option<Refused>), NoRules> {
    let newest = seen.unwrap_or(0);
    let built_in = built_in.and_then(|b| b.at_least(newest));
    let known = seen.is_some() || matches!(file, Ok(_) | Err(Refused::Missing));
    let newest = built_in
        .as_ref()
        .map_or(newest, |b| newest.max(b.rules.version()));
    match (file.and_then(|f| f.at_least(newest)), built_in) {
        (Ok(file), _) => Ok((file, None)),
        (Err(why), Ok(built_in)) if known => Ok((built_in, Some(why))),
        (Err(file), built_in) => Err(NoRules {
            file,
            built_in: built_in.err().unwrap_or(Refused::Unknown),
        }),
    }
}

/// The version, and once more with every bit turned around: a damaged file must not count as an older version.
fn seen(bytes: &[u8]) -> Option<u64> {
    let ([version, turned], []) = bytes.as_chunks::<8>() else {
        return None;
    };
    let version = u64::from_le_bytes(*version);
    (version == !u64::from_le_bytes(*turned)).then_some(version)
}

fn seen_as_bytes(version: u64) -> [u8; 16] {
    let both = u128::from(version) | u128::from(!version) << 64;
    both.to_le_bytes()
}

/// What to use, and what the log has to say about it.
type Outcome = (Result<Signed, NoRules>, Vec<Event>);

/// Reads what there is and decides. That a version is in use is on the disk before this returns, so before any of it is.
///
/// An error is a file that cannot be read or written now, and ends the start as well.
pub(crate) fn load(data: &Data, keys: &Keys, now: SystemTime) -> Result<Outcome, files::Error> {
    load_with(data, keys, now, BUILT_IN)
}

fn load_with(
    data: &Data,
    keys: &Keys,
    now: SystemTime,
    built_in: Option<&[u8]>,
) -> Result<Outcome, files::Error> {
    let before = match data.load(Kept::RulesSeen, now, seen)? {
        Loaded::Fine(version) => Some(version),
        Loaded::Missing | Loaded::SetAside => None,
    };
    let file = match data.load(Kept::Rules, now, |bytes| Some(bytes.to_vec())) {
        Ok(Loaded::Fine(bytes)) => check(bytes, keys),
        Ok(Loaded::Missing | Loaded::SetAside) => Err(Refused::Missing),
        Err(files::Error::Unreadable(_)) => Err(Refused::Unreadable),
        Err(other) => return Err(other),
    };
    let built_in = match built_in {
        Some(bytes) => check(bytes.to_vec(), keys),
        None => Err(Refused::Missing),
    };
    let refused = |from, why| (why != Refused::Missing).then_some(Event::RulesRefused(from, why));
    Ok(match choose(file, built_in, before) {
        Ok((signed, instead_of)) => {
            let version = signed.rules.version();
            if before != Some(version) {
                data.save(Kept::RulesSeen, |f| f.write_all(&seen_as_bytes(version)))?;
            }
            let why = instead_of.and_then(|why| refused(Source::File, why));
            let events = why.into_iter().chain([Event::RulesInUse(version)]);
            (Ok(signed), events.collect())
        }
        Err(none) => {
            let whys = [
                refused(Source::File, none.file),
                refused(Source::BuiltIn, none.built_in),
            ];
            let events = whys.into_iter().flatten().chain([Event::NoRules]);
            (Err(none), events.collect())
        }
    })
}

#[cfg(test)]
mod tests;
