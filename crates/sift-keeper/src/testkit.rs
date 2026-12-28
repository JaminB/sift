//! For tests, here and in other crates: a rule set, a key to sign it with, and a keeper that believes that key. Never in
//! the program: a scan in `workspace.rs` keeps the feature out of it, and a release build with it does not compile.

#[cfg(not(any(test, debug_assertions)))]
compile_error!("in a release build only the built-in keys may count (SPEC 4.9)");

use crate::{crawler::Crawler, places::Places, rules::Keys, run};
use ring::{
    rand::{SystemRandom, generate},
    signature::{Ed25519KeyPair, KeyPair},
};
use sift_filter::rules::{Draft, Then};
use sift_store::index;
use std::{collections::BTreeSet, error::Error, fs, io, path::Path};

/// A key that is made anew each time and is never written down.
pub struct Signer(Ed25519KeyPair);

impl Signer {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Signer {
        let seed: [u8; 32] = generate(&SystemRandom::new())
            .expect("random numbers")
            .expose();
        Signer(Ed25519KeyPair::from_seed_unchecked(&seed).expect("a key"))
    }

    /// The bytes with their signature behind them, as `rules/rules.bin` has them.
    pub fn sign(&self, mut bytes: Vec<u8>) -> Vec<u8> {
        let signature = self.0.sign(&bytes);
        bytes.extend_from_slice(signature.as_ref());
        bytes
    }

    /// A line as in `rules-keys.txt`.
    pub fn public(&self) -> String {
        let key = self.0.public_key().as_ref().iter();
        key.map(|byte| format!("{byte:02x}")).collect()
    }
}

/// Of one invented word, for this Sift and every newer one.
pub fn rule_set(version: u64) -> Vec<u8> {
    let mut draft = Draft::new([7; 32], version, [0, 0, 1]);
    draft.whole("quokkel", Then::Refuse, false).expect("a rule");
    draft.finish().expect("a rule set")
}

/// Every word in the files of the index in this folder. Its bytes do not show them.
pub fn words(dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut all = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|end| end == "term") {
            all.append(&mut index::testkit::words(fs::read(path)?));
        }
    }
    Ok(all)
}

/// [`run::run`] with these keys, one a line, instead of those that are built in.
pub fn run(
    places: &Places,
    crawler: Crawler,
    program: &Path,
    argument: &str,
    keys: &str,
) -> Result<(), Box<dyn Error>> {
    run::with_keys(places, crawler, program, argument, &Keys::read(keys))
}
