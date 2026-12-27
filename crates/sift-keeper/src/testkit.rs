//! For tests, here and in other crates: a rule set, a key to sign it with, and a keeper that believes that key. Never in
//! the program: a scan in `workspace.rs` keeps the feature out of it, and a release build with it does not compile.

#[cfg(not(any(test, debug_assertions)))]
compile_error!("in a release build only the built-in keys may count (SPEC 4.9)");

use crate::{crawler::Crawler, places::Places, rules::Keys, run};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sift_filter::rules::{Draft, Then};
use std::{
    collections::hash_map::RandomState,
    error::Error,
    hash::{BuildHasher, Hasher},
    path::Path,
};

/// A key that is made anew each time and is never written down.
pub struct Signer(Ed25519KeyPair);

impl Signer {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Signer {
        // Out of the standard library and not ring: ring's come from getrandom 0.2, and a program with that in it does not
        // start in the sandbox of Windows. Good enough for a key that signs one invented word
        let mut seed = [0; 32];
        for eight in seed.as_chunks_mut::<8>().0 {
            *eight = RandomState::new().build_hasher().finish().to_le_bytes();
        }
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
