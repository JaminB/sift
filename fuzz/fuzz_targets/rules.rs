//! Bytes as a rule-set file: refused or read, never a panic, and what is read can be used. The digest is made to fit, or
//! nothing would get past it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use sift_core::info::{Filter, Place};
use sift_filter::{engine::Engine, normalise, rules::RuleSet};
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    let _ = RuleSet::load(data, [0, 1, 0]);
    let mut file = b"SIFTRULE\x01\x00".to_vec();
    file.extend_from_slice(&normalise::VERSION.to_le_bytes());
    file.extend_from_slice(data);
    let digest = Sha256::digest(&file);
    file.extend_from_slice(&digest);
    let Ok(rules) = RuleSet::load(&file, [0, 1, 0]) else {
        return;
    };
    let mut engine = Engine::new(Arc::new(rules));
    for text in [&b"z0rb bl1ck/quen"[..], data] {
        engine.read(Place::Name, [text; 5]);
        engine.read(Place::Component { depth: 0 }, [text; 5]);
        engine.passes();
    }
});
