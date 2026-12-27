//! Fails on purpose, to show that a run finds a panic and that nothing of the input can be read in what it says. Only
//! `scripts/fuzz.sh --self-test` runs it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_wire::bencode::{Limits, parse};

fuzz_target!(|data: &[u8]| {
    if let Ok(doc) = parse(data, &Limits::PACKET)
        && let Some(text) = doc.root().get(b"q").and_then(|v| v.bytes())
        && text.len() > 3
    {
        panic!("found {}", String::from_utf8_lossy(text));
    }
});
