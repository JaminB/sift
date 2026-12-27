//! A rule-set file changed anywhere: refused or read, never a panic, and what is read can be used. The digest is made to
//! fit again, or nothing would get past it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use sift_core::info::{Filter, Place};
use sift_filter::{
    engine::Engine,
    rules::{BadRule, Draft, Ends, RuleSet, Then},
};
use std::sync::{Arc, LazyLock};

const NOW: [u16; 3] = [0, 1, 0];

/// A sound file with some of everything, without its digest.
static SOUND: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut file = sound().expect("rules");
    file.truncate(file.len() - 32);
    file
});

fn sound() -> Result<Vec<u8>, BadRule> {
    let mut d = Draft::new([7; 32], 1, NOW);
    let (start, end) = (true, true);
    d.whole("quokkel", Then::Refuse, false)?;
    d.whole("zorb blick", Then::Class(1), true)?;
    d.chain(&["zorb", "quen"], Ends { start, end }, Then::Class(2))?;
    // They share the first window, the first two, the last one and those between
    let any = Ends::default();
    d.chain(&["zorb", "tazz"], any, Then::Refuse)?;
    d.chain(&["zorb", "quen", "vel"], any, Then::Refuse)?;
    d.chain(&["zorb", "quen", "vel", "dro"], any, Then::Class(2))?;
    d.chain(
        &["zorb", "quen", "mim", "dro"],
        Ends { start, end: false },
        Then::Refuse,
    )?;
    d.chain(
        &["mim", "quen", "vel"],
        Ends { start: false, end },
        Then::Refuse,
    )?;
    d.chain(&["blic"], Ends::default(), Then::Class(1))?;
    d.run("tazzig", Then::Refuse)?;
    d.pair(1, 2)?;
    d.finish()
}

fuzz_target!(|data: &[u8]| {
    let mut file = SOUND.clone();
    let (edits, name) = data.split_at(data.len() / 2);
    for edit in edits.chunks(3) {
        let length = file.len();
        match edit {
            [at, more, new] => {
                let at = usize::from(*at) | usize::from(*more & 1) << 8;
                match (more >> 1, file.get_mut(at)) {
                    (0, _) => file.truncate(length - at.min(length)),
                    (1, _) => file.extend(std::iter::repeat_n(*new, at)),
                    (2, _) if at < length => file.insert(at, *new),
                    (_, Some(b)) => *b = *new,
                    _ => {}
                }
            }
            rest => file.extend_from_slice(rest),
        }
    }
    let _ = RuleSet::load(&file, NOW);
    let digest = Sha256::digest(&file);
    file.extend_from_slice(&digest);
    let Ok(rules) = RuleSet::load(&file, NOW) else {
        return;
    };
    let mut engine = Engine::new(Arc::new(rules));
    let row = &b"zorbxzorbquenquenmimvelxdro mimquenvelvel"[..];
    for text in [&b"z0rb bl1ck zorbxquen/tazzig"[..], row, name] {
        engine.read(Place::Name, [text; 5]);
        engine.read(Place::Component { depth: 0 }, [text; 5]);
        engine.passes();
    }
});
