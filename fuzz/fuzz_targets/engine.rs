//! A whole torrent against rules, all of them made of the input: no panic, the same answer twice, also from a new
//! engine, and a rule's own text is always found.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::info::{Filter, Place};
use sift_filter::{
    engine::Engine,
    rules::{Draft, Ends, RuleSet, Then},
};
use std::sync::Arc;

/// One byte for what follows, then text up to the next zero.
fn piece<'a>(data: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (kind, rest) = data.split_first()?;
    let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    *data = rest.get(end + 1..).unwrap_or(&[]);
    Some((*kind, &rest[..end]))
}

fn answer(engine: &mut Engine, mut strings: &[u8]) -> bool {
    let mut depth = 0;
    while let Some((kind, text)) = piece(&mut strings) {
        let place = match kind % 8 {
            0 => Place::Name,
            7 => Place::Other,
            n => {
                // Mostly a place that can be, now and then none
                let at = (kind as usize >> 3).min(depth + usize::from(n == 6));
                depth = at + 1;
                Place::Component { depth: at }
            }
        };
        let half = text.len() / 2;
        let other = if kind & 0x80 != 0 {
            &text[half..]
        } else {
            text
        };
        engine.read(place, [text, text, other, text, other]);
    }
    engine.passes()
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut draft = Draft::new([data.len() as u8; 32], 1, [0, 1, 0]);
    let mut refusing = Vec::new();
    let mut classes = false;
    let count = data.first().map_or(0, |n| n % 6);
    for _ in 0..count {
        let Some((kind, text)) = piece(&mut rest) else {
            break;
        };
        let Ok(text) = std::str::from_utf8(text) else {
            continue;
        };
        let then = match kind >> 6 {
            0 => Then::Refuse,
            class => Then::Class(class),
        };
        let ends = Ends {
            start: kind & 4 != 0,
            end: kind & 8 != 0,
        };
        let added = match kind % 4 {
            0 | 1 => draft.whole(text, then, kind & 4 != 0),
            2 => draft.chain(&text.split('|').collect::<Vec<_>>(), ends, then),
            _ => draft.run(text, then),
        };
        classes |= added.is_ok() && then != Then::Refuse;
        if added.is_ok() && then == Then::Refuse && kind % 4 != 2 {
            refusing.push(text);
        }
    }
    // A class needs a partner and a rule, and rules that only refuse need no class
    if classes {
        for (text, class) in [("vonka", 1), ("mirda", 2), ("teppo", 3)] {
            let _ = draft.whole(text, Then::Class(class), false);
        }
        let _ = draft.pair(1, 2);
        let _ = draft.pair(2, 3);
    }
    let Ok(file) = draft.finish() else {
        return;
    };
    let rules = Arc::new(RuleSet::load(&file, [0, 1, 0]).expect("what was written can be read"));
    let mut engine = Engine::new(Arc::clone(&rules));
    let first = answer(&mut engine, rest);
    assert_eq!(answer(&mut engine, rest), first);
    assert_eq!(answer(&mut Engine::new(rules), rest), first);
    for text in refusing {
        engine.read(Place::Name, [b"vel"; 5]);
        engine.read(Place::Component { depth: 0 }, [text.as_bytes(); 5]);
        assert!(!engine.passes(), "a rule's own text passed");
    }
});
