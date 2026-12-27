//! The rule compiler: files of rules out of the input, and behind a zero byte the list of ordinary words. No panic; the
//! same answer with other line ends and with a byte order mark; each fault names a line there is, and an id that stands on
//! it; and in what was compiled the engine finds a string made for each entry.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::info::{Filter, Place};
use sift_filter::{
    compile::{At, Compiled, Fault, Set, compile},
    engine::Engine,
    rules::RuleSet,
};
use std::sync::Arc;

const SET: Set = Set {
    key: [7; 32],
    version: 1,
    oldest: [0, 1, 0],
};

fn made(rules: &[u8], words: &[u8]) -> Result<Compiled, Vec<Fault>> {
    compile(&[rules], words, &SET)
}

/// Something the pattern matches: what may be missing is there, of alternatives it is the first, a digit is a 7 and `*`
/// some letters. Only for patterns that were compiled.
fn sample(kind: &str, pattern: &str) -> String {
    if kind != "glob" {
        return pattern.to_owned();
    }
    let mut all = String::new();
    let mut signs = pattern.chars();
    let (mut group, mut skip) = (false, false);
    while let Some(c) = signs.next() {
        match c {
            '(' => group = true,
            ')' => (group, skip) = (false, false),
            '|' if group => skip = true,
            '|' => break,
            '\\' => all.extend(signs.next().filter(|_| !skip)),
            _ if skip => {}
            '?' => {}
            '#' => all.push('7'),
            '*' => all.push_str("vel"),
            c => all.push(c),
        }
    }
    all
}

fuzz_target!(|data: &[u8]| {
    // An entry of a few bytes can have 4,096 alternatives, so a long input takes long and says nothing new
    let data = &data[..data.len().min(600)];
    let (rules, words) = match data.iter().position(|b| *b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &b""[..]),
    };
    let first = made(rules, words);
    if !data.contains(&b'\r') && !rules.starts_with(b"\xef\xbb\xbf") {
        let windows = |text: &[u8]| {
            let mut out = b"\xef\xbb\xbf".to_vec();
            for b in text {
                match b {
                    b'\n' => out.extend_from_slice(b"\r\n"),
                    b => out.push(*b),
                }
            }
            out
        };
        // Not compared with `assert_eq`, which would print it. Words may begin with a mark of their own
        if !words.starts_with(b"\xef\xbb\xbf") {
            match (&first, made(&windows(rules), &windows(words))) {
                (Ok(a), Ok(b)) => assert!(a.file == b.file && a.report == b.report),
                (Err(a), Err(b)) => assert!(*a == b, "other faults"),
                _ => panic!("another answer"),
            }
        }
    }
    let lines: Vec<&[u8]> = rules.split(|b| *b == b'\n').collect();
    let compiled = match first {
        Ok(compiled) => compiled,
        Err(faults) => {
            assert!(!faults.is_empty());
            for fault in &faults {
                let At::Line { file, line } = fault.at else {
                    assert!(fault.id.is_none() && faults.len() == 1);
                    continue;
                };
                assert!(file == 1 && (1..=lines.len()).contains(&line));
                if let Some(id) = &fault.id {
                    let mut own = lines[line - 1];
                    if line == 1 {
                        own = own.strip_prefix(b"\xef\xbb\xbf").unwrap_or(own);
                    }
                    assert!(own.split(|b| *b == b'\t').next() == Some(id.as_bytes()));
                }
                assert!(fault.to_string().is_ascii());
            }
            return;
        }
    };
    let rules_set =
        RuleSet::load(&compiled.file, SET.oldest).expect("what was compiled can be read");
    let mut engine = Engine::new(Arc::new(rules_set));
    let text = std::str::from_utf8(rules).expect("what was compiled is UTF-8");
    let mut entries = 0;
    for line in text.lines() {
        let mut columns = line.split('\t').skip(2);
        let (Some(kind), Some(pattern)) = (columns.next(), columns.next()) else {
            panic!("an entry without its columns");
        };
        engine.read(Place::Name, [sample(kind, pattern).as_bytes(); 5]);
        assert!(!engine.passes(), "what an entry names passes");
        entries += 1;
    }
    assert!(entries == compiled.report.entries);
});
