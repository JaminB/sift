//! `sift.toml`: no panic, and what is taken is within the bounds of SPEC 8.4 and 11.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_keeper::config::{Egress, MAX_LIST, parse};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match parse(text) {
        Ok(c) => {
            let b = &c.budget;
            assert!((1..=400).contains(&b.queries) && (1..=512).contains(&b.connections));
            assert!(b.lookups <= 16 && b.metadata_bytes <= 256 << 20);
            assert!((1 << 20..=16 << 20).contains(&b.info_dict_bytes));
            assert!(b.info_dict_bytes <= b.metadata_bytes);
            assert!(c.api.port >= 1024 && c.store.max_bytes >= 1 << 30);
            for list in [c.forbid.len(), c.api.origins.len(), c.bootstrap.len()] {
                assert!(list <= MAX_LIST);
            }
            // Only the words themselves turn the owner's own address on
            if matches!(c.egress, Egress::Direct { .. }) {
                assert!(text.contains("i_understand"));
            }
        }
        Err(e) => {
            let lines = text.matches('\n').count() + 1;
            assert!(e.line.is_none_or(|n| (1..=lines).contains(&n)));
            assert!(!e.to_string().contains(char::is_control));
        }
    }
});
