//! `nodes.bin` with any content: refused or read, never a panic, and what is read is written again as it was. The seal is
//! made to fit, or nothing would get past it. In front of the content stands the magic, which is left out of the input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::{
    mark::InstallKey,
    nodes::{self, Cache, Interval, MAX_INTERVALS, MAX_NODES},
};

const MAGIC: &[u8] = b"siftnod1";

fuzz_target!(|data: &[u8]| {
    let key = InstallKey::new([7; 32]);
    // Nobody who lacks the key gets anything in
    assert!(Cache::read(data, &key).is_none(), "without a seal");
    let mut file = [MAGIC, data].concat();
    let seal = key.seal("sift nodes.bin: the whole file", &[&file]);
    file.extend(seal);
    assert!(Cache::read(&file, &InstallKey::new([8; 32])).is_none());
    // Two bytes say how many nodes there are, and what is left is whole intervals
    let sound = data.split_first_chunk().is_some_and(|(count, rest)| {
        let nodes = usize::from(u16::from_le_bytes(*count));
        let left = rest.len().checked_sub(6 * nodes);
        nodes <= MAX_NODES && left.is_some_and(|l| l % 14 == 0 && l / 14 <= MAX_INTERVALS)
    });
    let Some(cache) = Cache::read(&file, &key) else {
        assert!(!sound, "a sound file refused");
        return;
    };
    assert!(sound, "a broken file read");
    let nodes: Vec<_> = cache.nodes().copied().collect();
    let intervals: Vec<Interval> = cache.intervals().collect();
    // Without printing any of it
    assert!(nodes::write(&nodes, intervals.into_iter(), &key) == file);
});
