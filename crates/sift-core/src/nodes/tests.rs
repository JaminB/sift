use super::*;

const KEY: [u8; 32] = [7; 32];

fn key() -> InstallKey {
    InstallKey::new(KEY)
}

fn intervals(count: u32) -> Vec<Interval> {
    let one = |n: u32| Interval {
        place: u64::from(n) << 33 | 5,
        until: 1_800_000_000 + n,
        heard: n as u16,
    };
    (0..count).map(one).collect()
}

#[test]
fn what_is_written_is_read_back() {
    for (nodes, count) in [(vec![], 0), (vec![[1, 2, 3, 4, 5, 6], [9; 6]], 3)] {
        let entries = intervals(count);
        let file = write(&nodes, entries.clone().into_iter(), &key());
        assert_eq!(file.len(), file.capacity());
        let cache = Cache::read(&file, &key()).unwrap();
        assert_eq!(cache.nodes().copied().collect::<Vec<_>>(), nodes);
        assert_eq!(cache.intervals().collect::<Vec<_>>(), entries);
    }
}

#[test]
fn whatever_else_is_there_is_refused_whole() {
    let file = write(&[[1; 6], [2; 6]], intervals(2).into_iter(), &key());
    assert!(Cache::read(&file, &InstallKey::new([8; 32])).is_none());
    for n in 0..file.len() {
        assert!(Cache::read(&file[..n], &key()).is_none(), "cut at {n}");
        let mut bad = file.clone();
        bad[n] ^= 1;
        assert!(Cache::read(&bad, &key()).is_none(), "byte {n}");
    }
    let longer = [&file[..], &[0]].concat();
    assert!(Cache::read(&longer, &key()).is_none());
}

/// A seal says who wrote it, not that it makes sense.
#[test]
fn a_sealed_file_is_held_to_its_form() {
    let sealed = |count: u16, rest: usize| {
        let mut file = [&MAGIC[..], &count.to_le_bytes(), &vec![0; rest]].concat();
        file.extend(seal(&file.clone(), &key()));
        Cache::read(&file, &key()).is_some()
    };
    assert!(sealed(1, 6));
    assert!(sealed(1, 6 + 14));
    assert!(!sealed(2, 6));
    assert!(!sealed(1, 7));
    assert!(sealed(2000, 12_000));
    assert!(!sealed(2001, 12_006));
    // Fewer nodes leave room for more intervals than there may be
    assert!(sealed(0, 14 * MAX_INTERVALS));
    assert!(!sealed(0, 14 * (MAX_INTERVALS + 1)));
}

#[test]
fn no_more_is_written_than_is_read() {
    let nodes = vec![[1; 6]; MAX_NODES + 1];
    let entries = std::iter::repeat_n(intervals(1)[0], MAX_INTERVALS + 1);
    let file = write(&nodes, entries, &key());
    assert_eq!(file.len(), LONGEST);
    let cache = Cache::read(&file, &key()).unwrap();
    assert_eq!(cache.nodes().count(), MAX_NODES);
    assert_eq!(cache.intervals().count(), MAX_INTERVALS);
    assert!(Cache::read(&vec![0; LONGEST + 1], &key()).is_none());
}
