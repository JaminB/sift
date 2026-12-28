use super::*;

/// The same from the same key, or a run would not repeat, and nothing to be learnt from another key.
#[test]
fn the_key_alone_decides() {
    let of = |key, n: u32| Keyed::new([key; 20]).hash(n);
    let same = (0..100).filter(|n| of(1, *n) == of(1, *n)).count();
    assert_eq!(same, 100);
    let bits: u32 = (0..100).map(|n| (of(1, n) ^ of(2, n)).count_ones()).sum();
    assert!((2900..3500).contains(&bits), "{bits} of 6400 differ");
}
