use super::*;

const SHAPE: Shape = Shape {
    seed: 1,
    count: 40_000,
    unique: 0.05,
    mean: 33.0,
};

fn item(n: u64) -> Item {
    SHAPE.item(n, &mut |list| list.to_vec())
}

#[test]
fn the_same_seed_makes_the_same_torrent() {
    assert_eq!(item(7), item(7));
    let other = Shape { seed: 2, ..SHAPE };
    assert_ne!(item(7), other.item(7, &mut |list| list.to_vec()));
}

#[test]
fn files_have_a_long_tail_and_the_mean_asked_for() {
    let mut counts: Vec<_> = (0..SHAPE.count)
        .map(|n| SHAPE.files(&mut Rng::new(SHAPE.seed, n)))
        .collect();
    counts.sort_unstable();
    let mean = counts.iter().sum::<u64>() as f64 / counts.len() as f64;
    assert!((25.0..41.0).contains(&mean), "{mean}");
    assert!(counts[counts.len() / 2] < 10);
    assert!(counts[counts.len() - 1] > 5_000);
}

#[test]
fn every_kind_has_the_files_it_was_to_have() {
    for n in 0..500 {
        let made = SHAPE.original(n);
        let asked = SHAPE.files(&mut skipped(n));
        assert_eq!(made.files.len() as u64, asked, "{n}");
        assert!(made.files.iter().all(|f| !f.path.contains('\n')));
    }
}

/// The chance of torrent `n` after its script was drawn.
fn skipped(n: u64) -> Rng {
    let mut rng = Rng::new(SHAPE.seed, n);
    rng.next();
    rng
}

#[test]
fn a_copy_shares_the_keys_of_its_original() {
    let mut seen = HashSet::new();
    let copies = (0..1_000)
        .filter(|n| !item(*n).keys.iter().all(|k| seen.insert(*k)))
        .count();
    assert!((100..300).contains(&copies), "{copies}");
}

#[test]
fn a_word_of_the_name_is_not_searched_again_in_the_paths() {
    let (names, paths) = searched("Vako Vako.mkv", ["Vako/zexu.mkv", "zexu.srt"].into_iter());
    assert_eq!(names, "vako vako mkv ");
    assert_eq!(paths, "zexu srt ");
}
