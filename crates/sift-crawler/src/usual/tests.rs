use super::*;

const MS: Duration = Duration::from_millis(1);

fn with(voices: impl IntoIterator<Item = (u16, u32)>) -> Usual {
    let mut u = Usual::default();
    for (net, ms) in voices {
        u.heard(net, ms * MS, LEAST);
    }
    u
}

/// If one of these has to change, SPEC 8.3 and 13 change with it.
#[test]
fn the_numbers_are_those_of_the_spec() {
    assert_eq!((LEAST, MOST, TIMES), (400 * MS, 2000 * MS, 4));
    assert_eq!((VOICES, ENOUGH, LOOK, FAIR), (256, 32, 16, 17));
}

#[test]
fn the_wait_is_four_times_the_median_within_its_bounds() {
    for (ms, wait) in [
        (1, 400),
        (100, 400),
        (101, 404),
        (170, 680),
        (500, 2000),
        (501, 2000),
    ] {
        assert_eq!(with((0..32).map(|n| (n, ms))).wait(), wait * MS, "{ms}");
    }
    // Neither the fastest nor the slowest third moves it
    let u = with((0..99).map(|n| (n, [1, 200, 1900][n as usize % 3])));
    assert_eq!(u.wait(), 800 * MS);
}

#[test]
fn until_32_networks_are_known_the_wait_is_the_longest() {
    assert_eq!(with((0..31).map(|n| (n, 10))).wait(), MOST);
    assert_eq!(with((0..32).map(|n| (n, 10))).wait(), LEAST);
    let mut u = with((0..32).map(|n| (n, 10)));
    (0..17).for_each(|n| u.heard(n, 400 * MS, MOST));
    assert_eq!(u.wait(), 1600 * MS);
    u.forget();
    assert_eq!(u.wait(), MOST);
    // Nothing is left of the way out before
    (0..32).for_each(|n| u.heard(n, 10 * MS, LEAST));
    assert_eq!(u.wait(), LEAST);
}

/// A gang connects a thousand times as often as all others.
#[test]
fn a_network_has_one_voice_however_often_it_connects() {
    let mut u = with((0..40).map(|n| (n, 300)));
    for n in 0..40_000 {
        u.heard(1000 + n % 39, MS, LEAST);
    }
    assert_eq!(u.wait(), 1200 * MS);
    // With as many networks as all others together it has the median, and the bound holds
    for n in 0..41 {
        u.heard(1000 + n, MS, LEAST);
    }
    assert_eq!(u.wait(), LEAST);
}

#[test]
fn of_more_than_256_networks_the_latest_count() {
    let mut u = with((0..1000).map(|n| (n, 100)));
    assert_eq!(u.voices.len(), VOICES);
    // 127 of 256 are not half yet
    (0..127).for_each(|n| u.heard(2000 + n, 300 * MS, LEAST));
    assert_eq!(u.wait(), 400 * MS);
    (127..129).for_each(|n| u.heard(2000 + n, 300 * MS, LEAST));
    assert_eq!(u.wait(), 1200 * MS);
}

/// All at once everybody takes 0.8 s, and as ever only 9 attempts in 100 come about. Only those that wait in full can say so.
#[test]
fn a_way_out_that_becomes_slow_is_noticed_soon() {
    let mut rng = sift_net::sim::Rng::new(5);
    for _ in 0..20 {
        let mut u = with((0..256).map(|n| (n, 80)));
        (0..17).for_each(|n| u.heard(n, 80 * MS, MOST));
        assert_eq!(u.wait(), LEAST);
        let mut attempts = 0;
        while u.wait() < MOST {
            attempts += 1;
            // 20 s of a busy crawler
            assert!(attempts < 3400, "too late");
            let wait = u.begin();
            if rng.number() % 100 < 9 && wait >= 800 * MS {
                u.heard(rng.number() as u16, 800 * MS, wait);
            }
        }
        assert!(attempts > 9 * LOOK, "{attempts}");
    }
}

/// In attempts that wait in full a gang can only make the wait longer, and it takes most of the last networks.
#[test]
fn the_fair_voices_make_the_wait_longer_and_never_shorter() {
    let mut u = with((0..256).map(|n| (n, 200)));
    (0..17).for_each(|n| u.heard(n, 200 * MS, MOST));
    // One network, however often, and eight are not enough
    (0..1000).for_each(|n| u.heard(1000 + n % 8, 1900 * MS, MOST));
    assert_eq!(u.wait(), 800 * MS);
    u.heard(1008, 1900 * MS, MOST);
    assert_eq!(u.wait(), MOST);
    (0..17).for_each(|n| u.heard(2000 + n, MS, MOST));
    assert_eq!(u.wait(), 800 * MS);
}
