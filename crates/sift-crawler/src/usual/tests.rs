use super::*;

const MS: Duration = Duration::from_millis(1);

fn with(voices: impl IntoIterator<Item = (u16, u32)>) -> Usual {
    let mut u = Usual::default();
    for (net, ms) in voices {
        u.heard(net, ms * MS);
    }
    u
}

/// If one of these has to change, SPEC 8.3 and 13 change with it.
#[test]
fn the_numbers_are_those_of_the_spec() {
    assert_eq!((LEAST, MOST, TIMES), (400 * MS, 2000 * MS, 4));
    assert_eq!((VOICES, ENOUGH, LOOK), (256, 32, 16));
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
    u.forget();
    assert_eq!(u.wait(), MOST);
}

/// A gang connects a thousand times as often as all others.
#[test]
fn a_network_has_one_voice_however_often_it_connects() {
    let mut u = with((0..40).map(|n| (n, 300)));
    for n in 0..40_000 {
        u.heard(1000 + n % 39, MS);
    }
    assert_eq!(u.wait(), 1200 * MS);
    // With as many networks as all others together it has the median, and the bound holds
    for n in 0..41 {
        u.heard(1000 + n, MS);
    }
    assert_eq!(u.wait(), LEAST);
}

#[test]
fn of_more_than_256_networks_the_latest_count() {
    let mut u = with((0..1000).map(|n| (n, 100)));
    assert_eq!(u.voices.len(), VOICES);
    // 127 of 256 are not half yet
    (0..127).for_each(|n| u.heard(2000 + n, 300 * MS));
    assert_eq!(u.wait(), 400 * MS);
    (127..129).for_each(|n| u.heard(2000 + n, 300 * MS));
    assert_eq!(u.wait(), 1200 * MS);
}

/// All at once everybody takes a second. Only those who are waited for in full can say so.
#[test]
fn a_way_out_that_becomes_slow_is_noticed() {
    let mut u = with((0..256).map(|n| (n, 50)));
    let mut attempts = 0u32;
    while u.wait() < MOST {
        attempts += 1;
        assert!(attempts < 5000, "it never ends");
        if u.begin() >= 1000 * MS {
            u.heard((attempts / LOOK) as u16 % 256, 1000 * MS);
        }
    }
    assert!(attempts > 1000, "{attempts}");
}
