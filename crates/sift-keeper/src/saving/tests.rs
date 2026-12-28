use super::*;

fn at(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[test]
fn a_minute_of_failing_is_too_long_and_less_is_not() {
    let mut failing = Failing::default();
    assert_eq!(failing.after(true, at(5)), None);
    assert_eq!(failing.after(false, at(10)), Some(Turn::Began));
    assert_eq!(failing.after(false, at(15)), None);
    assert_eq!(failing.after(false, at(69)), None);
    assert_eq!(failing.after(false, at(70)), Some(Turn::TooLong));
    assert_eq!(failing.after(false, at(75)), Some(Turn::TooLong));
    assert_eq!(failing.after(true, at(80)), Some(Turn::Over));
    // Each time gets its own minute
    assert_eq!(failing.after(true, at(85)), None);
    assert_eq!(failing.after(false, at(90)), Some(Turn::Began));
    assert_eq!(failing.after(false, at(149)), None);
}

#[test]
fn the_next_try_comes_sooner_after_a_failure() {
    let together = at(10);
    for (failed, since, due_now) in [
        (false, 9, false),
        (false, 10, true),
        (true, 4, false),
        (true, 5, true),
    ] {
        assert_eq!(
            due(failed, at(since), together),
            due_now,
            "{failed} {since}"
        );
    }
    assert!(due(false, at(0), at(0)));
}
