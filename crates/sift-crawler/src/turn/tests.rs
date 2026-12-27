use super::*;

/// How many of 1,600 questions each gets, when only these have something to ask.
fn shares(who: &[Turn]) -> [usize; 3] {
    let mut turns = Turns::default();
    let mut counts = [0; 3];
    for _ in 0..1600 {
        let order = turns.order();
        let by = *order.iter().find(|t| who.contains(t)).unwrap();
        turns.sent(by);
        counts[by as usize] += 1;
    }
    counts
}

#[test]
fn each_has_its_part_and_nobody_waits_for_the_others() {
    use Turn::{Lookup, Sampler, Walk};
    let [walk, sampler, lookup] = shares(&[Walk, Sampler, Lookup]);
    assert!((375..=400).contains(&walk), "{walk}");
    assert_eq!((sampler, lookup), (1500 - walk, 100));
    assert_eq!(shares(&[Walk, Sampler]), [400, 1200, 0]);
    // The time that the samplers leave is the walk's, which finds more with it
    assert_eq!(shares(&[Walk, Lookup]), [1500, 0, 100]);
    assert_eq!(shares(&[Sampler, Lookup]), [0, 1500, 100]);
    for (n, one) in [Walk, Sampler, Lookup].into_iter().enumerate() {
        assert_eq!(shares(&[one])[n], 1600);
    }
}
