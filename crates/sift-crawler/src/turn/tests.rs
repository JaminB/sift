use super::*;

/// How many of 1,600 questions each gets, when only these have something to ask.
fn shares(need: Need, who: &[Turn]) -> [usize; 3] {
    let mut turns = Turns::default();
    let mut counts = [0; 3];
    for _ in 0..1600 {
        let order = turns.order(need);
        let Some(by) = order.into_iter().find(|t| who.contains(t)) else {
            break;
        };
        turns.sent(by);
        counts[by as usize] += 1;
    }
    counts
}

#[test]
fn each_has_its_part_and_nobody_waits_for_the_others() {
    use Turn::{Lookup, Sampler, Walk};
    let plain = |who: &[Turn]| shares(Need::Plain, who);
    let [walk, sampler, lookup] = plain(&[Walk, Sampler, Lookup]);
    assert!((375..=400).contains(&walk), "{walk}");
    assert_eq!((sampler, lookup), (1500 - walk, 100));
    assert_eq!(plain(&[Walk, Sampler]), [400, 1200, 0]);
    // The time that the samplers leave is the walk's, which finds more with it
    assert_eq!(plain(&[Walk, Lookup]), [1500, 0, 100]);
    assert_eq!(plain(&[Sampler, Lookup]), [0, 1500, 100]);
    for need in [Need::More, Need::Plain] {
        for (n, one) in [Walk, Sampler, Lookup].into_iter().enumerate() {
            assert_eq!(shares(need, &[one])[n], 1600);
        }
    }
}

#[test]
fn the_walk_has_three_of_four_while_few_networks_are_known() {
    use Turn::{Lookup, Sampler, Walk};
    assert_eq!(shares(Need::More, &[Walk, Sampler]), [1200, 400, 0]);
    let [walk, _, lookup] = shares(Need::More, &[Walk, Sampler, Lookup]);
    assert!((1100..=1200).contains(&walk) && lookup == 100, "{walk}");
}

/// Its nodes would be asked for hashes that are dropped.
#[test]
fn the_walk_asks_no_two_in_a_row_while_enough_waits() {
    use Turn::{Lookup, Sampler, Walk};
    assert_eq!(shares(Need::Less, &[Walk]), [0; 3]);
    assert_eq!(shares(Need::Less, &[Walk, Sampler]), [400, 1200, 0]);
    let [walk, _, lookup] = shares(Need::Less, &[Walk, Lookup]);
    assert!(walk <= lookup + 1 && walk + lookup == 1600);
}
