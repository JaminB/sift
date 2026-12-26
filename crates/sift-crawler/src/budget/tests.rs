use super::*;
use sift_net::sim::Rng;
use std::panic::catch_unwind;

const MIB: u64 = 1 << 20;

fn budgets(b: [u64; 5]) -> Option<Budgets> {
    Budgets::new(&Budget {
        queries: b[0] as u32,
        connections: b[1] as u32,
        metadata_bytes: b[2],
        lookups: b[3] as u32,
        info_dict_bytes: b[4],
    })
}

#[test]
fn a_budget_over_its_hard_maximum_is_refused() {
    let new = |b| budgets(b).is_some();
    let most = [400, 512, 256 * MIB, 16, 16 * MIB];
    let least = [1, 1, 1, 0, 1];
    assert!(new(most));
    assert!(new(least));
    for n in 0..5 {
        let mut b = most;
        b[n] += 1;
        assert!(!new(b), "{n}");
        b[n] = u32::MAX.into();
        assert!(!new(b), "{n}");
        // No lookups at all is a choice; none of the others would crawl
        let mut b = least;
        b[n] = 0;
        assert_eq!(new(b), n == 3, "{n}");
    }
    assert!(new([200, 128, 4 * MIB, 8, 4 * MIB]));
    assert!(!new([200, 128, 4 * MIB - 1, 8, 4 * MIB]));
    let d = Budgets::default();
    let same = budgets([200, 128, 64 * MIB, 8, 4 * MIB]);
    assert_eq!(same, Some(d));
    let all = (d.queries(), d.connections(), d.info_dict_bytes());
    assert_eq!(all, (200, 128, 4 * MIB));
}

#[test]
fn a_lookup_has_so_many_questions() {
    for most in [0, 1, 8, 16] {
        let mut lookup = budgets([1, 1, 1, most, 1]).unwrap().lookup();
        for _ in 0..most {
            assert!(lookup.take());
        }
        assert!(!lookup.take());
        assert!(!lookup.take());
    }
}

fn room(all: u64, one: u64) -> Metadata {
    Metadata::new(&budgets([1, 1, all, 1, one]).unwrap())
}

#[test]
fn what_is_promised_counts_until_it_is_dropped() {
    let m = room(1000, 600);
    assert!(matches!(m.hold(601), Err(NoRoom::Ever)));
    assert!(matches!(m.hold(u64::MAX), Err(NoRoom::Ever)));
    let a = m.hold(600).unwrap();
    assert!(matches!(m.hold(401), Err(NoRoom::Now)));
    let b = m.clone().hold(400).unwrap();
    assert!(matches!(m.hold(1), Err(NoRoom::Now)));
    assert_eq!(m.used(), 1000);
    drop(a);
    assert_eq!(m.used(), 400);
    // Also when the task that has it panics
    let gone = catch_unwind(move || {
        let _b = b;
        panic!("on purpose");
    });
    assert!(gone.is_err());
    assert_eq!(m.used(), 0);
}

#[test]
fn large_promises_leave_half_for_the_others() {
    let m = Metadata::new(&Budgets::default());
    let mut large: Vec<_> = (0..16).map_while(|_| m.hold(4 * MIB).ok()).collect();
    assert_eq!(large.len(), 8);
    assert!(m.hold(LARGE + 1).is_err());
    let small: Vec<_> = (0..200).map_while(|_| m.hold(LARGE).ok()).collect();
    assert_eq!(small.len(), 64);
    large.pop();
    assert!(m.hold(4 * MIB).is_ok());
    drop((large, small));
    // A budget with room for one dict has room for one large dict
    let m = room(4 * MIB, 4 * MIB);
    let one = m.hold(4 * MIB).unwrap();
    assert!(m.hold(1).is_err());
    drop(one);
    assert!(m.hold(4 * MIB).is_ok());
}

#[test]
fn the_sums_are_right_after_anything() {
    let mut rng = Rng::new(3);
    let (most, one) = (20 * MIB, 4 * MIB);
    let m = room(most, one);
    let mut held: Vec<(u64, Held)> = Vec::new();
    for _ in 0..20_000 {
        if rng.below(2) == 0 && !held.is_empty() {
            drop(held.swap_remove(rng.below(held.len() as u64) as usize));
        } else {
            let most_now = [LARGE, one + 10][rng.below(2) as usize];
            let bytes = rng.below(most_now + 1);
            let sum = held.iter().map(|h| h.0).sum::<u64>();
            let large = held.iter().map(|h| h.0).filter(|b| *b > LARGE).sum::<u64>();
            let fits =
                sum + bytes <= most && (bytes <= LARGE || large == 0 || large + bytes <= most / 2);
            match m.hold(bytes) {
                Ok(h) => {
                    assert!(fits && bytes <= one);
                    held.push((bytes, h));
                }
                Err(NoRoom::Ever) => assert!(bytes > one),
                Err(NoRoom::Now) => assert!(!fits && bytes <= one),
            }
        }
        assert_eq!(m.used(), held.iter().map(|h| h.0).sum::<u64>());
    }
}
