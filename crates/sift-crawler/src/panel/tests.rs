use super::*;
use sift_core::shape::LONGER;
use sift_net::sim::Rng;
use sift_wire::{
    addr::{Contact, Filter},
    id::NodeId,
    krpc::Samples,
};
use std::collections::HashSet;

#[path = "tests/day/tests.rs"]
mod day;

const HOURS: Duration = Duration::from_secs(HOUR);

fn node(n: u32) -> Contact {
    let at = std::net::SocketAddrV4::new((20 << 24 | n).into(), 6881);
    Filter::new(vec![]).allow(at).unwrap()
}

fn hash(n: u64) -> InfoHash {
    InfoHash(Rng::new(n).bytes())
}

fn found(from: u32, hashes: impl IntoIterator<Item = u64>) -> Found {
    Found {
        from: node(from),
        id: NodeId([0; 20]),
        counts: true,
        samples: Samples {
            hashes: hashes.into_iter().map(hash).collect(),
            total: None,
        },
    }
}

/// Follows every hash.
fn panel() -> Panel {
    Panel::with([1; 32], 0, 1000)
}

fn day(p: &Panel) -> Seen {
    p.seen()[2]
}

fn seen(all: u64, once: u64, twice: u64) -> Seen {
    Seen { all, once, twice }
}

/// Gives each of the hashes once, in answers of nodes of many networks.
fn give(p: &mut Panel, hashes: std::ops::Range<u64>, now: Duration) {
    let all: Vec<u64> = hashes.collect();
    for (n, some) in all.chunks(FIRST).enumerate() {
        p.sampled(
            &found((n as u32) << 8 & 0xff_ffff, some.to_vec()),
            now,
            |_| false,
        );
    }
}

fn wide() -> Panel {
    let mut p = panel();
    p.net_hour = u16::MAX;
    p
}

#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!((1 << SHARE, NET_HOUR, FIRST), (64, 32, 20));
    assert_eq!(ROW * ROWS, 416_640);
    let p = Panel::new([1; 32]);
    let table = p.rows.capacity() * size_of::<[Followed; ROW]>();
    let nets = p.nets.capacity() * size_of::<u16>();
    println!("{table} and {nets} bytes");
    assert!(table <= 5_000_000 && nets <= 131_072);
}

#[test]
fn one_hash_in_64_is_followed_and_the_key_says_which() {
    let which = |key| {
        let p = Panel::new([key; 32]);
        let all = (0..64_000).filter(|n| p.place(&hash(*n)).is_some());
        all.collect::<Vec<_>>()
    };
    let (a, b) = (which(1), which(2));
    assert!((900..1100).contains(&a.len()), "{}", a.len());
    let both = a.iter().filter(|n| b.contains(n)).count();
    assert!(both < 40, "{both}");
}

#[test]
fn an_answer_is_one_sighting() {
    let mut p = panel();
    p.sampled(&found(1, [1, 1, 2]), HOURS, |_| false);
    assert_eq!(day(&p), seen(2, 2, 0));
    p.sampled(&found(1 << 8, [1]), HOURS, |_| false);
    assert_eq!(day(&p), seen(2, 1, 1));
    p.sampled(&found(2 << 8, [1]), HOURS, |_| false);
    assert_eq!(day(&p), seen(2, 1, 0));
}

#[test]
fn a_node_that_does_not_count_adds_nothing() {
    let mut p = panel();
    let mut f = found(1, [1]);
    f.counts = false;
    p.sampled(&f, HOURS, |_| false);
    assert_eq!(day(&p), seen(0, 0, 0));
}

#[test]
fn of_an_answer_the_first_twenty_count() {
    let mut p = panel();
    p.sampled(&found(1, 0..20), HOURS, |_| false);
    assert_eq!(day(&p).all, 20);
    p.sampled(&found(1, 100..121), HOURS, |_| false);
    assert_eq!(day(&p).all, 40);
}

/// Else a node could fill the places of a network with answers that say nothing.
#[test]
fn an_answer_that_adds_nothing_takes_no_place() {
    let mut p = panel();
    let mut again = found(1, [1]);
    again.counts = false;
    for _ in 0..100 {
        p.sampled(&found(1, []), HOURS, |_| false);
        p.sampled(&again, HOURS, |_| false);
    }
    assert!(p.nets.iter().all(|n| *n == 0));
    p.sampled(&found(1, [2]), HOURS, |_| false);
    assert_eq!(day(&p).all, 1);
}

#[test]
fn a_network_has_so_many_answers_an_hour() {
    let mut p = panel();
    let answer = |n: u32| found(n << 8, [n.into()]);
    for n in 0..NET_HOUR.into() {
        p.sampled(&answer(n), HOURS, |_| false);
    }
    assert_eq!(day(&p).all, 32);
    p.sampled(&answer(99), HOURS * 2 - Duration::from_millis(1), |_| false);
    assert_eq!(day(&p).all, 32);
    // Another network has its own, and in the next hour there is room again
    p.sampled(&answer(256), HOURS, |_| false);
    assert_eq!(day(&p).all, 33);
    p.sampled(&answer(99), HOURS * 2, |_| false);
    assert_eq!(day(&p).all, 34);
}

#[test]
fn the_day_slides() {
    let mut p = panel();
    p.sampled(&found(1, [1, 2]), Duration::ZERO, |_| false);
    // Something in each hour, or the parts of the day would reach further back
    for hour in 0..7 {
        let more = if hour > 4 { vec![3, 1] } else { vec![3] };
        p.sampled(&found(4, more), hour * HOURS, |_| false);
    }
    assert_eq!(p.seen(), [seen(2, 0, 1), seen(3, 1, 0), seen(3, 1, 0)]);
    p.pass(23 * HOURS);
    assert_eq!(day(&p), seen(3, 1, 0));
    // The first sighting of each is over
    p.pass(24 * HOURS);
    assert_eq!(day(&p), seen(2, 0, 1));
    p.pass(29 * HOURS);
    assert_eq!(day(&p), seen(2, 2, 0));
    p.pass(30 * HOURS);
    assert_eq!(day(&p), seen(0, 0, 0));
    assert!(p.rows.iter().flatten().all(Followed::free));
}

/// Whether the hours are ended one by one or all at once. The last case would not end if it were one by one.
#[test]
fn after_a_day_without_a_call_nothing_is_left() {
    for hours in [23, 24, 25, 26, 1000, 1 << 30] {
        let mut p = wide();
        p.off = 1.0;
        p.sampled(&found(1, 0..20), HOURS, |_| true);
        give(&mut p, 0..200, HOURS);
        (0..200).for_each(|n| p.decided(&hash(n), HOURS));
        let f = p.figures(HOURS * (hours + 1)).unwrap();
        assert_eq!(p.hour, u64::from(hours) + 1);
        let left = hours < 25;
        assert_eq!((f.seen > 0, f.waits.is_some()), (left, left), "{hours}");
        assert_eq!(f.coverage_at_most.is_some(), left);
        assert_eq!(p.rows.iter().flatten().all(Followed::free), hours > 23);
    }
}

#[test]
fn the_unseen_ones_need_no_hash_that_was_seen_twice() {
    assert_eq!(seen(0, 0, 0).unseen(), 0.0);
    // As if three had been, which can be by chance
    let few = seen(10, 10, 0).unseen();
    assert!((few - 0.75 * 100.0 / 6.0).abs() < 1e-9, "{few}");
    // Chao's 500,000, less a quarter, and less what may be chance
    let many = seen(9_000_000, 1_000_000, 1_000_000).unseen();
    assert!((370_000.0..375_000.0).contains(&many), "{many}");
}

#[test]
fn a_part_of_the_day_holds_the_estimate_down() {
    let calm = [seen(80, 30, 30), seen(95, 12, 25), seen(100, 2, 8)];
    let [least, most] = live(&calm);
    assert!(
        least == 100.0 && (100.0..101.0).contains(&most),
        "{least} {most}"
    );
    let full = [
        seen(8000, 2700, 2700),
        seen(9800, 700, 1500),
        seen(12_000, 2100, 30),
    ];
    let [least, most] = live(&full);
    assert_eq!(least, 12_000.0);
    assert!(most > 40_000.0, "{most}");
}

#[test]
fn when_there_is_no_room_half_as_many_are_followed() {
    // 20 rows are 640 places
    let mut p = Panel::with([1; 32], 0, 20);
    p.net_hour = u16::MAX;
    p.waits[3] = [80; 15];
    give(&mut p, 0..500, HOURS);
    assert_eq!((p.share, day(&p).all), (0, 500));
    give(&mut p, 500..10_000, HOURS);
    assert!(p.share >= 4, "{}", p.share);
    let all = day(&p).all << p.share;
    assert!((8500..11_500).contains(&all), "{all}");
    assert_eq!(p.waits[3], [80 >> p.share; 15]);
    // Those that are left are the ones that would be followed now
    let old = (0..10_000)
        .filter_map(|n| p.place(&hash(n)))
        .collect::<Vec<_>>();
    assert_eq!(old.len() as u64, day(&p).all);
}

/// Also not the one for which there was no room.
#[test]
fn nobody_is_in_the_table_who_is_not_followed() {
    for first in 0..12 {
        let mut p = Panel::with([1; 32], 0, 1);
        p.net_hour = u16::MAX;
        for n in 0..200 {
            p.sampled(&found(1, [first * 1000 + n]), HOURS, |_| false);
            let share = p.share;
            let mut all = p.rows.iter().flatten().filter(|f| !f.free());
            assert!(all.all(|f| follows(f.tag, share)));
        }
        assert!(p.share > 0);
    }
}

/// With one row for each, the first would be full long before the table is.
#[test]
fn a_hash_has_two_rows() {
    let p = Panel::new([1; 32]);
    let places: Vec<_> = (0..64_000).filter_map(|n| p.place(&hash(n))).collect();
    let same = places.iter().filter(|p| p.rows[0] == p.rows[1]).count();
    assert!(places.len() > 900 && same < 5, "{same}");
}

/// 20 million live hashes, and more: SPEC 13.
#[test]
fn there_is_room_for_twenty_million() {
    let mut p = Panel::new([1; 32]);
    let mut rng = Rng::new(1);
    let mut held = 0;
    while p.share == SHARE {
        p.sighting(day::place(&mut rng, ROWS), false, HOURS);
        held += 1;
    }
    println!("full with {held} of {} places", ROW * ROWS);
    assert!(held > 375_000, "{held}");
}

/// With `decided` of 1,000 hashes decided a minute after they were sampled. All are sampled again in every hour.
fn after_a_day(decided: u64, off: f64) -> Figures {
    let mut p = wide();
    p.off = off;
    give(&mut p, 0..1000, Duration::ZERO);
    for n in 0..decided {
        p.decided(&hash(n), Duration::from_secs(60));
    }
    for hour in 1..25 {
        give(&mut p, 0..1000, hour * HOURS);
        assert_eq!(p.figures.unwrap().decided, None);
    }
    p.figures(25 * HOURS).unwrap()
}

#[test]
fn a_share_is_told_after_a_day_and_not_of_a_few() {
    for (off, first) in [(1.25, 50), (1.0, 63), (0.8, 79)] {
        assert_eq!(after_a_day(first - 1, off).decided, None);
        assert!(after_a_day(first, off).decided.is_some(), "{off}");
    }
}

#[test]
fn the_times_are_not_told_of_a_few() {
    for (off, first) in [(1.25, 50), (1.0, 63), (0.8, 79)] {
        for (decided, told) in [(first - 1, None), (first, Some([60, 60]))] {
            let mut p = wide();
            p.off = off;
            give(&mut p, 0..200, Duration::ZERO);
            (0..decided).for_each(|n| p.decided(&hash(n), Duration::from_secs(60)));
            assert_eq!(p.figures(HOURS).unwrap().waits, told, "{off}");
        }
    }
}

#[test]
fn a_share_is_told_in_steps() {
    let told = [63, 70, 72, 140, 141, 310, 320, 700, 710, 1000];
    let told = told.map(|n| after_a_day(n, 1.0).decided.unwrap());
    let steps = [50, 50, 100, 100, 100, 200, 500, 500, 1000, 1000];
    assert_eq!(told, steps.map(Share::About));
}

/// Whoever compares it with the number of stored torrents learns no more than that the truth is between half of it and twice.
#[test]
fn a_share_is_off_by_what_nobody_is_told() {
    let mut offs = HashSet::new();
    for key in 0..50 {
        let p = Panel::with([key; 32], 0, 1);
        assert!((0.8..=1.25).contains(&p.off));
        offs.insert((p.off * 1e6) as u32);
        let many = (79..=10_000).step_by(7).map(|decided| (10_000, decided));
        let few = (79..=2000).step_by(7).map(|decided| (400_000, decided));
        for (all, decided) in many.chain(few) {
            let truth = f64::from(decided) * 1000.0 / f64::from(all);
            match p.rough(Old { all, decided }).unwrap() {
                Share::LessThan2 => assert!(truth < 2.0, "{truth}"),
                Share::About(told) => {
                    let told = f64::from(told);
                    assert!(
                        (told / 2.0..=told * 2.0).contains(&truth),
                        "{told} for {truth}"
                    );
                }
            }
        }
    }
    assert_eq!(offs.len(), 50);
}

/// 63 of 312,500 are 0.2 of a thousand, which is not between half of 1 and twice 1.
#[test]
fn of_a_very_small_share_only_that_is_told() {
    let mut p = panel();
    p.off = 1.0;
    let told = |decided| {
        p.rough(Old {
            all: 312_500,
            decided,
        })
        .unwrap()
    };
    assert_eq!(told(63), Share::LessThan2);
    assert_eq!(told(441), Share::LessThan2);
    assert_eq!(told(443), Share::About(2));
}

/// Else the exact share would be known in the hour in which the step changes.
#[test]
fn the_steps_change_elsewhere_in_each_run() {
    let told = |off, decided| {
        let mut p = panel();
        p.off = off;
        p.rough(Old {
            all: 10_000,
            decided,
        })
        .unwrap()
    };
    let steps = |all: [u32; 3]| all.map(Share::About);
    assert_eq!(
        [0.8, 1.0, 1.25].map(|off| told(off, 1500)),
        steps([100, 200, 200])
    );
    assert_eq!(
        [0.8, 1.0, 1.25].map(|off| told(off, 1200)),
        steps([100, 100, 200])
    );
}

/// Not only those that came a day ago: from the third day on these are the few that hardly anybody holds, and the share would
/// jump with them.
#[test]
fn the_share_is_of_all_that_are_known_for_a_day_and_still_there() {
    let mut p = wide();
    p.off = 1.0;
    give(&mut p, 0..1000, Duration::ZERO);
    (0..500).for_each(|n| p.decided(&hash(n), HOURS / 2));
    for hour in 1..100 {
        // Some come that nobody decides, and are there for one hour
        let new = 1000 + u64::from(hour) * 40;
        give(&mut p, new..new + 40, hour * HOURS);
        give(&mut p, 0..1000, hour * HOURS);
        let old = p.old();
        let known = if hour < 24 { 0 } else { 1000 };
        // At the end of an hour, those of the hour a day before have had their day
        assert_eq!(
            old,
            Old {
                all: known,
                decided: known / 2
            },
            "{hour}"
        );
    }
    assert_eq!(
        p.figures(100 * HOURS).unwrap().decided,
        Some(Share::About(500))
    );
}

#[test]
fn a_hash_is_counted_when_its_day_is_full() {
    let mut p = panel();
    let last = HOURS - Duration::from_secs(1);
    p.sampled(&found(1, [1, 3]), last, |_| false);
    p.sampled(&found(1 << 8, [2]), HOURS, |_| false);
    p.sampled(&found(1, [1, 2]), 12 * HOURS, |_| false);
    p.pass(23 * HOURS);
    assert_eq!(p.old().all, 0);
    // The third was not met for a day, so it is forgotten and would be new
    p.sampled(&found(1, [3]), 24 * HOURS, |_| false);
    assert_eq!(p.old().all, 1);
    p.pass(25 * HOURS);
    assert_eq!(p.old().all, 2);
}

/// As the other hash of a hybrid, or by a report: nobody says when, but the next sighting shows it.
#[test]
fn a_sighting_can_show_that_a_hash_was_decided() {
    let mut p = wide();
    p.off = 1.0;
    give(&mut p, 0..1000, Duration::ZERO);
    for n in 0..1000 {
        p.sampled(&found(1 << 8, [n]), 2 * HOURS, |_| n < 200);
    }
    let f = p.figures(25 * HOURS).unwrap();
    assert_eq!((f.decided, f.waits), (Some(Share::About(200)), None));
}

#[test]
fn the_waits_are_told_in_steps() {
    let waits = |slow: u64, last: u64| {
        let mut p = wide();
        give(&mut p, 0..1000, Duration::ZERO);
        for n in 0..1000 {
            let took = match n {
                n if n < 500 => 100,
                n if n < 1000 - slow => 1800,
                _ => last,
            };
            p.decided(&hash(n), Duration::from_secs(took));
        }
        p.figures(HOURS).unwrap().waits
    };
    assert_eq!(waits(50, 3599), Some([120, 1800]));
    assert_eq!(waits(51, 3599), Some([120, 3600]));
}

#[test]
fn a_very_long_wait_is_told_as_such() {
    let mut p = wide();
    give(&mut p, 0..200, Duration::ZERO);
    for day in 1..9 {
        give(&mut p, 0..200, day * 23 * HOURS);
    }
    (0..200).for_each(|n| p.decided(&hash(n), 8 * 23 * HOURS));
    assert_eq!(
        p.figures(185 * HOURS).unwrap().waits,
        Some([LONGER, LONGER])
    );
}

/// The first decision is the one that counts: a report can come long after it.
#[test]
fn a_hash_is_decided_once() {
    let mut p = wide();
    give(&mut p, 0..200, Duration::ZERO);
    for took in [60, 3000] {
        (0..200).for_each(|n| p.decided(&hash(n), Duration::from_secs(took)));
    }
    assert_eq!(p.waits[0].iter().sum::<u32>(), 200);
    assert_eq!(p.figures(HOURS).unwrap().waits, Some([60, 60]));
}

#[test]
fn the_times_are_those_of_the_last_day() {
    let mut p = wide();
    give(&mut p, 0..200, Duration::ZERO);
    (0..200).for_each(|n| p.decided(&hash(n), Duration::from_secs(60)));
    for hour in 1..=25 {
        give(&mut p, 0..200, hour * HOURS);
        let told = p.figures.unwrap().waits;
        assert_eq!(told.is_some(), hour <= 24, "{hour}");
    }
}

/// What was decided before the run took no time that anybody knows.
#[test]
fn what_was_decided_before_counts_without_a_time() {
    let mut p = wide();
    for hour in [0, 20] {
        for n in 0..1000 {
            p.sampled(&found((n as u32) << 8, [n]), hour * HOURS, |_| true);
        }
    }
    (0..1000).for_each(|n| p.decided(&hash(n), 20 * HOURS));
    let f = p.figures(25 * HOURS).unwrap();
    assert_eq!((f.decided, f.waits), (Some(Share::About(1000)), None));
}

/// `live_at_least` is too low, so the share that was seen can only be lower than what is told.
#[test]
fn the_coverage_is_the_most_it_can_be() {
    let mut p = wide();
    give(&mut p, 0..5000, HOURS);
    give(&mut p, 4000..5000, HOURS);
    let f = p.figures(2 * HOURS).unwrap();
    let [least, most] = f.live_at_least;
    assert!(least <= most && f.seen == 5000 && most >= 10_000);
    let share = f.coverage_at_most.unwrap();
    assert!((f.seen * 100 / most).abs_diff(share.into()) <= 2, "{share}");
    assert!(share < 50);
}

/// An outage is no sign of invented hashes: the lower number comes from the hours before it.
#[test]
fn hours_without_a_sighting_are_no_part_of_the_day() {
    let crawl = |outage: u32| {
        let mut p = wide();
        let mut rng = Rng::new(1);
        for hour in 0..14 {
            for from in 0..35 {
                let some: Vec<_> = (0..20).map(|_| rng.below(10_000)).collect();
                p.sampled(&found(from << 8, some), hour * HOURS, |_| false);
            }
        }
        p.figures((14 + outage) * HOURS).unwrap()
    };
    let before = crawl(0);
    let [least, most] = before.live_at_least;
    assert!(before.seen < least && least < most, "{before:?}");
    // Of the higher one, or it would be more than the most
    let coverage = u64::from(before.coverage_at_most.unwrap());
    assert!(coverage.abs_diff(before.seen * 100 / most) <= 1);
    assert!(coverage + 2 < before.seen * 100 / least, "{before:?}");
    for outage in 1..=10 {
        let hours = before.hours + outage as u8;
        assert_eq!(crawl(outage), Figures { hours, ..before });
    }
}

/// A figure read before and after one torrent.
#[test]
fn nothing_changes_within_an_hour() {
    let mut p = wide();
    assert_eq!(p.figures(HOURS / 2), None);
    give(&mut p, 0..5000, HOURS / 2);
    assert_eq!(p.figures(HOURS / 2), None);
    let first = p.figures(HOURS).unwrap();
    assert_eq!((first.hours, first.seen, first.once), (1, 5000, 5000));
    give(&mut p, 5000..9000, HOURS);
    p.decided(&hash(1), HOURS);
    assert_eq!(p.figures(HOURS * 2 - Duration::from_millis(1)), Some(first));
    assert_eq!(p.figures(HOURS * 2).unwrap().seen, 9000);
}

#[test]
fn nothing_is_shown_of_the_panel() {
    assert_eq!(format!("{:?}", Panel::new([1; 32])), "Panel");
}

#[test]
fn numbers_are_told_in_two_digits() {
    let told = [0, 7, 99, 100, 109, 1999, 20_480_000].map(two_digits);
    assert_eq!(told, [0, 7, 99, 100, 100, 1900, 20_000_000]);
}
