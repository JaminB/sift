use super::*;
use crate::past::{End, Past, Stored};
use sift_core::mark::Mark;
use sift_net::sim::Rng;
use sift_store::deny::{Set, View};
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
    p.sampled(&found(2, [1]), 5 * HOURS, |_| false);
    p.sampled(&found(3, [1]), 6 * HOURS, |_| false);
    assert_eq!(p.seen(), [seen(1, 0, 1), seen(2, 1, 0), seen(2, 1, 0)]);
    p.pass(23 * HOURS);
    assert_eq!(day(&p), seen(2, 1, 0));
    // The first sighting of each is over
    p.pass(24 * HOURS);
    assert_eq!(day(&p), seen(1, 0, 1));
    p.pass(29 * HOURS);
    assert_eq!(day(&p), seen(1, 1, 0));
    p.pass(30 * HOURS);
    assert_eq!(day(&p), seen(0, 0, 0));
    p.pass(32 * HOURS);
    assert!(p.rows.iter().flatten().all(Followed::free));
}

#[test]
fn a_long_pause_leaves_nothing_and_takes_no_time() {
    let mut p = panel();
    p.sampled(&found(1, [1]), Duration::ZERO, |_| false);
    p.pass(Duration::from_secs(u32::MAX.into()));
    assert!(p.rows.iter().flatten().all(Followed::free));
    assert_eq!(p.figures(p.hour as u32 * HOURS).unwrap().seen, 0);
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
    p.cohorts[3] = Cohort {
        all: 101,
        decided: 50,
        waits: [8; 14],
    };
    give(&mut p, 0..500, HOURS);
    assert_eq!((p.share, day(&p).all), (0, 500));
    give(&mut p, 500..10_000, HOURS);
    assert!(p.share >= 4, "{}", p.share);
    let all = day(&p).all << p.share;
    assert!((8500..11_500).contains(&all), "{all}");
    let c = p.cohorts[3];
    assert_eq!(
        (c.all, c.decided, c.waits[0]),
        (101 >> p.share, 50 >> p.share, 8 >> p.share)
    );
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

/// With `decided` of 1,000 hashes decided, a minute after they were sampled.
fn after_a_day(decided: u64, off: f64) -> Figures {
    let mut p = wide();
    p.off = off;
    give(&mut p, 0..1000, Duration::ZERO);
    for n in 0..decided {
        p.decided(&hash(n), Duration::from_secs(60));
    }
    assert_eq!(
        p.figures(25 * HOURS - Duration::from_secs(1))
            .unwrap()
            .decided,
        None
    );
    p.figures(25 * HOURS).unwrap()
}

#[test]
fn a_share_is_told_after_a_day_and_not_of_a_few() {
    for (off, first) in [(1.25, 50), (1.0, 63), (0.8, 79)] {
        let few = after_a_day(first - 1, off);
        assert_eq!((few.decided, few.waits), (None, None));
        let enough = after_a_day(first, off);
        assert!(enough.decided.is_some(), "{off}");
        assert_eq!(enough.waits, Some([60, 60]));
    }
}

#[test]
fn a_share_is_told_in_steps() {
    let told = [63, 70, 72, 140, 141, 310, 320, 700, 710, 1000];
    let told = told.map(|n| after_a_day(n, 1.0).decided.unwrap());
    assert_eq!(told, [50, 50, 100, 100, 100, 200, 500, 500, 1000, 1000]);
}

/// Whoever compares it with the number of stored torrents learns no more than that the truth is between half of it and twice.
#[test]
fn a_share_is_off_by_what_nobody_is_told() {
    let mut offs = HashSet::new();
    for key in 0..50 {
        let mut p = Panel::with([key; 32], 0, 1);
        assert!((0.8..=1.25).contains(&p.off));
        offs.insert((p.off * 1e6) as u32);
        for decided in (79..=10_000).step_by(7) {
            p.cohorts[0] = Cohort {
                all: 10_000,
                decided,
                waits: [0; 14],
            };
            let told = f64::from(p.rough(&p.cohorts[0]).unwrap());
            let truth = f64::from(decided) / 10.0;
            assert!(
                (told / 2.0..=told * 2.0).contains(&truth),
                "{told} for {truth}"
            );
        }
    }
    assert_eq!(offs.len(), 50);
}

/// Else the exact share would be known in the hour in which the step changes.
#[test]
fn the_steps_change_elsewhere_in_each_run() {
    let told = |off, decided| {
        let mut p = panel();
        p.off = off;
        p.rough(&Cohort {
            all: 10_000,
            decided,
            waits: [0; 14],
        })
        .unwrap()
    };
    assert_eq!([0.8, 1.0, 1.25].map(|off| told(off, 1500)), [100, 200, 200]);
    assert_eq!([0.8, 1.0, 1.25].map(|off| told(off, 1200)), [100, 100, 200]);
}

/// As the other hash of a hybrid, or by a report: nobody says when, but the next sighting shows it.
#[test]
fn a_sighting_can_show_that_a_hash_was_decided() {
    let mut p = wide();
    give(&mut p, 0..1000, Duration::ZERO);
    for n in 0..1000 {
        p.sampled(&found(1 << 8, [n]), Duration::from_secs(60), |_| n < 200);
    }
    p.off = 1.0;
    let f = p.figures(25 * HOURS).unwrap();
    assert_eq!((f.decided, f.waits), (Some(200), None));
}

#[test]
fn the_waits_are_told_in_steps() {
    let mut p = wide();
    give(&mut p, 0..1000, Duration::ZERO);
    for n in 0..1000 {
        let took = if n < 500 {
            100
        } else if n < 950 {
            1800
        } else {
            80_000
        };
        p.decided(&hash(n), Duration::from_secs(took));
    }
    assert_eq!(p.figures(25 * HOURS).unwrap().waits, Some([120, 1800]));
}

/// The first decision is the one that counts, and a hash that was decided before the run took no time.
#[test]
fn what_was_decided_before_counts_without_a_time() {
    let mut p = wide();
    let all: Vec<u64> = (0..1000).collect();
    for (n, some) in all.chunks(FIRST).enumerate() {
        p.sampled(
            &found((n as u32) << 8, some.to_vec()),
            Duration::ZERO,
            |_| true,
        );
    }
    p.decided(&hash(1), HOURS);
    let f = p.figures(25 * HOURS).unwrap();
    assert_eq!((f.decided, f.waits), (Some(1000), None));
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

#[derive(Default)]
struct Shelf(HashSet<InfoHash>);

impl Stored for Shelf {
    fn holds(&self, hash: &InfoHash) -> bool {
        self.0.contains(hash)
    }

    fn add(&mut self, hash: &InfoHash) {
        self.0.insert(*hash);
    }
}

/// Rule 3 of CLAUDE.md, SPEC 8.5: the same crawl, once with everything kept and once with everything refused, before and in this run.
#[test]
fn kept_and_refused_look_the_same() {
    let key = InstallKey::new([7; 32]);
    let run = |refused: bool| {
        let bytes: Vec<u8> = Set::new(0).pieces(&key).iter().flatten().copied().collect();
        let denied = View::read(&bytes[..], &key).unwrap();
        let mut past = Past::new(&key, Shelf::default(), denied);
        let end = |h: &InfoHash| match refused {
            true => End::Refused([Mark::of(&key, h); 2]),
            false => End::Kept,
        };
        (0..300).for_each(|n| past.ended(&hash(n), end(&hash(n)), false, Duration::ZERO));
        let mut p = wide();
        let mut told = vec![];
        for hour in 0..50 {
            let now = hour * HOURS;
            let some: Vec<u64> = (0..100).map(|n| n * 7 + u64::from(hour) * 31).collect();
            for (n, some) in some.chunks(FIRST).enumerate() {
                p.sampled(&found((n as u32) << 8, some.to_vec()), now, |h| {
                    past.decided(h)
                });
            }
            for n in some.iter().filter(|n| *n % 3 == 0) {
                past.ended(&hash(*n), end(&hash(*n)), false, now);
                p.decided(&hash(*n), now + Duration::from_secs(9));
            }
            told.push(p.figures(now));
        }
        told
    };
    let kept = run(false);
    assert_eq!(kept, run(true));
    assert!(
        kept.iter()
            .flatten()
            .any(|f| f.decided.is_some() && f.waits.is_some())
    );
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
