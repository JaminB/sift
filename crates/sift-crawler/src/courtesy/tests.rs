use super::*;
use sift_net::sim::Rng;
use sift_wire::addr::Filter;
use std::{net::SocketAddrV4, time::Instant};

const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);
/// The largest random number: the longest pause.
const LONG: u32 = u32::MAX;

fn at(s: &str) -> Contact {
    let a: SocketAddrV4 = s.parse().unwrap();
    Filter::new(vec![]).allow(a).unwrap()
}

fn nodes() -> Nodes {
    Nodes::new(&InstallKey::new([7; 32]))
}

/// If one of these has to change, SPEC 8.4 changes with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!(NODE_GAP, 2 * SEC);
    assert_eq!(NET_GAP, 500 * MS);
    assert_eq!(MIN_INTERVAL, 60 * SEC);
    assert_eq!(MAX_INTERVAL, 6 * 3600 * SEC);
    assert_eq!(SILENCE, 3600 * SEC);
    assert_eq!(SLOTS, 4);
    assert_eq!(INTERVALS, 1_835_008);
}

#[test]
fn one_question_to_an_address_every_two_seconds_whatever_the_port() {
    let mut n = nodes();
    let (a, port, near, far) = (
        at("80.1.1.1:1000"),
        at("80.1.1.1:2001"),
        at("80.1.1.2:1000"),
        at("80.1.2.1:1000"),
    );
    assert_eq!(n.wait(a, false, false, SEC), None);
    n.asked(a, false, false, SEC, 0);
    for c in [a, port] {
        assert_eq!(n.wait(c, false, false, SEC), Some(3 * SEC));
        assert_eq!(n.wait(c, true, false, 3 * SEC - MS), Some(3 * SEC));
        assert_eq!(n.wait(c, true, false, 3 * SEC), None);
        assert_eq!(n.wait(c, true, false, 3 * SEC + MS), None);
    }
    // Its network rests for half a second
    assert_eq!(n.wait(near, false, false, 1499 * MS), Some(1500 * MS));
    assert_eq!(n.wait(near, false, false, 1500 * MS), None);
    assert_eq!(n.wait(far, false, false, SEC), None);
    // At random up to half as long again
    n.asked(a, false, false, 4 * SEC, LONG);
    assert_eq!(n.wait(a, false, false, 4 * SEC), Some(7 * SEC));
    assert_eq!(n.wait(near, false, false, 4 * SEC), Some(4800 * MS));
}

#[test]
fn an_interval_is_kept_within_its_bounds() {
    for (said, wait) in [
        (0, 60),
        (59, 60),
        (60, 60),
        (61, 61),
        (21_599, 21_599),
        (21_600, 21_600),
        (21_601, 21_600),
        (u32::MAX, 21_600),
    ] {
        let mut n = nodes();
        let a = at("80.1.1.1:1000");
        n.asked(a, true, false, SEC, LONG);
        n.sampled(a, said, 10 * SEC, 0);
        let until = 10 * SEC + SEC * wait;
        assert_eq!(n.wait(a, true, false, until - MS), Some(until), "{said}");
        assert_eq!(n.wait(a, true, false, until), None, "{said}");
        // Other questions need not wait for it
        assert_eq!(n.wait(a, false, false, 10 * SEC), None);
        n.sampled(a, said, 10 * SEC, LONG);
        let longer = n.wait(a, true, false, 10 * SEC).unwrap();
        assert!(longer > until && longer <= until + SEC * wait / 16 + 100 * MS);
    }
}

#[test]
fn an_address_has_four_places_for_samples() {
    let mut n = nodes();
    let mut now = Duration::ZERO;
    let mut asked = 0;
    for port in 1..=65_535 {
        let c = at(&format!("80.1.1.1:{port}"));
        if n.wait(c, true, false, now).is_none() {
            n.asked(c, true, false, now, 0);
            asked += 1;
        }
        now += 3 * SEC / 100;
    }
    assert_eq!(asked, 4);
    assert_eq!(n.sampled.len(), 4);
}

#[test]
fn sybils_in_one_network_get_two_questions_a_second() {
    let mut n = nodes();
    let mut now = Duration::ZERO;
    let mut asked = 0;
    while now < 600 * SEC {
        for host in 1..=250 {
            let c = at(&format!("185.77.0.{host}:6881"));
            if n.wait(c, false, false, now).is_none() {
                n.asked(c, false, false, now, 0);
                asked += 1;
            }
        }
        now += 10 * MS;
    }
    assert_eq!(asked, 1200);
}

#[test]
fn a_full_table_refuses_and_forgets_nobody() {
    let mut t = Table::<_>::new(3);
    for k in 0..3 {
        assert_eq!(t.wait(&k, 100 * SEC), None);
        t.keep(k, (200 + u64::from(k)) as u32 * SEC, ());
    }
    // Who is in is known, whoever else comes
    for k in 3..1000 {
        assert_eq!(t.wait(&k, 100 * SEC), Some(110 * SEC));
    }
    for k in 0..3 {
        assert_eq!(t.wait(&k, 199 * SEC), Some((200 + k) * SEC));
    }
    // One of the three is over, but it was cleared a moment ago
    assert_eq!(t.wait(&9, 195 * SEC), Some(205 * SEC));
    assert_eq!(t.wait(&9, 201 * SEC), Some(205 * SEC));
    assert_eq!(t.wait(&9, 205 * SEC), None);
    assert_eq!(t.len(), 0);
}

#[test]
fn times_are_rounded_up_and_have_an_end() {
    let mut t = Table::<_>::new(3);
    t.keep(1, 1001 * MS, ());
    assert_eq!(t.wait(&1, 1099 * MS), Some(1100 * MS));
    assert_eq!(t.wait(&1, 1100 * MS), None);
    t.keep(1, Duration::MAX, ());
    assert!(t.wait(&1, 365 * 86_400 * SEC).is_some());
    let mut n = nodes();
    n.asked(at("80.1.1.1:1"), true, false, Duration::MAX, LONG);
    assert_eq!(share(Duration::MAX, LONG), Duration::from_nanos(u64::MAX));
    assert_eq!(share(SEC, 0), Duration::ZERO);
    assert_eq!(share(SEC, 1 << 31), SEC / 2);
}

/// Silence is worth an hour from a port that never answered, and the whole interval from one that did.
#[test]
fn silence_lasts_an_hour_or_the_longest_interval() {
    let a = at("80.1.1.1:1000");
    for (known, wait) in [(false, 3600), (true, 21_600)] {
        let mut n = nodes();
        n.asked(a, true, known, SEC, 0);
        let until = SEC * (wait + 1);
        assert_eq!(n.wait(a, true, known, until - MS), Some(until));
        assert_eq!(n.wait(a, true, known, until), None);
        n.asked(a, true, known, until, LONG);
        let longer = n.wait(a, true, known, until).unwrap() - until;
        assert!(longer > SEC * wait && longer <= SEC * wait / 16 * 17 + 100 * MS);
    }
}

/// Four packets to made-up ports of a good node's address must not keep it from being asked.
#[test]
fn a_known_node_passes_the_silence_of_a_made_up_port_and_nothing_else() {
    let good = at("80.1.1.1:1000");
    let mut n = nodes();
    for (k, port) in [1001, 1002, 1003, 1004].into_iter().enumerate() {
        let c = at(&format!("80.1.1.1:{port}"));
        let now = SEC * (1 + 3 * k as u32);
        assert_eq!(n.wait(c, true, false, now), None);
        n.asked(c, true, false, now, 0);
    }
    let now = 100 * SEC;
    let silence = Some(3610 * SEC);
    assert_eq!(n.wait(good, true, false, now), silence);
    assert_eq!(n.wait(at("80.1.1.1:1004"), true, true, now), silence);
    assert_eq!(n.wait(good, true, true, now), None);
    // Its own silence is respected, by itself and by whoever else is known there
    n.asked(good, true, true, now, 0);
    let next = Some(21_700 * SEC);
    for port in [1000, 1004, 1008] {
        let c = at(&format!("80.1.1.1:{port}"));
        assert_eq!(n.wait(c, true, true, 200 * SEC), next, "{port}");
    }
    // And so is an interval that was named
    n.sampled(at("80.1.1.1:1001"), 700, now, 0);
    assert_eq!(
        n.wait(at("80.1.1.1:1005"), true, true, now + 3 * SEC),
        Some(800 * SEC)
    );
    // The gap of 2 s holds for everybody
    n.asked(at("80.1.1.1:1002"), true, false, 300 * SEC, 0);
    assert_eq!(
        n.wait(at("80.1.1.1:1006"), true, true, 301 * SEC),
        Some(302 * SEC)
    );
}

#[test]
fn a_place_is_kept_under_the_key_of_the_install() {
    assert_eq!(size_of::<(u64, (u32, Sampled))>(), 16);
    let n = nodes();
    let other = Nodes::new(&InstallKey::new([8; 32]));
    let a = at("80.1.1.1:1000");
    assert_eq!(n.entry(a), nodes().entry(a));
    assert_eq!(n.entry(a), n.entry(at("80.1.1.1:1004")));
    assert_ne!(n.entry(a), n.entry(at("80.1.1.1:1001")));
    assert_ne!(n.entry(a), n.entry(at("80.1.1.2:1000")));
    assert_ne!(n.entry(a), other.entry(a));
}

/// The tables of the last seconds never fill up at the highest budget, or good nodes would be passed over.
#[test]
fn the_highest_budget_leaves_room_among_those_asked_just_now() {
    let mut n = nodes();
    let mut most = 0;
    for k in 0..400 * 60u32 {
        let now = SEC + SEC / 400 * k;
        // Each in a network of its own
        let c = SocketAddrV4::new((80 << 24 | k << 8 | 1).into(), 1);
        let c = Filter::new(vec![]).allow(c).unwrap();
        assert_eq!(n.wait(c, false, false, now), None, "{k}");
        n.asked(c, false, false, now, LONG);
        most = most.max(n.asked.len()).max(n.nets.len());
    }
    assert!(most <= RECENT, "{most}");
}

/// As many nodes as there is room for, all with the longest interval: one more waits without a look at all
/// of them each time, and the table never has to grow.
#[test]
fn a_full_table_of_intervals_is_quick() {
    let mut n = nodes();
    let room = n.sampled.until.capacity();
    assert_eq!(room, INTERVALS);
    let one = || Sampled {
        port: 1,
        heard: Heard::new(20_000, Hold::Own),
    };
    for k in 0..INTERVALS as u64 {
        n.sampled.keep(k, 21_600 * SEC, one());
    }
    assert_eq!(n.sampled.until.capacity(), room);
    let began = Instant::now();
    for k in 0..100_000 {
        let c = at(&format!("80.{}.{}.1:1", k >> 8 & 255, k & 255));
        assert!(n.wait(c, true, false, 100 * SEC).is_some());
    }
    // One look at all of them takes milliseconds; a look each time would take minutes
    assert!(began.elapsed() < 20 * SEC);
    assert_eq!(n.sampled.len(), INTERVALS);
    let c = at("90.1.1.1:1");
    assert_eq!(n.wait(c, false, false, 100 * SEC), None);
    assert_eq!(n.wait(c, true, false, 21_600 * SEC), None);
    assert_eq!(n.sampled.len(), 0);
}

/// Some day in 2027, number 20,833 since 1970.
const WALL: Duration = Duration::from_secs(1_800_000_000);

/// A run that ends `now`, and the start of the next one at `wall`.
fn restart(n: &Nodes, now: Duration, wall_then: Duration, wall: Duration) -> Nodes {
    let before: Vec<_> = n.intervals(now, wall_then).collect();
    let mut next = nodes();
    next.resume(before.into_iter(), wall);
    next
}

#[test]
fn an_interval_goes_on_after_a_restart() {
    let (a, b) = (at("80.1.1.1:1"), at("80.1.2.1:1"));
    let mut n = nodes();
    n.resume([].into_iter(), WALL);
    n.asked(a, true, false, 10 * SEC, 0);
    n.sampled(a, 1000, 10 * SEC, 0);
    n.asked(b, true, false, 10 * SEC, 0);
    let mut n = restart(&n, 100 * SEC, WALL + 100 * SEC, WALL + 300 * SEC);
    // 290 s of the 1,000 are over, and of the hour for a silence
    assert_eq!(n.wait(a, true, false, 710 * SEC - MS), Some(710 * SEC));
    assert_eq!(n.wait(a, true, true, 710 * SEC), None);
    assert_eq!(n.wait(b, true, true, Duration::ZERO), Some(3310 * SEC));
    assert!(n.rests(a, 709 * SEC) && !n.rests(a, 710 * SEC));
    // Another key makes other places of them
    let before: Vec<_> = n.intervals(SEC, WALL).collect();
    let mut other = Nodes::new(&InstallKey::new([8; 32]));
    other.resume(before.into_iter(), WALL);
    assert_eq!(other.wait(a, true, false, SEC), None);
}

/// The file has whole seconds, and a part of one is not to be taken from anybody.
#[test]
fn a_restart_rounds_up() {
    let a = at("80.1.1.1:1");
    let mut n = nodes();
    n.sampled(a, 1000, SEC / 2, 0);
    let mut n = restart(&n, SEC, WALL, WALL);
    assert_eq!(n.wait(a, true, false, SEC), Some(1000 * SEC));
}

/// The clock of a run can stand still while the machine sleeps. That of the day does not.
#[test]
fn a_machine_that_slept_does_not_shorten_the_wait() {
    let a = at("80.1.1.1:1");
    let mut n = nodes();
    n.resume([].into_iter(), WALL);
    let slept = 5 * 3600 * SEC;
    n.sampled(a, 21_600, 10 * SEC, 0);
    let end = WALL + slept + 10 * SEC;
    let mut n = restart(&n, 10 * SEC, end, end);
    assert_eq!(n.wait(a, true, false, SEC), Some(21_600 * SEC));
}

/// A clock that was in the wrong year once must not shut anybody out for years.
#[test]
fn no_wait_after_a_restart_is_longer_than_the_longest() {
    let a = at("80.1.1.1:1");
    let mut n = nodes();
    n.sampled(a, 1000, SEC, 0);
    let mut n = restart(&n, SEC, 2 * WALL, WALL);
    let longest = MAX_INTERVAL + MAX_INTERVAL / 16;
    assert_eq!(n.wait(a, true, false, SEC), Some(longest));
}

#[test]
fn a_night_of_sleep_counts_for_the_day_a_node_is_first_heard() {
    let mut n = nodes();
    n.resume([].into_iter(), WALL);
    n.clock(SEC, WALL + 24 * 3600 * SEC);
    n.sampled(at("80.1.1.1:1"), 60, 2 * SEC, 0);
    let heard: Vec<_> = n.intervals(SEC, WALL).map(|i| i.heard).collect();
    assert_eq!(heard, [20_834]);
}

#[test]
fn the_day_a_node_first_answered_stays() {
    let (a, b) = (at("80.1.1.1:1"), at("80.1.2.1:1"));
    let day = 24 * 3600 * SEC;
    let mut n = nodes();
    n.resume([].into_iter(), WALL);
    n.asked(a, true, false, SEC, 0);
    assert!(!n.met(a) && !n.knows(a), "it did not answer");
    n.sampled(a, 60, SEC, 0);
    n.asked(b, true, false, SEC, 0);
    assert!(n.met(a) && n.knows(a) && !n.met(b));
    // Not known any more in the next run, but met. Its silence changes nothing about the day, nor does an answer
    let mut n = restart(&n, 2 * SEC, WALL + 2 * SEC, WALL + 3 * day);
    assert!(n.met(a) && !n.knows(a) && !n.met(b));
    n.asked(a, true, false, SEC, 0);
    assert!(n.met(a) && !n.knows(a));
    n.sampled(a, 60, SEC, 0);
    n.sampled(b, 60, SEC, 0);
    let days = |n: &Nodes| {
        let mut days: Vec<_> = n.intervals(SEC, WALL).map(|i| i.heard).collect();
        days.sort_unstable();
        days
    };
    assert_eq!(days(&n), [20_833, 20_836]);
    // Of two ports in one place each speaks for itself
    let port = at("80.1.1.1:5");
    assert!(n.knows(a) && !n.knows(port) && !n.met(port));
}

/// Whoever names a node with a port that it does not have must not keep it from being asked.
#[test]
fn the_silence_of_a_port_that_was_made_up_takes_nothing_from_the_one_that_answers() {
    let [good, made] = ["80.1.1.1:6881", "80.1.1.1:6885"].map(at);
    let mut n = nodes();
    n.resume([].into_iter(), WALL);
    n.sampled(good, 60, SEC, 0);
    assert!(
        n.wait(made, true, false, 60 * SEC).is_some(),
        "the place is taken"
    );
    n.asked(made, true, false, 70 * SEC, 0);
    assert!(n.knows(good) && n.met(good) && !n.knows(made) && !n.met(made));
    assert!(!n.rests(good, 73 * SEC));
    assert_eq!(n.wait(good, true, n.knows(good), 73 * SEC), None);
    // The other port has its hour, whatever is said of it, and so has everybody else in that place
    for c in [made, at("80.1.1.1:6889")] {
        assert!(n.wait(c, true, true, 73 * SEC).is_some());
    }
    assert!(n.rests(made, 3669 * SEC) && !n.rests(made, 3670 * SEC));
    let heard: Vec<_> = n.intervals(73 * SEC, WALL).map(|i| i.heard).collect();
    assert_eq!(heard, [20_833]);
    // Its own silence counts, in full
    n.asked(good, true, true, 80 * SEC, 0);
    assert!(n.rests(good, 21_679 * SEC) && !n.rests(good, 21_680 * SEC));
    // The other way round: the silence came first
    let mut n = nodes();
    n.asked(made, true, false, SEC, 0);
    assert!(n.rests(good, 100 * SEC) && !n.knows(good));
    // Nobody knows which port an entry from before the restart is about
    let mut n = nodes();
    n.sampled(good, 60, SEC, 0);
    let mut n = restart(&n, 2 * SEC, WALL, WALL);
    n.asked(made, true, false, 70 * SEC, 0);
    assert!(n.met(good) && !n.knows(good));
    assert!(n.rests(good, 100 * SEC));
}

#[test]
fn a_table_that_is_full_says_so_for_new_nodes_only() {
    let mut n = nodes();
    let (a, b) = (at("80.1.1.1:1"), at("80.1.2.1:1"));
    n.sampled.most = 1;
    assert!(!n.full(a));
    n.sampled(a, 60, SEC, 0);
    assert!(!n.full(a) && n.full(b));
}

/// Everything that was asked, looked through from the start each time.
#[derive(Default)]
struct Slow {
    asked: Vec<(Duration, Contact)>,
    /// The latest word on each node: until when, and whether it is the silence of one that never answered.
    samples: Vec<(Contact, Duration, bool)>,
}

impl Slow {
    fn may(&self, c: Contact, sample: bool, known: bool, now: Duration) -> bool {
        let node = self.asked.iter().all(|(at, to)| {
            let same = to.addr().ip() == c.addr().ip();
            let near = to.addr().ip().octets()[..3] == c.addr().ip().octets()[..3];
            !(same && now < *at + 2 * SEC || near && now < *at + 500 * MS)
        });
        let same = |to: &Contact| {
            to.addr().ip() == c.addr().ip() && to.addr().port() % 4 == c.addr().port() % 4
        };
        let last = self.samples.iter().rev().find(|(to, ..)| same(to));
        let free = last.is_none_or(|(to, until, guess)| {
            now >= *until || known && *guess && to.addr().port() != c.addr().port()
        });
        node && (!sample || free)
    }
}

#[test]
fn any_sequence_gives_what_a_slow_and_simple_model_gives() {
    for seed in 0..20 {
        let mut rng = Rng::new(seed);
        let (mut n, mut slow) = (nodes(), Slow::default());
        let mut now = Duration::ZERO;
        let (mut yes, mut no) = (0, 0);
        for _ in 0..3000 {
            // Whole tenths, so that rounding changes nothing
            let most = [3, 20, 700][rng.below(3) as usize];
            now += 100 * MS * rng.below(most) as u32;
            let [net, host, port] = [2, 3, 6].map(|n| 1 + rng.below(n));
            let c = at(&format!("80.1.{net}.{host}:{port}"));
            let sample = rng.below(2) == 0;
            let known = port > 4;
            let may = n.wait(c, sample, known, now).is_none();
            assert_eq!(may, slow.may(c, sample, known, now), "{seed}");
            if !may {
                no += 1;
                continue;
            }
            yes += 1;
            n.asked(c, sample, known, now, 0);
            slow.asked.push((now, c));
            if sample {
                let wait = if known { 21_600 } else { 3600 };
                slow.samples.push((c, now + SEC * wait, !known));
                if rng.below(4) > 0 {
                    let said = [0, 30, 60, 100, 40_000][rng.below(5) as usize];
                    n.sampled(c, said, now, 0);
                    let wait = SEC * said.clamp(60, 21_600);
                    slow.samples.push((c, now + wait, false));
                }
            }
        }
        assert!(yes > 300 && no > 300, "{yes} {no}");
    }
}

/// Two seconds are two seconds, also when the last question went out between two milliseconds.
#[test]
fn a_time_is_rounded_up_from_its_nanoseconds() {
    let mut t = Table::new(8);
    let until = 2 * SEC + Duration::from_nanos(1);
    t.keep(1, until, ());
    assert_eq!(t.wait(&1, 2 * SEC), Some(2100 * MS));
    assert!(t.holds(&1, until) && !t.holds(&1, 2100 * MS));
    t.keep(2, 2 * SEC, ());
    assert_eq!(t.wait(&2, 2 * SEC), None);
}
