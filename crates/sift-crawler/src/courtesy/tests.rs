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
        guess: false,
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
