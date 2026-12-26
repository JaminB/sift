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

/// If one of these has to change, SPEC 8.4 changes with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!(NODE_GAP, 2 * SEC);
    assert_eq!(NET_GAP, 500 * MS);
    assert_eq!(MIN_INTERVAL, 60 * SEC);
    assert_eq!(MAX_INTERVAL, 6 * 3600 * SEC);
    assert_eq!(SLOTS, 4);
    assert_eq!(INTERVALS, 1_000_000);
}

#[test]
fn one_question_to_an_address_every_two_seconds_whatever_the_port() {
    let mut n = Nodes::default();
    let (a, port, near, far) = (
        at("80.1.1.1:1000"),
        at("80.1.1.1:2001"),
        at("80.1.1.2:1000"),
        at("80.1.2.1:1000"),
    );
    assert_eq!(n.wait(a, false, SEC), None);
    n.asked(a, false, SEC, 0);
    for c in [a, port] {
        assert_eq!(n.wait(c, false, SEC), Some(3 * SEC));
        assert_eq!(n.wait(c, true, 3 * SEC - MS), Some(3 * SEC));
        assert_eq!(n.wait(c, true, 3 * SEC), None);
        assert_eq!(n.wait(c, true, 3 * SEC + MS), None);
    }
    // Its network rests for half a second
    assert_eq!(n.wait(near, false, 1499 * MS), Some(1500 * MS));
    assert_eq!(n.wait(near, false, 1500 * MS), None);
    assert_eq!(n.wait(far, false, SEC), None);
    // At random up to half as long again
    n.asked(a, false, 4 * SEC, LONG);
    assert_eq!(n.wait(a, false, 4 * SEC), Some(7 * SEC));
    assert_eq!(n.wait(near, false, 4 * SEC), Some(4800 * MS));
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
        let mut n = Nodes::default();
        let a = at("80.1.1.1:1000");
        n.asked(a, true, SEC, LONG);
        // Without an answer, the longest
        assert_eq!(n.wait(a, true, 10 * SEC), Some(21_601 * SEC));
        n.sampled(a, said, 10 * SEC, 0);
        let until = 10 * SEC + SEC * wait;
        assert_eq!(n.wait(a, true, until - MS), Some(until), "{said}");
        assert_eq!(n.wait(a, true, until), None, "{said}");
        // Other questions need not wait for it
        assert_eq!(n.wait(a, false, 10 * SEC), None);
        n.sampled(a, said, 10 * SEC, LONG);
        let longer = n.wait(a, true, 10 * SEC).unwrap();
        assert!(longer > until && longer <= until + SEC * wait / 16 + 100 * MS);
    }
}

#[test]
fn an_address_has_four_places_for_samples() {
    let mut n = Nodes::default();
    let mut now = Duration::ZERO;
    let mut asked = 0;
    for port in 1..=65_535 {
        let c = at(&format!("80.1.1.1:{port}"));
        if n.wait(c, true, now).is_none() {
            n.asked(c, true, now, 0);
            asked += 1;
        }
        now += 3 * SEC / 100;
    }
    assert_eq!(asked, 4);
    assert_eq!(n.sampled.len(), 4);
}

#[test]
fn sybils_in_one_network_get_two_questions_a_second() {
    let mut n = Nodes::default();
    let mut now = Duration::ZERO;
    let mut asked = 0;
    while now < 600 * SEC {
        for host in 1..=250 {
            let c = at(&format!("185.77.0.{host}:6881"));
            if n.wait(c, false, now).is_none() {
                n.asked(c, false, now, 0);
                asked += 1;
            }
        }
        now += 10 * MS;
    }
    assert_eq!(asked, 1200);
}

#[test]
fn a_full_table_refuses_and_forgets_nobody() {
    let mut t = Table::new(3);
    for k in 0..3 {
        assert_eq!(t.wait(&k, 100 * SEC), None);
        t.keep(k, (200 + u64::from(k)) as u32 * SEC);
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
    let mut t = Table::new(3);
    t.keep(1, 1001 * MS);
    assert_eq!(t.wait(&1, 1099 * MS), Some(1100 * MS));
    assert_eq!(t.wait(&1, 1100 * MS), None);
    t.keep(1, Duration::MAX);
    assert!(t.wait(&1, 365 * 86_400 * SEC).is_some());
    let mut n = Nodes::default();
    n.asked(at("80.1.1.1:1"), true, Duration::MAX, LONG);
    assert_eq!(share(Duration::MAX, LONG), Duration::from_nanos(u64::MAX));
    assert_eq!(share(SEC, 0), Duration::ZERO);
    assert_eq!(share(SEC, 1 << 31), SEC / 2);
}

/// A million nodes with the longest interval: the memory of the table is as SPEC 8.6 says, and one more node waits
/// without a look at all of them each time.
#[test]
fn a_million_intervals_are_quick() {
    let mut n = Nodes::default();
    for ip in 0..INTERVALS as u32 {
        n.sampled.keep((ip, 0), 21_600 * SEC);
    }
    let began = Instant::now();
    for k in 0..100_000 {
        let c = at(&format!("80.{}.{}.1:1", k >> 8 & 255, k & 255));
        assert!(n.wait(c, true, 100 * SEC).is_some());
    }
    // One look at all of them takes milliseconds; a look each time would take minutes
    assert!(began.elapsed() < 20 * SEC);
    assert_eq!(n.sampled.len(), INTERVALS);
    let c = at("90.1.1.1:1");
    assert_eq!(n.wait(c, false, 100 * SEC), None);
    assert_eq!(n.wait(c, true, 21_600 * SEC), None);
    assert_eq!(n.sampled.len(), 0);
}

/// Everything that was asked, looked through from the start each time.
#[derive(Default)]
struct Slow {
    asked: Vec<(Duration, Contact)>,
    /// The latest word on each node: until when.
    samples: Vec<(Contact, Duration)>,
}

impl Slow {
    fn may(&self, c: Contact, sample: bool, now: Duration) -> bool {
        let node = self.asked.iter().all(|(at, to)| {
            let same = to.addr().ip() == c.addr().ip();
            let near = to.addr().ip().octets()[..3] == c.addr().ip().octets()[..3];
            !(same && now < *at + 2 * SEC || near && now < *at + 500 * MS)
        });
        let same = |to: &Contact| {
            to.addr().ip() == c.addr().ip() && to.addr().port() % 4 == c.addr().port() % 4
        };
        let last = self.samples.iter().rev().find(|(to, _)| same(to));
        node && (!sample || last.is_none_or(|(_, until)| now >= *until))
    }
}

#[test]
fn any_sequence_gives_what_a_slow_and_simple_model_gives() {
    for seed in 0..20 {
        let mut rng = Rng::new(seed);
        let (mut n, mut slow) = (Nodes::default(), Slow::default());
        let mut now = Duration::ZERO;
        let (mut yes, mut no) = (0, 0);
        for _ in 0..3000 {
            // Whole tenths, so that rounding changes nothing
            let most = [3, 20, 700][rng.below(3) as usize];
            now += 100 * MS * rng.below(most) as u32;
            let [net, host, port] = [2, 3, 6].map(|n| 1 + rng.below(n));
            let c = at(&format!("80.1.{net}.{host}:{port}"));
            let sample = rng.below(2) == 0;
            let may = n.wait(c, sample, now).is_none();
            assert_eq!(may, slow.may(c, sample, now), "{seed}");
            if !may {
                no += 1;
                continue;
            }
            yes += 1;
            n.asked(c, sample, now, 0);
            slow.asked.push((now, c));
            if sample {
                slow.samples.push((c, now + 21_600 * SEC));
                if rng.below(4) > 0 {
                    let said = [0, 30, 60, 100, 40_000][rng.below(5) as usize];
                    n.sampled(c, said, now, 0);
                    let wait = SEC * said.clamp(60, 21_600);
                    slow.samples.push((c, now + wait));
                }
            }
        }
        assert!(yes > 300 && no > 300, "{yes} {no}");
    }
}
