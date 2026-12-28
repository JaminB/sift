use super::*;
use sift_core::pipe::Budget;
use sift_net::sim::Rng;
use sift_wire::addr::Filter;
use std::net::SocketAddrV4;

const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);
const HASH: InfoHash = InfoHash([1; 20]);
const OTHER: InfoHash = InfoHash([2; 20]);

fn at(s: &str) -> Contact {
    let a: SocketAddrV4 = s.parse().unwrap();
    Filter::new(vec![]).allow(a).unwrap()
}

fn dials(connections: u32) -> Dials {
    let b = Budget {
        connections,
        ..Budget::default()
    };
    Dials::new(&Budgets::new(&b).unwrap(), [1; 20])
}

fn no(r: Result<Slot, No>) -> No {
    r.err().expect("a refusal")
}

/// If one of these has to change, SPEC 8.4 changes with it.
#[test]
fn the_limits_are_those_of_the_spec() {
    assert_eq!(REST, 600 * SEC);
    assert_eq!(SHORT_REST, 60 * SEC);
    assert_eq!(PAUSE, SEC);
    assert_eq!(NET_OPEN, 8);
    assert_eq!(PER_SECOND, 300);
    // Even if every connection fails, there is room for all that are at rest, and those that are open
    // The pauses of the last second and what is over but not yet cleared (10 s) come on top
    let all = PER_SECOND as usize * (REST.as_secs() as usize + 1 + 2 * 10);
    assert!(all + 2 * crate::budget::MAX_CONNECTIONS as usize <= RESTING);
}

#[test]
fn an_address_has_one_connection_at_a_time() {
    let mut d = dials(10);
    let slot = d.dial(at("80.1.1.1:1000"), &HASH, SEC).unwrap();
    for port in [1000, 1001] {
        let c = at(&format!("80.1.1.1:{port}"));
        assert_eq!(no(d.dial(c, &OTHER, 99 * SEC)), No::Busy);
    }
    assert!(d.dial(at("80.1.1.2:1000"), &HASH, SEC).is_ok());
    slot.connected().end(End::Dict);
    // A peer that gave a dict may be asked for the next as soon as it has seen the end of this one
    for port in [1000, 1001] {
        let c = at(&format!("80.1.1.1:{port}"));
        assert_eq!(no(d.dial(c, &OTHER, SEC)), No::Rest(2 * SEC));
        assert_eq!(no(d.dial(c, &OTHER, 2 * SEC - MS)), No::Rest(2 * SEC));
    }
    assert!(d.dial(at("80.1.1.1:1000"), &OTHER, 2 * SEC).is_ok());
}

#[test]
fn each_end_has_its_rest() {
    for (connected, how, rest, again) in [
        (true, Some(End::Dict), 1, true),
        (true, Some(End::GivenUp), 60, true),
        (true, Some(End::NoDict), 60, false),
        // Nobody said how
        (true, None, 600, true),
        // Refused, too slow, or given up before it was there
        (false, None, 600, true),
    ] {
        let mut d = dials(10);
        let c = at("80.1.1.1:1000");
        let slot = d.dial(c, &HASH, SEC).unwrap();
        match how {
            Some(how) => slot.connected().end(how),
            None if connected => drop(slot.connected()),
            None => drop(slot),
        }
        let until = 5 * SEC + SEC * rest;
        {
            assert_eq!(no(d.dial(c, &OTHER, 5 * SEC)), No::Rest(until), "{how:?}");
            let same = at("80.1.1.1:1004");
            assert_eq!(no(d.dial(same, &OTHER, until - MS)), No::Rest(until));
        }
        // Another node or peer behind the same router
        assert!(d.dial(at("80.1.1.1:1001"), &OTHER, 6 * SEC).is_ok());
        let until = until + 2 * SEC;
        d.take_in(6 * SEC);
        let hash = d
            .dial(c, &HASH, until)
            .map(|s| s.connected().end(End::Dict));
        assert_eq!(hash.err(), (!again).then_some(No::Never), "{how:?}");
        d.take_in(until);
        assert!(d.dial(c, &OTHER, until + SEC).is_ok(), "{how:?}");
    }
}

#[test]
fn a_failed_handshake_bars_its_place_for_that_hash() {
    let mut d = dials(10);
    d.dial(at("80.1.1.1:1000"), &HASH, SEC)
        .unwrap()
        .connected()
        .end(End::NoDict);
    d.take_in(SEC);
    let late = 86_400 * SEC;
    assert_eq!(no(d.dial(at("80.1.1.1:1004"), &HASH, late)), No::Never);
    assert!(d.dial(at("80.1.1.1:1004"), &OTHER, late).is_ok());
    d.take_in(late);
    // The peer that is there, when somebody named another port of it first
    assert!(d.dial(at("80.1.1.1:7"), &HASH, late + 2 * SEC).is_ok());
    assert!(d.dial(at("80.1.1.2:7"), &HASH, late).is_ok());
}

/// Whoever names every port of a web server under one hash gets it four connections.
#[test]
fn one_torrent_costs_an_address_four_connections() {
    let mut d = dials(10);
    let mut count = 0;
    for port in 1..=3000 {
        let c = at(&format!("80.1.1.1:{port}"));
        if let Ok(slot) = d.dial(c, &HASH, 2 * SEC * port) {
            slot.connected().end(End::NoDict);
            count += 1;
        }
    }
    assert_eq!(count, 4);
}

/// A network that refuses at once, all of it under one hash, asked every millisecond.
#[test]
fn a_network_gets_eight_connections_a_second() {
    let mut d = dials(512);
    let mut times = Vec::new();
    for ms in 0..10_000 {
        let now = SEC + MS * ms;
        let c = at(&format!("80.1.1.{}:{}", 1 + ms % 250, 1 + ms / 250 % 4));
        match d.dial(c, &HASH, now) {
            // Dropped: refused
            Ok(_) => times.push(now),
            Err(No::Rest(until)) => assert!(until > now),
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(times.windows(9).all(|w| w[8] - w[0] >= SEC));
    assert!((70..=80).contains(&times.len()), "{}", times.len());
    d.take_in(100 * SEC);
    assert!(d.nets.is_empty() && d.leaving.is_empty());
}

#[test]
fn a_network_has_eight_and_the_budget_is_the_owners() {
    let mut d = dials(9);
    let mut open: Vec<_> = (1..=8)
        .map(|n| d.dial(at(&format!("80.1.1.{n}:1")), &HASH, SEC).unwrap())
        .collect();
    assert_eq!(no(d.dial(at("80.1.1.9:1"), &HASH, SEC)), No::Busy);
    open.push(d.dial(at("80.1.2.1:1"), &HASH, SEC).unwrap());
    assert_eq!(no(d.dial(at("80.1.3.1:1"), &HASH, SEC)), No::Full);
    open.swap_remove(0).connected().end(End::Dict);
    // Its place is free a second later
    let next = at("80.1.1.9:1");
    assert_eq!(no(d.dial(next, &HASH, SEC)), No::Rest(2 * SEC));
    assert_eq!(no(d.dial(next, &HASH, 2 * SEC - MS)), No::Rest(2 * SEC));
    open.push(d.dial(next, &HASH, 2 * SEC).unwrap());
    assert_eq!(no(d.dial(at("80.1.1.1:1"), &HASH, 2 * SEC)), No::Busy);
    // Also when a task with its slot panics
    let slot = open.swap_remove(0);
    let gone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _slot = slot;
        panic!("on purpose");
    }));
    assert!(gone.is_err());
    assert!(d.dial(at("80.1.3.1:1"), &HASH, SEC).is_ok());
    open.clear();
    d.take_in(3 * SEC);
    assert!(d.open.is_empty());
    d.take_in(4 * SEC);
    assert!(d.nets.is_empty() && d.leaving.is_empty());
}

#[test]
fn a_second_has_its_most_however_fast_peers_refuse() {
    // Each in a network of its own
    for (connections, most) in [(1, 2), (10, 20), (150, 300), (512, 300)] {
        let mut d = dials(connections);
        let mut count = 0;
        for n in 0..1000 {
            let c = at(&format!("80.{}.{}.1:1", n / 200, 1 + n % 200));
            match d.dial(c, &HASH, SEC) {
                Ok(slot) => {
                    drop(slot);
                    count += 1;
                }
                Err(e) => assert_eq!(e, No::Pace(2 * SEC)),
            }
        }
        assert_eq!(count, most);
        assert!(d.dial(at("90.1.1.1:1"), &HASH, 2 * SEC).is_ok());
    }
}

#[test]
fn ten_minutes_of_refusals_at_full_speed_leave_room() {
    let mut d = dials(512);
    let mut first = None;
    for n in 0..300 * 700u32 {
        let now = SEC + SEC / 300 * n;
        // Another network each time, and after all of them another host
        let c = SocketAddrV4::new((80 << 24 | (n % 65_536) << 8 | (1 + n / 65_536)).into(), 1);
        let Some(c) = Filter::new(vec![]).allow(c) else {
            continue;
        };
        match d.dial(c, &HASH, now) {
            Ok(slot) => drop(slot),
            Err(No::Pace(_)) => continue,
            Err(e) => panic!("{e:?} at {n}"),
        }
        first.get_or_insert(c);
        // The very first is known to the end of its rest
        if n % 1000 == 1 && now < 600 * SEC {
            assert!(matches!(
                d.dial(first.unwrap(), &HASH, now),
                Err(No::Rest(_))
            ));
        }
    }
    assert!(d.resting.len() <= RESTING);
}

#[test]
fn the_latest_failures_are_never_forgotten() {
    let mut t = Tried::new([1; 20], 1 << 14, 1000);
    let one = |n: u32| {
        let c = SocketAddrV4::new((80 << 24 | n).into(), 1);
        (Filter::new(vec![]).allow(c).unwrap(), HASH)
    };
    let mut wrong = 0;
    for n in 0..10_000 {
        let (c, hash) = one(n);
        t.add(c, &hash);
        for back in [0, 1, 500, 999] {
            let (c, hash) = one(n.saturating_sub(back));
            assert!(t.has(c, &hash));
        }
        let (c, hash) = one(20_000 + n);
        wrong += u32::from(t.has(c, &hash));
    }
    // About 1 in 200 at worst
    assert!(wrong < 100, "{wrong}");
    let (c, hash) = one(0);
    assert!(!t.has(c, &hash) || wrong > 0);
}

#[test]
fn the_full_size_is_what_the_text_says() {
    let mut t = Tried::new([1; 20], TRIED_BITS, TRIED);
    assert_eq!((t.new.len() + t.old.len()) * 8, 4 << 20);
    let one = |n: u32| Filter::new(vec![]).allow(SocketAddrV4::new((80 << 24 | n).into(), 1));
    for n in 0..2 * TRIED as u32 {
        t.add(one(n).unwrap(), &HASH);
    }
    let wrong = (0..100_000).filter(|n| t.has(one(8_000_000 + n).unwrap(), &HASH));
    let wrong = wrong.count();
    assert!((100..700).contains(&wrong), "{wrong} of 100,000");
}

/// What a simple model keeps: every connection there was.
struct Past {
    ip: u32,
    port: u16,
    hash: InfoHash,
    ended: Option<(Duration, Option<End>)>,
}

#[test]
fn any_sequence_gives_what_a_slow_and_simple_model_gives() {
    for seed in 0..20 {
        let mut rng = Rng::new(seed);
        let mut d = dials(6);
        let mut now = SEC;
        let mut past: Vec<Past> = Vec::new();
        let mut open: Vec<(usize, Slot)> = Vec::new();
        let mut seen = [0; 4];
        for _ in 0..4000 {
            now += SEC * [1, 5, 40][rng.below(3) as usize];
            if rng.below(2) == 0 && !open.is_empty() {
                let (n, slot) = open.swap_remove(rng.below(open.len() as u64) as usize);
                let how = match rng.below(5) {
                    0 | 1 => Some(End::Dict),
                    2 => Some(End::NoDict),
                    3 => None,
                    _ => Some(End::GivenUp),
                };
                match how {
                    Some(how) => slot.connected().end(how),
                    None => drop(slot),
                }
                d.take_in(now);
                past[n].ended = Some((now, how));
                continue;
            }
            let (ip, port) = (
                (80 << 24) | (1 + rng.below(12) as u32),
                1 + rng.below(8) as u16,
            );
            let hash = InfoHash([rng.below(200) as u8; 20]);
            let c = SocketAddrV4::new(ip.into(), port);
            let c = Filter::new(vec![]).allow(c).unwrap();
            let same = |p: &&Past| p.ip == ip;
            let never = past.iter().filter(same).any(|p| {
                p.port % 4 == port % 4
                    && p.hash == hash
                    && matches!(p.ended, Some((_, Some(End::NoDict))))
            });
            let place = past.iter().filter(same).filter(|p| p.port % 4 == port % 4);
            let rest = place
                .filter_map(|p| p.ended)
                .filter_map(|(at, how)| match how {
                    Some(End::Dict) => None,
                    None => Some(at + 600 * SEC),
                    _ => Some(at + 60 * SEC),
                });
            let pause = past.iter().filter(same).filter_map(|p| p.ended);
            let rest = rest
                .chain(pause.map(|(at, _)| at + SEC))
                .max()
                .filter(|until| now < *until);
            let busy = past.iter().filter(same).any(|p| p.ended.is_none());
            let want = match (never, rest) {
                (true, _) => Some(No::Never),
                (_, Some(until)) => Some(No::Rest(until)),
                _ if busy => Some(No::Busy),
                _ if open.len() == 6 => Some(No::Full),
                _ => None,
            };
            let got = d.dial(c, &hash, now);
            assert_eq!(got.as_ref().err().copied(), want, "{seed}");
            seen[match want {
                None => 0,
                Some(No::Never) => 1,
                Some(No::Rest(_)) => 2,
                _ => 3,
            }] += 1;
            if let Ok(slot) = got {
                past.push(Past {
                    ip,
                    port,
                    hash,
                    ended: None,
                });
                open.push((past.len() - 1, slot));
            }
        }
        assert!(seen.iter().all(|n| *n > 20), "{seen:?}");
    }
}
