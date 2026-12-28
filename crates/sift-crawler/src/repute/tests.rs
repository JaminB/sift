use super::*;
use sift_wire::addr::Filter;
use std::net::{Ipv4Addr, SocketAddrV4};

/// Host `host` of the network with this number.
fn peer(net: u32, host: u8, port: u16) -> Contact {
    let ip = Ipv4Addr::from_bits((20 << 24) + (net << 8) + u32::from(host));
    let filter = Filter::new(vec![]);
    filter.allow(SocketAddrV4::new(ip, port)).unwrap()
}

/// If one of these has to change, SPEC 8.3 and 13 change with it.
#[test]
fn the_table_has_the_size_of_the_spec() {
    let r = Repute::new([1; 20]);
    assert_eq!(r.rows.len() * ROW, 500_000);
    assert_eq!(size_of_val(&r.rows[..]), 4_000_000);
}

#[test]
fn only_the_last_connections_count() {
    let mut r = Repute::new([1; 20]);
    let c = peer(1, 1, 6881);
    assert_eq!(r.last(c), None);
    use Last::{Dead, Dict, Late, Nothing, Once};
    // The first of these after a dict leaves it before those whom nobody knows, and the second does not
    for (last, then) in [
        (Dict, Dict),
        (Dict, Dict),
        (Nothing, Once),
        (Nothing, Nothing),
        (Nothing, Nothing),
        (Dict, Dict),
        (Late, Once),
        (Late, Late),
        (Dict, Dict),
        (Late, Once),
        (Nothing, Nothing),
        (Dead, Dead),
        (Late, Late),
        (Dict, Dict),
        // This one is known for sure
        (Dead, Dead),
    ] {
        r.note(c, last);
        assert_eq!(r.last(c), Some(then), "{last:?}");
    }
    // Another port is somebody else, and so is another address
    assert_eq!(r.last(peer(1, 1, 6882)), None);
    assert_eq!(r.last(peer(1, 2, 6881)), None);
    let all: usize = r.rows.iter().flatten().filter(|e| **e != 0).count();
    assert_eq!(all, 1);
}

#[test]
fn a_network_has_eight_places_whatever_it_does() {
    let mut r = Repute::new([1; 20]);
    for host in 0..=255 {
        for port in 1..50 {
            r.note(peer(1, host, port), Last::Dict);
        }
    }
    let all: usize = r.rows.iter().flatten().filter(|e| **e != 0).count();
    assert_eq!(all, ROW);
    // The latest
    assert_eq!(r.last(peer(1, 255, 49)), Some(Last::Dict));
    assert_eq!(r.last(peer(1, 255, 42)), Some(Last::Dict));
    assert_eq!(r.last(peer(1, 255, 41)), None);
}

#[test]
fn in_a_full_row_the_oldest_of_the_least_use_goes() {
    let mut r = Repute::with([1; 20], 1);
    let at = |n: u32| peer(n, 1, 1);
    use Last::{Dead, Dict, Nothing};
    let first = [Dict, Dead, Nothing, Dead, Nothing, Dict, Dict, Dict];
    (0..8).for_each(|n| r.note(at(n), first[n as usize]));
    assert!((0..8).all(|n| r.last(at(n)) == Some(first[n as usize])));
    let mut gone = Vec::new();
    for n in 8..16 {
        r.note(at(n), Dict);
        gone.extend(
            (0..n)
                .filter(|o| !gone.contains(o) && r.last(at(*o)).is_none())
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(gone, [1, 3, 2, 4, 0, 5, 6, 7]);
    // Whoever is of less use than all of them is left out, and changes nothing
    r.note(at(20), Nothing);
    r.note(at(21), Dead);
    assert_eq!([20, 21].map(|n| r.last(at(n))), [None, None]);
    // One that is there already is changed all the same
    r.note(at(9), Dead);
    assert_eq!(r.last(at(9)), Some(Dead));
    r.note(at(21), Dead);
    assert_eq!([9, 21].map(|n| r.last(at(n))), [None, Some(Dead)]);
}

/// A million invented peers that never connect push out none that gave something.
#[test]
fn invented_peers_push_out_nobody_who_gave_a_dict() {
    let mut r = Repute::with([1; 20], 100);
    let good: Vec<_> = (0..100).map(|n| peer(n, 1, 6881)).collect();
    good.iter().for_each(|c| r.note(*c, Last::Dict));
    let before: Vec<_> = good.iter().map(|c| r.last(*c)).collect();
    (0..100_000).for_each(|n| r.note(peer(1000 + n / 200, n as u8, 9), Last::Dead));
    let after: Vec<_> = good.iter().map(|c| r.last(*c)).collect();
    assert_eq!(before, after);
}

#[test]
fn who_gave_a_dict_goes_first_and_who_never_connected_last() {
    let order = [
        Some(Last::Dict),
        Some(Last::Once),
        None,
        Some(Last::Nothing),
        Some(Last::Late),
        Some(Last::Dead),
    ];
    assert!(order.map(turn).is_sorted_by(|a, b| a < b));
}

/// Whoever knew the row of a network could push out others with networks chosen for it.
#[test]
fn the_rows_are_others_in_every_run() {
    let [a, b] = [1, 2].map(|key| Repute::new([key; 20]));
    let differ = (0..100).filter(|n| a.row(peer(*n, 1, 1)) != b.row(peer(*n, 1, 1)));
    assert!(differ.count() > 90);
}
