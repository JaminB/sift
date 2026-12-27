use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[test]
fn every_refused_range_ends_where_it_should() {
    // First and last address refused, and their neighbours outside, written out by hand. `None` where the
    // neighbour belongs to another refused range or does not exist.
    for (first, last, before, after) in [
        ("0.0.0.0", "0.255.255.255", None, Some("1.0.0.0")),
        (
            "10.0.0.0",
            "10.255.255.255",
            Some("9.255.255.255"),
            Some("11.0.0.0"),
        ),
        (
            "100.64.0.0",
            "100.127.255.255",
            Some("100.63.255.255"),
            Some("100.128.0.0"),
        ),
        (
            "127.0.0.0",
            "127.255.255.255",
            Some("126.255.255.255"),
            Some("128.0.0.0"),
        ),
        (
            "169.254.0.0",
            "169.254.255.255",
            Some("169.253.255.255"),
            Some("169.255.0.0"),
        ),
        (
            "172.16.0.0",
            "172.31.255.255",
            Some("172.15.255.255"),
            Some("172.32.0.0"),
        ),
        (
            "192.0.0.0",
            "192.0.0.255",
            Some("191.255.255.255"),
            Some("192.0.1.0"),
        ),
        (
            "192.0.2.0",
            "192.0.2.255",
            Some("192.0.1.255"),
            Some("192.0.3.0"),
        ),
        (
            "192.31.196.0",
            "192.31.196.255",
            Some("192.31.195.255"),
            Some("192.31.197.0"),
        ),
        (
            "192.52.193.0",
            "192.52.193.255",
            Some("192.52.192.255"),
            Some("192.52.194.0"),
        ),
        (
            "192.88.99.0",
            "192.88.99.255",
            Some("192.88.98.255"),
            Some("192.88.100.0"),
        ),
        (
            "192.168.0.0",
            "192.168.255.255",
            Some("192.167.255.255"),
            Some("192.169.0.0"),
        ),
        (
            "192.175.48.0",
            "192.175.48.255",
            Some("192.175.47.255"),
            Some("192.175.49.0"),
        ),
        (
            "198.18.0.0",
            "198.19.255.255",
            Some("198.17.255.255"),
            Some("198.20.0.0"),
        ),
        (
            "198.51.100.0",
            "198.51.100.255",
            Some("198.51.99.255"),
            Some("198.51.101.0"),
        ),
        (
            "203.0.113.0",
            "203.0.113.255",
            Some("203.0.112.255"),
            Some("203.0.114.0"),
        ),
        (
            "224.0.0.0",
            "239.255.255.255",
            Some("223.255.255.255"),
            None,
        ),
        ("240.0.0.0", "255.255.255.255", None, None),
    ] {
        assert!(!public(ip(first)), "{first}");
        assert!(!public(ip(last)), "{last}");
        for out in [before, after].into_iter().flatten() {
            assert!(public(ip(out)), "{out}");
        }
    }
}

#[test]
fn the_refused_ranges_are_as_large_as_they_should_be() {
    // Counts the /24 blocks refused, so a wrong prefix or a range left out of the test above shows
    let refused = (0..1u32 << 24)
        .filter(|b| !public(Ipv4Addr::from_bits(b << 8)))
        .count();
    let expected = 3 * 65_536 + 16_384 + 2 * 256 + 4_096 + 8 + 512 + 2 * 1_048_576;
    assert_eq!(refused, expected);
}

#[test]
fn port_zero_and_own_addresses_are_refused() {
    let own = ip("185.10.20.30");
    let filter = Filter::new(vec![own]);
    let near = ip("185.10.20.31");
    assert!(filter.allow(SocketAddrV4::new(near, 6881)).is_some());
    assert!(filter.allow(SocketAddrV4::new(near, 0)).is_none());
    assert!(filter.allow(SocketAddrV4::new(own, 6881)).is_none());
    let open = Filter::new(vec![]);
    assert!(open.allow(SocketAddrV4::new(own, 6881)).is_some());
    assert!(
        open.allow(SocketAddrV4::new(ip("10.0.0.1"), 6881))
            .is_none()
    );
}

#[test]
fn the_compact_form_is_in_network_order() {
    let c = Filter::new(vec![])
        .compact(&[185, 10, 20, 30, 0x1a, 0xe1])
        .unwrap();
    assert_eq!(c.addr(), "185.10.20.30:6881".parse().unwrap());
    assert!(
        Filter::new(vec![])
            .compact(&[192, 168, 1, 1, 0x1a, 0xe1])
            .is_none()
    );
    assert!(
        Filter::new(vec![])
            .compact(&[185, 10, 20, 30, 0, 0])
            .is_none()
    );
}

#[test]
fn debug_shows_no_address() {
    let c = Filter::new(vec![]).compact(&[185, 10, 20, 30, 0x1a, 0xe1]);
    assert_eq!(format!("{c:?}"), "Some(Contact)");
}

#[test]
fn the_filter_for_tests_lets_nobody_but_this_machine_through() {
    let filter = Filter::only_loopback();
    for (to, may) in [
        ("127.0.0.1:1", true),
        ("127.255.255.255:1", true),
        ("127.0.0.1:0", false),
        ("126.255.255.255:1", false),
        ("128.0.0.0:1", false),
        ("185.10.20.30:6881", false),
        ("192.168.1.1:1", false),
        ("0.0.0.0:1", false),
    ] {
        assert_eq!(filter.allow(to.parse().unwrap()).is_some(), may, "{to}");
    }
}
