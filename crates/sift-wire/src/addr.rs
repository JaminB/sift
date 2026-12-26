//! Which addresses from the network may be contacted (SPEC 12).
//!
//! A DHT node chooses the nodes and peers Sift is told about, so without this check it could aim Sift at a router, a
//! printer or this machine. A [`Contact`] can only be made by [`Filter::allow`], and only a `Contact` can be sent to.

use std::net::{Ipv4Addr, SocketAddrV4};

/// The first address and prefix length of every range that is no ordinary address on the public internet: IANA's
/// IPv4 special-purpose registry, multicast (224/4) and what is reserved (240/4, broadcast included).
const REFUSED: [(Ipv4Addr, u32); 18] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // this network
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // private
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // carrier-grade NAT, Tailscale
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local, cloud metadata services
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // private
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // documentation
    (Ipv4Addr::new(192, 31, 196, 0), 24), // AS112
    (Ipv4Addr::new(192, 52, 193, 0), 24), // AMT
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // 6to4 relays, retired
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // private
    (Ipv4Addr::new(192, 175, 48, 0), 24), // AS112
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved, broadcast
];

/// Whether this is an ordinary address on the public internet.
pub fn public(ip: Ipv4Addr) -> bool {
    !REFUSED
        .iter()
        .any(|(first, prefix)| (ip.to_bits() ^ first.to_bits()) >> (32 - prefix) == 0)
}

/// The address of a node or peer that may be contacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Contact(SocketAddrV4);

impl Contact {
    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }
}

/// Decides what may be contacted. Every parser that reads an address takes one.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    own: Vec<Ipv4Addr>,
}

impl Filter {
    /// `own` are this machine's addresses on the way out, such as the tunnel's: usually private and so refused already,
    /// but a provider may hand out public ones.
    pub fn new(own: Vec<Ipv4Addr>) -> Self {
        Self { own }
    }

    pub fn allow(&self, to: SocketAddrV4) -> Option<Contact> {
        let ok = to.port() != 0 && public(*to.ip()) && !self.own.contains(to.ip());
        ok.then_some(Contact(to))
    }

    /// The compact form of BEP 5: four bytes of address and two of port, both in network order.
    pub fn compact(&self, bytes: &[u8; 6]) -> Option<Contact> {
        let [a, b, c, d, hi, lo] = *bytes;
        let port = u16::from_be_bytes([hi, lo]);
        self.allow(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port))
    }
}

#[cfg(test)]
mod tests {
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
        let open = Filter::default();
        assert!(open.allow(SocketAddrV4::new(own, 6881)).is_some());
        assert!(
            open.allow(SocketAddrV4::new(ip("10.0.0.1"), 6881))
                .is_none()
        );
    }

    #[test]
    fn the_compact_form_is_in_network_order() {
        let c = Filter::default()
            .compact(&[185, 10, 20, 30, 0x1a, 0xe1])
            .unwrap();
        assert_eq!(c.addr(), "185.10.20.30:6881".parse().unwrap());
        assert!(
            Filter::default()
                .compact(&[192, 168, 1, 1, 0x1a, 0xe1])
                .is_none()
        );
        assert!(
            Filter::default()
                .compact(&[185, 10, 20, 30, 0, 0])
                .is_none()
        );
    }
}
