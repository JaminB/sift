//! Which addresses from the network may be contacted (SPEC 12).
//!
//! A DHT node chooses the nodes and peers Sift is told about, so without this check it could aim Sift at a router, a
//! printer or this machine. A [`Contact`] can only be made by [`Filter::allow`], and only a `Contact` may be the
//! destination of a packet to a node or peer. What the owner configured (a tunnel's endpoint, its DNS) is no contact and
//! needs a type of its own: those addresses are often private.

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
};

/// The first address and prefix length of every range that is no ordinary address on the public internet: IANA's
/// IPv4 special-purpose registry, multicast (224/4) and what is reserved (240/4, broadcast included).
pub const REFUSED: [(Ipv4Addr, u32); 18] = [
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
fn public(ip: Ipv4Addr) -> bool {
    !REFUSED
        .iter()
        .any(|(first, prefix)| (ip.to_bits() ^ first.to_bits()) >> (32 - prefix) == 0)
}

/// The address of a node or peer that may be contacted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Contact(SocketAddrV4);

impl Contact {
    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }
}

impl fmt::Debug for Contact {
    /// Without the address: none may reach a log (SPEC 11).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Contact")
    }
}

/// Decides what may be contacted. Every parser that reads an address takes one. It has no default, so leaving out this
/// machine's own addresses is something a caller has to write down.
#[derive(Clone)]
pub struct Filter {
    own: Vec<Ipv4Addr>,
    /// See [`Filter::only_loopback`].
    #[cfg(any(test, feature = "testkit"))]
    only_loopback: bool,
}

impl Filter {
    /// `own` are this machine's addresses on the way out, such as the tunnel's: usually private and so refused already,
    /// but a provider may hand out public ones.
    pub fn new(own: Vec<Ipv4Addr>) -> Self {
        Self {
            own,
            #[cfg(any(test, feature = "testkit"))]
            only_loopback: false,
        }
    }

    /// For tests with real sockets: this machine itself and nobody else, where a filter otherwise lets everybody through
    /// but this machine. The program is built without it, and a scan in `workspace.rs` looks that only tests name it.
    #[cfg(any(test, feature = "testkit"))]
    pub fn only_loopback() -> Self {
        Self {
            own: vec![],
            only_loopback: true,
        }
    }

    fn may(&self, ip: Ipv4Addr) -> bool {
        #[cfg(any(test, feature = "testkit"))]
        if self.only_loopback {
            return ip.is_loopback();
        }
        public(ip)
    }

    pub fn allow(&self, to: SocketAddrV4) -> Option<Contact> {
        let ok = to.port() != 0 && self.may(*to.ip()) && !self.own.contains(to.ip());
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
mod tests;
