//! What the owner says about the way out, as every crate knows it: that `direct` shows their address, which addresses
//! must never be seen (SPEC 6.4), and who is asked for the address of a name (6.5).

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

/// The owner typed that `direct` shows their address. The only way to one is [`Understood::read`], and the `direct` way
/// out does not open without one:
///
/// ```compile_fail,E0423
/// let forged = sift_wire::egress::Understood(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Understood(());

impl Understood {
    pub const WORDS: &str = "my address is visible";

    /// Word for word: no other case, no space around it.
    pub fn read(words: &str) -> Option<Self> {
        (words == Self::WORDS).then_some(Self(()))
    }
}

/// In `direct` mode the keeper looks this often whether a VPN of the system is on, and tells the crawler each time whether
/// packets may leave (SPEC 6.4).
pub const LOOKED: Duration = Duration::from_secs(1);
/// A yes of the keeper is good for this long, from the look on that it comes from. Without another one nothing leaves.
pub const YES_LASTS: Duration = Duration::from_secs(5);

/// An address something can be sent to. Private ones are fine: the owner wrote it, not a stranger.
pub fn usable(a: Ipv4Addr) -> bool {
    a.octets()[0] != 0 && a.octets()[0] < 224
}

/// Who may be asked for the address of a name: inside the tunnel, or by `direct`. Often a private address. The owner's
/// word, not the network's, so it is no `Contact`; a scan in `workspace.rs` looks that only what reads a config makes one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Resolver(SocketAddrV4);

impl Resolver {
    /// None for an address on this machine: a resolver here asks onward by its own way, not by the way out.
    pub fn new(address: Ipv4Addr) -> Option<Self> {
        let fine = usable(address) && !address.is_loopback();
        fine.then(|| Self(SocketAddrV4::new(address, 53)))
    }

    /// For tests with real sockets: only on this machine, and at any port. The program is built without it, and a scan in
    /// `workspace.rs` looks that only tests name it.
    #[cfg(any(test, feature = "testkit"))]
    pub fn only_here(at: SocketAddrV4) -> Self {
        assert!(at.ip().is_loopback(), "tests ask nobody else");
        Self(at)
    }

    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Resolver")
    }
}

/// An address or a prefix. Its text form is the owner's home address, so it is never printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prefix4 {
    network: Ipv4Addr,
    bits: u8,
}

impl Prefix4 {
    /// `bits` may be up to 32. What `address` holds beyond them does not count.
    pub fn new(address: Ipv4Addr, bits: u8) -> Option<Self> {
        let network = Ipv4Addr::from_bits(address.to_bits() & mask(bits)?);
        Some(Self { network, bits })
    }

    /// `192.0.2.7`, or `192.0.2.0/24`.
    pub fn parse(s: &str) -> Option<Self> {
        let (address, bits) = match s.split_once('/') {
            // `parse` alone would take a `+`
            Some((a, b)) => (a, b.bytes().all(|b| b.is_ascii_digit()).then(|| b.parse())?),
            None => (s, Ok(32)),
        };
        Self::new(address.parse().ok()?, bits.ok()?)
    }

    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    pub fn bits(self) -> u8 {
        self.bits
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        Self::new(address, self.bits) == Some(self)
    }
}

fn mask(bits: u8) -> Option<u32> {
    let rest = 32u32.checked_sub(bits.into())?;
    Some(u32::MAX.checked_shl(rest).unwrap_or(0))
}

impl fmt::Debug for Prefix4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Prefix4")
    }
}

#[cfg(test)]
mod tests;
