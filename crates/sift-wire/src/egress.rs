//! What the owner says about the way out, as every crate knows it: that `direct` shows their address, and which addresses
//! must never be seen (SPEC 6.4).

use std::{fmt, net::Ipv4Addr};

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
