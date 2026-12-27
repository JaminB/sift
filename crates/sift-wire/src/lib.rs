//! Bencode, KRPC, peer messages, DNS answers, SOCKS5 and the WireGuard config: bytes in, values out. No sockets and no clock (SPEC 6.2, 6.3, 12).

#![forbid(unsafe_code)]

pub mod addr;
pub mod bencode;
pub mod dns;
pub mod egress;
#[cfg(not(feature = "testkit"))]
mod encode;
#[cfg(feature = "testkit")]
pub mod encode;
pub mod id;
pub mod krpc;
pub mod peer;
pub mod socks;
pub mod tunnel;
pub mod wiped;
