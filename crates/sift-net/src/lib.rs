//! The `Transport` trait, the simulator and the ways out (SPEC 3, 6.4). The only crate that may open a
//! socket to the network.

#![forbid(unsafe_code)]

pub mod direct;
pub mod gate;
pub mod guard;
pub mod https;
mod names;
#[cfg(any(test, feature = "sim"))]
pub mod sim;
pub mod socks;
mod system;
pub mod transport;
pub mod wireguard;

pub use names::random;
