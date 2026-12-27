//! System calls: socket options, file permissions, the lists of network cards and routes, and the sandbox (SPEC 3, 16.1).
//!
//! The only crate where `unsafe` is allowed. Keep it small: every block says why it is sound, and is reviewed
//! line by line.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod network;
pub mod owner_only;
pub mod sandbox;
#[cfg(feature = "testkit")]
pub mod testkit;
#[cfg(target_os = "linux")]
pub mod udp;
