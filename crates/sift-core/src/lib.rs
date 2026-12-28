//! Records, derived fields, file identity, malware signals and families (SPEC 5, 7, 8.7), and what the two processes
//! say to each other (SPEC 3). Pure decisions: no files, no sockets, no clock.
//!
//! An info dict becomes a record in one order, which the types hold to: [`info::Unfiltered::parse`] checks it,
//! [`info::Unfiltered::filter`] has the content filter read every string of it, and only the [`info::Cleared`] that
//! comes out of that gives a [`record::Record`]. The keeper gets it over the pipe and checks it once more
//! ([`pipe::ToKeeper`]).

#![forbid(unsafe_code)]

pub mod caught;
pub mod code;
pub mod crowd;
pub mod guess;
pub mod identity;
pub mod info;
pub mod mark;
pub mod nodes;
pub mod pipe;
pub mod record;
pub mod risk;
pub mod routes;
pub mod shape;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
mod text;

/// The version of this Sift, in the three parts that a rule set names the oldest one with that may use it (SPEC 4.3).
pub const VERSION: [u16; 3] = [
    number(env!("CARGO_PKG_VERSION_MAJOR")),
    number(env!("CARGO_PKG_VERSION_MINOR")),
    number(env!("CARGO_PKG_VERSION_PATCH")),
];

const fn number(digits: &str) -> u16 {
    match u16::from_str_radix(digits, 10) {
        Ok(n) => n,
        Err(_) => panic!("a part of the version is over 65535"),
    }
}
