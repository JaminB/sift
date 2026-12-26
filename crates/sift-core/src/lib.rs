//! Records, derived fields, file identity, malware signals and families (SPEC 5, 7, 8.7). Pure decisions: no
//! files, no sockets, no clock.
//!
//! An info dict becomes a record in one order, which the types hold to: [`info::Unfiltered::parse`] checks it,
//! [`info::Unfiltered::filter`] has the content filter read every string of it, and only the [`info::Cleared`] that
//! comes out of that gives a [`record::Record`].

#![forbid(unsafe_code)]

pub mod guess;
pub mod info;
pub mod record;
mod text;
