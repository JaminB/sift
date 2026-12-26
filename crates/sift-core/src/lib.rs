//! Records, derived fields, file identity, malware signals and families (SPEC 5, 7, 8.7), and what the two processes
//! say to each other (SPEC 3). Pure decisions: no files, no sockets, no clock.

#![forbid(unsafe_code)]

pub mod mark;
pub mod pipe;
pub mod record;
