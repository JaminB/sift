//! The process that holds the sockets and cannot write a file (SPEC 3, 8.2).

#![forbid(unsafe_code)]

pub mod budget;
pub mod courtesy;
pub mod dial;
pub mod pace;
pub mod queries;
mod window;
