//! The process that holds the files and the loopback API, and cannot open a connection (SPEC 3, 9).

#![forbid(unsafe_code)]

pub mod config;
pub mod crawler;
pub mod deny;
pub mod files;
pub mod log;
pub mod places;
pub mod rules;
pub mod run;
pub mod setup;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
