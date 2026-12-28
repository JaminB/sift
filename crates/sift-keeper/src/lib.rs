//! The process that holds the files and the loopback API, and cannot open a connection (SPEC 3, 9).

#![forbid(unsafe_code)]

pub mod config;
pub mod crawler;
pub mod deny;
pub mod files;
pub mod log;
mod look;
pub mod places;
pub mod records;
pub mod rules;
pub mod run;
pub mod saving;
pub mod setup;
pub mod shape;
pub mod sign;
mod storing;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
