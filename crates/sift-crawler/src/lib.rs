//! The process that holds the sockets and cannot write a file (SPEC 3, 8.2).
//!
//! Its standard output is the pipe to the keeper and its standard error goes nowhere, so nothing in here may print.

#![forbid(unsafe_code)]

pub mod budget;
pub mod courtesy;
pub mod dial;
pub mod discover;
pub mod open;
pub mod pace;
pub mod pipe;
pub mod queries;
pub mod retry;
pub mod way_out;
mod window;

use pipe::{Outbox, Stopping};
use sift_core::pipe::Start;

/// The crawl, which is not built yet: waits until it is asked to stop.
pub async fn work(_start: Start, _out: Outbox, mut stopping: Stopping) {
    stopping.wait().await;
}
