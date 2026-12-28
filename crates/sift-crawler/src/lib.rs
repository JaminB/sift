//! The process that holds the sockets and cannot write a file (SPEC 3, 8.2).
//!
//! Its standard output is the pipe to the keeper and its standard error goes nowhere, so nothing in here may print.

#![forbid(unsafe_code)]

pub mod budget;
pub mod courtesy;
pub mod dial;
pub mod dicts;
pub mod discover;
pub mod fetch;
pub mod open;
pub mod pace;
pub mod panel;
pub mod past;
pub mod peers;
pub mod pipe;
pub mod queries;
pub mod repute;
pub mod retry;
pub mod turn;
pub mod usual;
pub mod way_out;
mod window;

use pipe::{Outbox, Stopping, Wishes};
use sift_core::pipe::{Part, Start};
use sift_filter::{rules::RuleSet, sieve::Sieve};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::SystemTime,
};

/// The crawl, which is not built yet: waits until it is asked to stop. It opens no way out, so a wish for a file is answered
/// with just that. Without a rule set there is none (SPEC 4.9): the
/// keeper starts no crawler then, and one that was started all the same ends at once.
pub async fn work(start: Start, out: Outbox, mut stopping: Stopping, wishes: Wishes) {
    let Some(_sieve) = sieve(&start) else {
        return;
    };
    let mut stop = pin!(stopping.wait());
    let mut files = pin!(fetch::serve(None, SystemTime::now, wishes, &out));
    poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        files.as_mut().poll(cx)
    })
    .await;
}

/// The filter, out of the rule set the keeper handed over. The keeper checked who made it.
pub fn sieve(start: &Start) -> Option<Sieve> {
    let rules = RuleSet::load(start.part(Part::Rules)?, sift_core::VERSION).ok()?;
    Some(Sieve::new(Arc::new(rules)))
}

#[cfg(test)]
mod tests;
