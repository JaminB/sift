//! The process that holds the sockets and cannot write a file (SPEC 3, 8.2).
//!
//! Its standard output is the pipe to the keeper and its standard error goes nowhere, so nothing in here may print.

#![forbid(unsafe_code)]

pub mod budget;
pub mod counts;
pub mod courtesy;
pub mod crawl;
pub mod dial;
pub mod dicts;
pub mod discover;
pub mod fetch;
pub mod judge;
mod keyed;
pub mod open;
pub mod pace;
pub mod panel;
pub mod past;
pub mod peers;
pub mod pipe;
pub mod queries;
pub mod repute;
pub mod retry;
pub mod teller;
pub mod turn;
pub mod usual;
pub mod way_out;
mod window;

use crawl::Host;
use pipe::{Outbox, Stopping, Wishes};
use sift_core::pipe::{Event, Part, Settings, Start};
use sift_filter::{rules::RuleSet, sieve::Sieve};
use sift_sys::sandbox;
use std::{
    future::{Future, pending, poll_fn},
    io,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime},
};
use way_out::Way;

/// Between two tries to open the way out, when the system refuses, as on a machine without a network.
const AGAIN: Duration = Duration::from_secs(10);

/// The crawl, until it is asked to stop. Without a rule set there is none (SPEC 4.9): the keeper starts no crawler then, and
/// one that was started all the same ends at once. The same without the key, the do-not-fetch set or the filter over the
/// stored hashes, when there is a way out. When none was chosen it opens no socket, and says so to whoever wishes for a file.
pub async fn work(mut start: Start, out: Outbox, stopping: Stopping, mut wishes: Wishes) {
    let Some(sieve) = sieve(&start) else {
        return;
    };
    let settings = std::mem::take(&mut start.settings);
    let mut stop = stopping.clone();
    // Whoever wishes for a file meanwhile hears that there is no way out
    let opened = until(
        fetch::serve(None, SystemTime::now, &mut wishes, &out),
        open(settings, &stopping, &out),
    );
    let opened = until(stop.wait(), opened).await.flatten();
    let Some(opened) = opened else { return };
    let Some((way, settings)) = opened else {
        let mut stop = stopping.clone();
        let none = fetch::serve(None, SystemTime::now, &mut wishes, &out);
        until(stop.wait(), none).await;
        return;
    };
    start.settings = settings;
    let crawl = async {
        let (out, stopping, host) = (out.clone(), stopping.clone(), Host::system());
        match &way {
            Way::Wireguard(way) => crawl::run(way.clone(), start, sieve, out, stopping, host).await,
            Way::Direct(way) => crawl::run(way.clone(), start, sieve, out, stopping, host).await,
            Way::Socks(way) => crawl::run(way.clone(), start, sieve, out, stopping, host).await,
        }
    };
    // What is asked for is given up at once when Sift stops, and the crawl ends in its own order
    let mut stop = stopping.clone();
    let beside = async {
        let files = fetch::serve(Some(&way), SystemTime::now, &mut wishes, &out);
        let told = async {
            let _ = way.report(&out).await;
            pending::<()>().await
        };
        until(stop.wait(), until(files, told)).await;
        pending::<()>().await
    };
    until(crawl, beside).await;
}

/// Opens the way out, and gives back what else the settings say. None if none was chosen.
async fn open(
    mut settings: Settings,
    stopping: &Stopping,
    out: &Outbox,
) -> Option<(Way, Settings)> {
    let open = async || way_out::open(&settings, stopping.leave(), sandbox::no_more_sockets).await;
    let way = again_and_again(open, out).await?;
    // Wiped here: the way out has what it needs of them
    (settings.tunnel, settings.proxy) = (None, None);
    Some((way, settings))
}

/// Tries for as long as the system refuses, and tells the keeper once that there is no way out.
async fn again_and_again<T>(open: impl AsyncFn() -> io::Result<T>, out: &Outbox) -> T {
    let mut told = false;
    loop {
        match open().await {
            Ok(opened) => return opened,
            Err(_) if told => {}
            Err(_) => {
                told = true;
                // A keeper that is gone is noticed elsewhere
                let _ = out.event(Event::WayOutLost).await;
            }
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// Runs `work` until it is done, or until `end` is. None if that came first.
async fn until<T>(end: impl Future, work: impl Future<Output = T>) -> Option<T> {
    let (mut end, mut work) = (pin!(end), pin!(work));
    poll_fn(|cx| {
        if end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// The filter, out of the rule set the keeper handed over. The keeper checked who made it.
pub fn sieve(start: &Start) -> Option<Sieve> {
    let rules = RuleSet::load(start.part(Part::Rules)?, sift_core::VERSION).ok()?;
    Some(Sieve::new(Arc::new(rules)))
}

#[cfg(test)]
mod tests;
