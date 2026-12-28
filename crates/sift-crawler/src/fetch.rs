//! The files the keeper asks for by HTTPS, since it cannot open a connection (SPEC 6.2, row 8; 6.7). Where they are is
//! written here. The keeper names one of a list, so neither a config nor the pipe can turn this at another host.
//!
//! What comes is anybody's until the keeper has checked its signature.

use crate::{
    pipe::{NotSent, Outbox, Wishes},
    way_out::Way,
};
use sift_core::pipe::{Fetched, Unchecked, Wanted};
use sift_net::https::{self, Failed, File, Got, Host, Named, Tls};
use sift_wire::{
    addr::Filter,
    dns::Name,
    http::{Day, HTTPS, Target},
};
use std::{
    future::pending,
    time::{Duration, SystemTime},
};

/// For one file, redirects included. A rule set of the longest length passes in this at 35 KB a second.
const TIME: Duration = Duration::from_secs(120);

/// The releases of this project, and where GitHub sends whoever asks for a file of one (seen 2026-12-27; the second is the
/// name it had before).
const RELEASES: [&str; 3] = [
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

fn file(what: Wanted) -> File {
    let path = match what {
        Wanted::Rules => "/JaminB/sift/releases/download/rules/rules.bin",
    };
    let host = |name| Host {
        name: Name::new(name).expect("a name"),
        port: HTTPS,
    };
    File {
        hosts: RELEASES.map(host).into(),
        target: Target::new(path).expect("a path"),
        most: what.cap(),
        time: TIME,
    }
}

/// Answers one wish after the other, for ever or until the keeper is gone. Without a way out every answer is
/// [`Fetched::NoWayOut`], and nothing is sent.
pub async fn serve(
    way: Option<&Way>,
    now: impl Fn() -> SystemTime,
    wishes: &mut Wishes,
    out: &Outbox,
) {
    while let Some((what, newer_than)) = wishes.next().await {
        let got = match way {
            None => Err(Fetched::NoWayOut),
            Some(way) => way.fetch(what, newer_than, now()).await,
        };
        if out.fetched(got).await == Err(NotSent::Gone) {
            break;
        }
    }
    pending().await
}

pub(crate) async fn get<T: Named>(
    way: &T,
    tls: &Tls,
    what: Wanted,
    newer_than: Option<Day>,
    filter: &Filter,
) -> Result<Unchecked, Fetched> {
    match https::fetch(way, tls, &file(what), newer_than, filter).await {
        Ok(Got::File(bytes)) => Ok(Unchecked::new(bytes)),
        Ok(Got::NotNewer) => Err(Fetched::NotNewer),
        Err(failed) => Err(why(failed)),
    }
}

fn why(failed: Failed) -> Fetched {
    match failed {
        Failed::Lost => Fetched::Lost,
        Failed::NoAddress => Fetched::NoAddress,
        Failed::Unreachable => Fetched::Unreachable,
        Failed::Slow => Fetched::Slow,
        Failed::Certificate => Fetched::Certificate,
        Failed::Tls => Fetched::Tls,
        Failed::Nonsense => Fetched::Nonsense,
        Failed::TooLarge => Fetched::TooLarge,
        Failed::Refused => Fetched::Refused,
        Failed::Cut => Fetched::Cut,
        Failed::Elsewhere => Fetched::Elsewhere,
        Failed::TooOften => Fetched::TooOften,
    }
}

#[cfg(test)]
mod tests;
