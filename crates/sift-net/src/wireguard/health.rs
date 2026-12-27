//! Whether the tunnel is there. Decisions only: what happened and the time are told.

use crate::gate::State;
use std::{io::ErrorKind, time::Duration};
use tokio::time::Instant;

/// So long after something that calls for an answer, with nothing heard, a new handshake begins. WireGuard answers data
/// with an empty packet after 10 s when it has nothing else to say, so by now one was lost, or the endpoint was started
/// again and knows no session.
pub(super) const ASK: Duration = Duration::from_secs(15);
/// And so long after it the tunnel is lost. Two handshakes had 5 s each to be answered.
pub(super) const SILENT: Duration = Duration::from_secs(25);
/// So long after the socket said it could not send or receive, with nothing heard. One such word proves nothing: anyone
/// can make up the ICMP packet behind it. So there has to be time for a handshake to begin and be answered.
pub(super) const BROKEN: Duration = Duration::from_secs(8);
/// The age of a session at which a new handshake begins, and at which nothing more is sent with it (WireGuard's own).
pub(super) const REKEY: Duration = Duration::from_secs(120);
pub(super) const EXPIRED: Duration = Duration::from_secs(180);
/// Between two handshakes, begun or leaving (WireGuard's own). A socket without room keeps the last one back.
pub(super) const RETRY: Duration = Duration::from_secs(5);

/// While the tunnel is lost, how often the socket is tied to this machine's address anew: the machine may have got another
/// one. Not for every handshake: an endpoint that is busy first answers with a cookie, which counts for one source port.
pub(super) const RENEW: Duration = Duration::from_secs(20);

/// A loss of the tunnel that lasts, to tell the owner (SPEC 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outage {
    /// Since the loss, or since the start when it was never ready.
    pub lasts: Duration,
    /// What the system says of sending to the endpoint, if it complained lately: most likely this machine has no network.
    /// Without it, what Sift sends leaves and the endpoint does not answer.
    pub socket: Option<ErrorKind>,
    /// The sandbox does not let the socket take another address of this machine. Should that be the reason, only a new
    /// crawler brings the tunnel back. Known from the first try on, less than 30 s after a loss.
    pub fixed: bool,
}

pub(super) struct Health {
    /// Since when it is lost.
    lost: Option<Instant>,
    /// The first thing sent since the last word from the endpoint that it has to answer.
    unanswered: Option<Instant>,
    /// The first error of the socket since the last word from the endpoint.
    broken: Option<Instant>,
    /// The last one.
    failed: Option<(Instant, ErrorKind)>,
    /// When a handshake was last begun.
    began: Option<Instant>,
    /// When one last left.
    left: Option<Instant>,
    /// When the socket was last tied to an address.
    tied: Instant,
    /// It may not be again.
    fixed: bool,
}

fn since(then: Option<Instant>, now: Instant) -> Option<Duration> {
    then.map(|then| now.saturating_duration_since(then))
}

impl Health {
    /// Not ready yet, with a socket just opened.
    pub fn new(now: Instant) -> Self {
        Self {
            lost: Some(now),
            unanswered: None,
            broken: None,
            failed: None,
            began: None,
            left: None,
            tied: now,
            fixed: false,
        }
    }

    /// Data left, or was queued to. An empty packet does not count: nobody answers one.
    pub fn sent_data(&mut self, now: Instant) {
        self.unanswered.get_or_insert(now);
    }

    pub fn began_handshake(&mut self, now: Instant) {
        self.began = Some(now);
        self.unanswered.get_or_insert(now);
    }

    pub fn handshake_left(&mut self, now: Instant) {
        self.left = Some(now);
    }

    /// Whether another handshake may begin.
    pub fn rested(&self, now: Instant) -> bool {
        let over = |then| since(then, now).is_none_or(|t| t >= RETRY);
        over(self.began) && over(self.left)
    }

    pub fn socket_failed(&mut self, now: Instant, why: ErrorKind) {
        self.broken.get_or_insert(now);
        self.failed = Some((now, why));
    }

    /// The socket may not be tied to another address. That is no complaint about the network, and asking again is no use.
    pub fn socket_fixed(&mut self) {
        self.fixed = true;
    }

    /// A packet came that only the endpoint can have made.
    pub fn heard(&mut self) {
        self.unanswered = None;
        self.broken = None;
    }

    /// The endpoint answered a handshake: the only way to become ready.
    pub fn answered_handshake(&mut self) {
        self.heard();
        self.lost = None;
    }

    /// `age` is that of the session in use.
    pub fn judge(&mut self, now: Instant, age: Option<Duration>) -> State {
        let silent = since(self.unanswered, now).is_some_and(|t| t >= SILENT);
        let broken = since(self.broken, now).is_some_and(|t| t >= BROKEN);
        if silent || broken || age.is_none_or(|t| t >= EXPIRED) {
            self.lost.get_or_insert(now);
        }
        match self.lost {
            None => State::Ready,
            Some(_) => State::Lost,
        }
    }

    pub fn outage(&self, now: Instant) -> Option<Outage> {
        let lately = |(then, _): &(Instant, _)| now.saturating_duration_since(*then) < RENEW;
        Some(Outage {
            lasts: since(self.lost, now)?,
            socket: self.failed.filter(lately).map(|(_, why)| why),
            fixed: self.fixed,
        })
    }

    /// Whether to tie the socket to this machine's address again, right before a handshake that began now. Asking counts
    /// as doing it.
    pub fn socket_due(&mut self, now: Instant) -> bool {
        let old = now.saturating_duration_since(self.tied) >= RENEW;
        let due = !self.fixed && self.lost.is_some() && self.began == Some(now) && old;
        if due {
            self.tied = now;
        }
        due
    }

    /// Whether to begin a handshake: to come back, to renew the keys in time also when Sift is quiet, or to find out
    /// whether a socket that complained or an endpoint that is silent still works.
    pub fn handshake_due(&self, now: Instant, age: Option<Duration>) -> bool {
        let silent = since(self.unanswered, now).is_some_and(|t| t >= ASK);
        let wanted = self.lost.is_some()
            || self.broken.is_some()
            || silent
            || age.is_none_or(|t| t >= REKEY);
        wanted && self.rested(now)
    }
}

#[cfg(test)]
mod tests;
