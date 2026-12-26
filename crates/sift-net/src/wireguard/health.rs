//! Whether the tunnel is there. Decisions only: what happened and the time are told.

use crate::gate::State;
use std::time::Duration;
use tokio::time::Instant;

/// So long after something that calls for an answer, with nothing heard, the tunnel is lost. WireGuard answers data with
/// an empty packet after 10 s when it has nothing else to say, tries a new handshake at 15 s and again at 20 s.
pub(super) const SILENT: Duration = Duration::from_secs(20);
/// So long after the socket said it could not send or receive, with nothing heard. One such word proves nothing: anyone
/// can make up the ICMP packet behind it. So there has to be time for a handshake to begin and be answered.
pub(super) const BROKEN: Duration = Duration::from_secs(8);
/// The age of a session at which a new handshake begins, and at which nothing more is sent with it (WireGuard's own).
pub(super) const REKEY: Duration = Duration::from_secs(120);
pub(super) const EXPIRED: Duration = Duration::from_secs(180);
/// Between two handshakes begun (WireGuard's own).
pub(super) const RETRY: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Health {
    ready: bool,
    /// The first thing sent since the last word from the endpoint that it has to answer.
    unanswered: Option<Instant>,
    /// The first error of the socket since the last word from the endpoint.
    broken: Option<Instant>,
    /// When a handshake was last begun.
    began: Option<Instant>,
}

fn since(then: Option<Instant>, now: Instant) -> Option<Duration> {
    then.map(|then| now.saturating_duration_since(then))
}

impl Health {
    /// Data left, or was queued to. An empty packet does not count: nobody answers one.
    pub fn sent_data(&mut self, now: Instant) {
        self.unanswered.get_or_insert(now);
    }

    pub fn began_handshake(&mut self, now: Instant) {
        self.began = Some(now);
        self.unanswered.get_or_insert(now);
    }

    pub fn socket_failed(&mut self, now: Instant) {
        self.broken.get_or_insert(now);
    }

    /// A packet came that only the endpoint can have made.
    pub fn heard(&mut self) {
        self.unanswered = None;
        self.broken = None;
    }

    /// The endpoint answered a handshake: the only way to become ready.
    pub fn answered_handshake(&mut self) {
        self.heard();
        self.ready = true;
    }

    /// `age` is that of the session in use.
    pub fn judge(&mut self, now: Instant, age: Option<Duration>) -> State {
        let silent = since(self.unanswered, now).is_some_and(|t| t >= SILENT);
        let broken = since(self.broken, now).is_some_and(|t| t >= BROKEN);
        if silent || broken || age.is_none_or(|t| t >= EXPIRED) {
            self.ready = false;
        }
        match self.ready {
            true => State::Ready,
            false => State::Lost,
        }
    }

    /// Whether to begin a handshake: to come back, to renew the keys in time also when Sift is quiet, or to find out
    /// whether a socket that complained still works.
    pub fn handshake_due(&self, now: Instant, age: Option<Duration>) -> bool {
        let wanted = !self.ready || self.broken.is_some() || age.is_none_or(|t| t >= REKEY);
        wanted && since(self.began, now).is_none_or(|t| t >= RETRY)
    }
}

#[cfg(test)]
mod tests;
