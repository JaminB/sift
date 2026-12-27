//! Whether the way out may be used. Every implementation of `Transport` hands bytes on inside [`Gate::pass`].

use std::{fmt, io, time::Duration};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Sift's packets may leave.
    Ready,
    /// The way out is not there: Sift's packets wait or are dropped, and there is no other way (SPEC 6.4).
    Lost,
}

/// The way out is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lost;

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the way out is lost")
    }
}

impl std::error::Error for Lost {}

impl From<Lost> for io::Error {
    fn from(lost: Lost) -> Self {
        io::Error::new(io::ErrorKind::NetworkDown, lost)
    }
}

/// A loss that lasts, to tell the owner (SPEC 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outage {
    /// Since the loss, or since the start when it was never ready.
    pub lasts: Duration,
    /// What the system says of sending to the other end of the way out, if it complained lately: most likely this machine
    /// has no network. Without it, what Sift sends leaves and nobody answers.
    pub socket: Option<io::ErrorKind>,
    /// The sandbox does not let the socket take another address of this machine. Should that be the reason, only a new
    /// crawler brings the way out back. A tunnel knows it from the first try on, less than 30 s after a loss.
    pub fixed: bool,
}

/// Holds the state. It starts lost: a way out has to prove itself first.
#[derive(Debug)]
pub struct Gate(watch::Sender<State>);

impl Default for Gate {
    fn default() -> Self {
        Self(watch::Sender::new(State::Lost))
    }
}

impl Gate {
    pub fn set(&self, state: State) {
        self.0.send_if_modified(|s| {
            let changed = *s != state;
            *s = state;
            changed
        });
    }

    /// Runs `send` if the way out is there, and holds the state until it is done: once `set(State::Lost)` has returned,
    /// nothing that asked before is still sending. `send` must not wait, and must not set the state.
    pub fn pass<T>(&self, send: impl FnOnce() -> T) -> Result<T, Lost> {
        let state = self.0.borrow();
        (*state == State::Ready).then(send).ok_or(Lost)
    }

    pub fn watch(&self) -> watch::Receiver<State> {
        self.0.subscribe()
    }
}

#[cfg(test)]
mod tests;
