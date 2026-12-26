//! Whether the way out may be used. Every implementation of `Transport` asks its gate before each byte.

use std::{fmt, io};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Packets may leave.
    Ready,
    /// The way out is not there: nothing leaves, and there is no other way (SPEC 6.4).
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

    pub fn check(&self) -> Result<(), Lost> {
        match *self.0.borrow() {
            State::Ready => Ok(()),
            State::Lost => Err(Lost),
        }
    }

    pub fn watch(&self) -> watch::Receiver<State> {
        self.0.subscribe()
    }
}

#[cfg(test)]
mod tests;
