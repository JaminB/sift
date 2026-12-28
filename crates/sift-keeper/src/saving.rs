//! What to do when a file cannot be saved: one rule for the do-not-fetch set and the record store (SPEC 4.9). A full or
//! failing disk is tried again every 5 s. After a minute the crawl has to end, and Sift with it.

use std::time::Duration;

/// How long after a failed try the next one comes. Each may write a whole file.
pub const AGAIN: Duration = Duration::from_secs(5);
/// How long this may go on. A backup or a virus scanner holds a file for less.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// What the last try changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// It went wrong, for the first time since it last went well.
    Began,
    /// It goes well again.
    Over,
    /// It has gone wrong for too long. Said at every try from then on.
    TooLong,
}

/// How long saving a file has gone wrong.
#[derive(Debug, Default)]
pub struct Failing {
    since: Option<Duration>,
}

impl Failing {
    pub fn is_over(&self) -> bool {
        self.since.is_none()
    }

    /// After each try. `running` is the time since the keeper started.
    pub fn after(&mut self, went_well: bool, running: Duration) -> Option<Turn> {
        if went_well {
            return self.since.take().map(|_| Turn::Over);
        }
        let Some(since) = self.since else {
            self.since = Some(running);
            return Some(Turn::Began);
        };
        (running.saturating_sub(since) >= PATIENCE).then_some(Turn::TooLong)
    }
}

/// Whether it is time for the next try, `since` the last one.
pub fn due(failed: bool, since: Duration, together: Duration) -> bool {
    since >= if failed { AGAIN } else { together }
}

#[cfg(test)]
mod tests;
