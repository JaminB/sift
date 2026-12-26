//! At most so many in any one second.

use std::{collections::VecDeque, time::Duration};

const SECOND: Duration = Duration::from_secs(1);

/// The times of the latest ones, as many as one second may hold. However late or jumpy the clock's reader is, no second
/// holds more.
pub struct Window {
    most: usize,
    times: VecDeque<Duration>,
}

impl Window {
    pub fn new(most: u32) -> Self {
        Self {
            most: most.max(1) as usize,
            times: VecDeque::new(),
        }
    }

    /// When there is room again, if there is none now.
    pub fn full(&self, now: Duration) -> Option<Duration> {
        let first = *self.times.front()?;
        let until = first.saturating_add(SECOND);
        (self.times.len() == self.most && now < until).then_some(until)
    }

    pub fn add(&mut self, now: Duration) {
        if self.times.len() == self.most {
            self.times.pop_front();
        }
        self.times.push_back(now);
    }
}

#[cfg(test)]
mod tests;
