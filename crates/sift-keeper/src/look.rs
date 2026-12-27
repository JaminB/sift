//! The keeper's look at the network cards and routes of this machine (SPEC 6.4). Nothing is sent for it.
//!
//! The crawler cannot do it: its sandbox shows it neither. Each system has its own lists; what they come to is read in the
//! modules below, which are pure and are tested on every system, and judged in [`sift_core::routes`]. No name of a card and
//! no address leaves this file.

#[cfg(any(test, target_os = "linux"))]
mod linux;
#[cfg(any(test, target_os = "macos"))]
mod macos;
#[cfg(any(test, windows))]
mod windows;

use sift_core::routes::{self, Card, Route, Seen};

type Lists = (Vec<Card>, Vec<Route>);

/// A list that changes while it is read is asked for again, so often in all.
const TRIES: usize = 3;

pub struct Looker {
    #[cfg(target_os = "linux")]
    kernel: Option<sift_sys::network::Kernel>,
}

impl Looker {
    /// Before the crawler starts: afterwards the keeper on Linux can open no socket, not even this one to its own kernel.
    pub fn open() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            kernel: sift_sys::network::Kernel::open().ok(),
        }
    }

    pub fn look(&mut self) -> Seen {
        judged(|| self.lists())
    }

    #[cfg(target_os = "linux")]
    fn lists(&mut self) -> Option<Lists> {
        let kernel = self.kernel.as_mut()?;
        linux::lists(|request| kernel.ask(request, linux::MOST).ok())
    }

    #[cfg(target_os = "macos")]
    fn lists(&mut self) -> Option<Lists> {
        use sift_sys::network::{cards, routes};
        macos::lists(&cards().ok()?, &routes().ok()?)
    }

    #[cfg(windows)]
    fn lists(&mut self) -> Option<Lists> {
        use sift_sys::network::{cards, routes, rules};
        windows::lists(&cards().ok()?, &routes().ok()?, &rules().ok()?)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    fn lists(&mut self) -> Option<Lists> {
        None
    }
}

/// A look that fails says that nothing is known. What was seen before does not stand.
fn judged(mut lists: impl FnMut() -> Option<Lists>) -> Seen {
    let lists = (0..TRIES).find_map(|_| lists());
    lists.map_or(Seen::NotKnown, |(cards, routes)| {
        routes::look(&cards, &routes)
    })
}

/// So many bytes from this place on. None beyond the end.
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn part<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

#[cfg(test)]
mod tests;
