//! What a panic does (SPEC 4.9). In the filter it refuses the one torrent that was being read. In redb, the crate under the
//! record store, it means that the file is damaged, and the file is closed. Anywhere else it ends the process, as it did
//! when the release was built to abort: there a state may be left that nobody thought of.
//!
//! Each process of Sift sets a panic hook that asks [`excused`] and, on a no, ends the process. Only what runs in
//! [`caught`] is excused, only in its own thread, and only for one panic: a second one, out of a `Drop` while the first is
//! cleaned up, would make Rust abort, which can leave a memory dump.
//!
//! This holds no switch: what is caught gives no answer at all, and whoever asked for one has to take that as a no.

// A process built so would end at every torrent that makes the filter panic, and nothing would remember which it was.
#[cfg(panic = "abort")]
compile_error!("the filter needs `panic = \"unwind\"` (SPEC 4.9)");

use sift_wire::wiped::Wiped;
use std::{
    any::Any,
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
};

#[derive(Clone, Copy, PartialEq)]
enum State {
    Outside,
    Inside,
    /// Inside, and a panic is on its way out.
    Falling,
}

thread_local! {
    static STATE: Cell<State> = const { Cell::new(State::Outside) };
}

/// Runs `work`, and gives nothing if it panicked. Whatever `work` was changing is then in no known state: throw it away.
pub fn caught<T>(work: impl FnOnce() -> T) -> Option<T> {
    let before = STATE.replace(State::Inside);
    let done = catch_unwind(AssertUnwindSafe(work));
    STATE.set(before);
    match done {
        Ok(value) => Some(value),
        Err(said) => {
            drop(message(said));
            None
        }
    }
}

/// The text of a panic, which can quote what was being read, to be wiped. The memory it was put together in is out of reach
/// when it had to move to grow: std gives that back as it is.
///
/// That [`caught`] drops it wiped is not tested: looking at memory that was given back takes `unsafe`.
fn message(said: Box<dyn Any + Send>) -> Option<Wiped> {
    let text = said.downcast::<String>().ok()?;
    Some(Wiped::from(text.into_bytes()))
}

/// For the panic hook: whether [`caught`] waits for this panic. If not, the process has to end.
pub fn excused() -> bool {
    // A thread that is ending has no state any more, and is not in the filter
    let was = STATE.try_with(|s| {
        let was = s.get();
        if was == State::Inside {
            s.set(State::Falling);
        }
        was
    });
    was == Ok(State::Inside)
}

#[cfg(test)]
mod tests;
