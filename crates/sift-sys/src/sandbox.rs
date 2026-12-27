//! What the crawler may do, held by the system and not only by Sift's own code (SPEC 3).
//!
//! The crawler reads what strangers send, so it is treated as if one of them already ran it. It keeps its two pipes,
//! sockets, memory, threads, a clock and random numbers.
//!
//! ```text
//! keeper    start()                 Windows: token, job and the rest hold from the first instruction on
//! crawler   enter()                 Linux: before it reads anything, so before any thread and any stranger
//! crawler   no_more_sockets()       Linux, `wireguard` mode: once the one socket is open
//! keeper    no_connections()        Linux: once the crawler runs, which would inherit it
//! ```
//!
//! None of it can be undone by the process it holds, and none of it changes anything outside of these two processes.
//! A part that cannot be put in place is an error, and there is no crawler then. One part is let go: a Linux without
//! Landlock ([`Held::WithoutLandlock`]), where the filter for system calls refuses the same.

use std::{
    fs::File,
    io::{self, PipeReader, PipeWriter},
    path::Path,
    time::Duration,
};

#[cfg(target_os = "linux")]
#[path = "sandbox/linux.rs"]
mod system;
#[cfg(all(unix, not(target_os = "linux")))]
#[path = "sandbox/unix.rs"]
mod system;
#[cfg(windows)]
#[path = "sandbox/windows.rs"]
mod system;

#[cfg(unix)]
#[path = "sandbox/child.rs"]
mod child;
#[cfg(windows)]
use system as child;

/// What the crawler is held by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// Everything that SPEC 3 lists for this system.
    Whole,
    /// Linux: the kernel has no Landlock, or a container keeps it away.
    WithoutLandlock,
}

/// Whether this system holds the crawler in one at all.
pub const THERE: bool = cfg!(any(target_os = "linux", windows));

/// What this system holds the two processes to, for people. True once the crawler has started, since it does not start
/// without.
pub const WORDS: &str = if cfg!(target_os = "linux") {
    "The system lets the crawler open no file and start no program, and lets the keeper open no connection."
} else if cfg!(windows) {
    "The system lets the crawler open none of your files and start no program. It can still read files that every \
     account may read."
} else {
    "Not enforced by the system: only Sift's own code keeps the crawler away from files and programs."
};

/// The crawler's process. Killed when it is dropped, so that no way out leaves one behind.
pub struct Child(child::Child);

/// Starts `program` with one argument as the crawler, and gives the ends of its standard input and output. Its standard
/// error goes nowhere.
///
/// It gets nothing of this process's surroundings: neither the environment nor the directory, and no other open file. The
/// calling thread has to stay for as long as the child is to live: on Linux the child ends with the thread.
pub fn start(program: &Path, argument: &str) -> io::Result<(Child, PipeWriter, PipeReader)> {
    let (input, to) = io::pipe()?;
    let (from, output) = io::pipe()?;
    let nowhere =
        File::options()
            .write(true)
            .open(if cfg!(windows) { "NUL" } else { "/dev/null" })?;
    let child = child::start(program, argument, input, output, nowhere)?;
    Ok((Child(child), to, from))
}

impl Child {
    pub fn is_gone(&mut self) -> bool {
        self.0.is_gone()
    }

    pub fn kill(&mut self) {
        self.0.kill();
    }

    /// Whether the system has halted the whole process, all of its threads at once. Windows does that to one that crashed
    /// by an abort, until its service for crash reports has looked at it. Always false elsewhere.
    pub fn is_frozen(&self) -> bool {
        self.0.is_frozen()
    }

    /// Halts the child, then this process, as Ctrl+Z asks for. Returns when both go on: a crawler in a session of its own
    /// hears nothing of the terminal's keys.
    #[cfg(target_os = "linux")]
    pub fn halt_both(&mut self) {
        self.0.halt_both();
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.kill();
        // Collects what Unix keeps of it. Where it takes longer, the keeper is about to end as well.
        for _ in 0..100 {
            if self.is_gone() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// The crawler gives up what it does not need. The first thing it does: every file that is open beside the three standard
/// ones is closed, and there may be only one thread.
pub fn enter() -> io::Result<Held> {
    system::enter()
}

/// Gives up opening, connecting and binding sockets, and naming an address when sending. What is open goes on. Only Linux
/// can; elsewhere this does nothing.
pub fn no_more_sockets() -> io::Result<()> {
    system::no_more_sockets()
}

/// The keeper gives up opening sockets, in all of its threads. One that listens already still accepts. Only Linux can;
/// elsewhere this does nothing.
///
/// Every process started later inherits this: the crawler must run before. And every socket the keeper needs must be bound
/// and listening before that.
pub fn no_connections() -> io::Result<()> {
    system::no_connections()
}

/// For tests: from now on the kernel says that it does not know these calls.
#[cfg(all(target_os = "linux", feature = "testkit"))]
pub(crate) fn unknown(calls: system::Calls) -> io::Result<()> {
    system::apply(calls, system::ENOSYS, seccompiler::SeccompAction::Allow)
}
