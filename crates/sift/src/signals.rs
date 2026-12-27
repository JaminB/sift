//! Ctrl+C and the other ways a system asks a program to end.

use sift_keeper::crawler::Stopper;
use std::{future::poll_fn, io, thread};

/// How much time the system leaves.
#[derive(Debug, Clone, Copy)]
pub enum Ask {
    Stop,
    /// Windows ends the process 5 s later, whatever it does.
    #[cfg_attr(not(windows), allow(dead_code))]
    Now,
    /// Ctrl+Z. The crawler is out of reach of the terminal (`sift_sys::sandbox`), so the keeper has to halt it.
    #[cfg(target_os = "linux")]
    Halt,
}

/// Calls `then` for each of them, from a thread of its own. From here on none of them ends the process by itself.
pub fn each(then: impl Fn(Ask) + Send + 'static) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut signals = {
        let _inside = runtime.enter();
        Signals::new()?
    };
    let run = move || {
        runtime.block_on(async {
            loop {
                then(poll_fn(|cx| signals.poll(cx)).await);
            }
        });
    };
    thread::Builder::new()
        .name("signals".to_owned())
        .spawn(run)?;
    Ok(())
}

/// In the keeper: each of them ends the crawler, and with it the keeper.
pub fn stop(stopper: Stopper) -> io::Result<()> {
    each(move |how| match how {
        Ask::Stop => stopper.stop(),
        Ask::Now => stopper.stop_now(),
        #[cfg(target_os = "linux")]
        Ask::Halt => stopper.halt(),
    })
}

macro_rules! signals {
    ($($(#[$on:meta])* $name:ident: $of:ty = $new:expr => $ask:expr,)*) => {
        struct Signals { $($(#[$on])* $name: $of,)* }

        impl Signals {
            fn new() -> io::Result<Self> {
                Ok(Self { $($(#[$on])* $name: $new?,)* })
            }

            fn poll(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Ask> {
                // One that is not reached because an earlier one came is polled on the next call. Only a call that found
                // nothing has to have left word with each, and it has.
                $($(#[$on])* if self.$name.poll_recv(cx).is_ready() { return std::task::Poll::Ready($ask); })*
                std::task::Poll::Pending
            }
        }
    };
}

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
#[cfg(unix)]
signals! {
    interrupt: Signal = signal(SignalKind::interrupt()) => Ask::Stop,
    terminate: Signal = signal(SignalKind::terminate()) => Ask::Stop,
    hangup: Signal = signal(SignalKind::hangup()) => Ask::Stop,
    // SIGTSTP, which has this number on every Linux that Sift is built for
    #[cfg(target_os = "linux")]
    halt: Signal = signal(SignalKind::from_raw(20)) => Ask::Halt,
}

#[cfg(windows)]
use tokio::signal::windows as win;
#[cfg(windows)]
signals! {
    close: win::CtrlClose = win::ctrl_close() => Ask::Now,
    logoff: win::CtrlLogoff = win::ctrl_logoff() => Ask::Now,
    shutdown: win::CtrlShutdown = win::ctrl_shutdown() => Ask::Now,
    ctrl_c: win::CtrlC = win::ctrl_c() => Ask::Stop,
    ctrl_break: win::CtrlBreak = win::ctrl_break() => Ask::Stop,
}
