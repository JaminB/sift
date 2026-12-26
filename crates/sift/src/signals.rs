//! Ctrl+C and the other ways a system asks a program to end.

use std::{future::poll_fn, io, thread};

/// Calls `then` for each of them, from a thread of its own. From here on none of them ends the process by itself.
pub fn each(then: impl Fn() + Send + 'static) -> io::Result<()> {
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
                poll_fn(|cx| signals.poll(cx)).await;
                then();
            }
        });
    };
    thread::Builder::new()
        .name("signals".to_owned())
        .spawn(run)?;
    Ok(())
}

macro_rules! signals {
    ($($name:ident: $of:ty = $new:expr,)*) => {
        struct Signals { $($name: $of,)* }

        impl Signals {
            fn new() -> io::Result<Self> {
                Ok(Self { $($name: $new?,)* })
            }

            fn poll(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
                // Each is polled, so that each wakes this task
                let mut came = false;
                $(came |= self.$name.poll_recv(cx).is_ready();)*
                if came { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
            }
        }
    };
}

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
#[cfg(unix)]
signals! {
    interrupt: Signal = signal(SignalKind::interrupt()),
    terminate: Signal = signal(SignalKind::terminate()),
    hangup: Signal = signal(SignalKind::hangup()),
}

// After the last three Windows ends the process within seconds whatever it does
#[cfg(windows)]
use tokio::signal::windows as win;
#[cfg(windows)]
signals! {
    ctrl_c: win::CtrlC = win::ctrl_c(),
    ctrl_break: win::CtrlBreak = win::ctrl_break(),
    close: win::CtrlClose = win::ctrl_close(),
    logoff: win::CtrlLogoff = win::ctrl_logoff(),
    shutdown: win::CtrlShutdown = win::ctrl_shutdown(),
}
