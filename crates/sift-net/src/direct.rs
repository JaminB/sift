//! The `direct` way out (SPEC 6.4): the system's sockets and its default route, so the owner's own address, or that of a
//! VPN the system runs.
//!
//! It does not fail closed. Sift asks the system every [`EVERY`], and when something could not be sent, which address its
//! packets would leave from. None is a loss, and so is another one than before, though a short one: what was open is broken.
//! Between two looks packets go wherever the system sends them.

use crate::{
    gate::{Lost, State},
    system::{Look, Stream, System, look},
    transport::Transport,
};
use sift_wire::{addr::Contact, egress::Understood};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout},
};

/// How often the system is asked for the way out.
const EVERY: Duration = Duration::from_secs(2);
/// Between two looks, however much goes wrong: whoever names peers can make it go wrong.
const PAUSE: Duration = Duration::from_millis(100);

/// Dropping it ends everything.
pub struct Direct {
    system: Arc<System>,
    looking: JoinHandle<()>,
}

impl Direct {
    /// Opens the socket for datagrams and sends nothing. Ready if the system has a way to the network, else as soon as it
    /// has one.
    pub async fn open(_: Understood) -> io::Result<Self> {
        Self::over(look).await
    }

    async fn over(mut look: impl FnMut() -> Look + Send + 'static) -> io::Result<Self> {
        let system = Arc::new(System::open().await?);
        let mut own = None;
        follow(&system, &mut own, look());
        let looking = tokio::spawn({
            let system = system.clone();
            async move {
                loop {
                    sleep(PAUSE).await;
                    // Whichever comes first
                    let _ = timeout(EVERY - PAUSE, system.trouble()).await;
                    follow(&system, &mut own, look());
                }
            }
        });
        Ok(Self { system, looking })
    }
}

/// `own` is the address that packets leave from; none while the way out is lost.
fn follow(system: &System, own: &mut Option<Ipv4Addr>, seen: Look) {
    let now = after(*own, seen);
    if now == *own {
        return;
    }
    if own.is_some() {
        system.lose();
    }
    if now.is_some() {
        system.ready();
    }
    *own = now;
}

fn after(own: Option<Ipv4Addr>, seen: Look) -> Option<Ipv4Addr> {
    match seen {
        Look::From(address) => Some(address),
        Look::Nowhere => None,
        Look::Unknown => own,
    }
}

impl Transport for Direct {
    type Stream = Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.system.send(to.addr(), packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        self.system.recv().await
    }

    async fn connect(&self, to: Contact) -> io::Result<Stream> {
        self.system.connect(to.addr()).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.system.state()
    }

    fn stop(&self) {
        self.system.stop();
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.looking.abort();
        self.system.stop();
    }
}

#[cfg(test)]
mod tests;
