//! The `direct` way out (SPEC 6.4): the system's sockets and its default route, so the owner's own address, or that of a
//! VPN the system runs.
//!
//! It does not fail closed. Sift asks the system every [`EVERY`], and when something could not be sent, which address its
//! packets would leave from. None is a loss, and so is another one than before, though a short one: what was open is broken.
//! Between two looks packets go wherever the system sends them.

use crate::{
    gate::{Lost, Outage, State},
    names::{Names, Question},
    system::{Look, Stream, System, look},
    transport::{Inspect, Transport},
};
use sift_wire::{
    addr::{Contact, Filter},
    dns::{Answer, Name},
    egress::{Resolver, Understood},
};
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
    names: Names,
    own: watch::Receiver<Option<Ipv4Addr>>,
    looking: JoinHandle<()>,
}

impl Direct {
    /// Opens the socket for datagrams and sends nothing. Ready if the system has a way to the network, else as soon as it
    /// has one. Without `dns` no name can be looked up.
    pub async fn open(_: Understood, dns: Option<Resolver>) -> io::Result<Self> {
        Self::over(look, dns.into_iter().collect()).await
    }

    async fn over(
        mut look: impl FnMut() -> Look + Send + 'static,
        dns: Vec<Resolver>,
    ) -> io::Result<Self> {
        let system = Arc::new(System::open().await?);
        let (tell, own) = watch::channel(None);
        follow(&system, &tell, look());
        let looking = tokio::spawn({
            let system = system.clone();
            async move {
                loop {
                    sleep(PAUSE).await;
                    // Whichever comes first
                    let _ = timeout(EVERY - PAUSE, system.trouble()).await;
                    follow(&system, &tell, look());
                }
            }
        });
        Ok(Self {
            system,
            names: Names::new(dns),
            own,
            looking,
        })
    }

    /// The address of this machine that packets leave from, by the last look; none while there is no way out. It is there
    /// before the state says `Ready`. The filter of addresses needs it (SPEC 12): on a machine with a public address a node
    /// could name Sift itself.
    pub fn own(&self) -> watch::Receiver<Option<Ipv4Addr>> {
        self.own.clone()
    }

    /// Asks the owner's name server, and nobody else, for the IPv4 addresses of a name: it has 2 s, twice. Each question
    /// has a socket of its own, never that of the DHT, and a loss closes it at once. The addresses are a stranger's claim:
    /// only those that `filter` lets through come back, with this port.
    pub async fn resolve(
        &self,
        name: &Name,
        port: u16,
        filter: &Filter,
    ) -> io::Result<Vec<Contact>> {
        let ask = |question| self.ask(question);
        self.names.look_up(name, port, filter, ask).await
    }

    async fn ask(&self, question: Question) -> io::Result<Answer> {
        let answer = |from, data: &[u8]| question.answer(from, data);
        let (server, packet) = (question.server(), question.packet());
        self.system.ask(server, &packet, answer).await
    }

    /// How long this way out has been lost, and what the system says of it. `None` while it is there.
    pub fn outage(&self) -> Option<Outage> {
        self.system.outage()
    }
}

/// `own` is the address that packets leave from; none while the way out is lost.
fn follow(system: &System, own: &watch::Sender<Option<Ipv4Addr>>, seen: Look) {
    let before = *own.borrow();
    let now = after(before, seen);
    let tell = || own.send_if_modified(|own| std::mem::replace(own, now) != now);
    if let Look::Nowhere(why) = seen {
        system.lose(Some(why));
        tell();
    } else if now != before {
        if before.is_some() {
            system.lose(None);
        }
        tell();
        system.ready();
    }
}

fn after(own: Option<Ipv4Addr>, seen: Look) -> Option<Ipv4Addr> {
    match seen {
        Look::From(address) => Some(address),
        Look::Nowhere(_) => None,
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

    fn inspect(&self, by: Inspect) {
        self.system.inspect(by);
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.looking.abort();
        self.system.stop();
    }
}

#[cfg(test)]
pub(crate) mod tests;
