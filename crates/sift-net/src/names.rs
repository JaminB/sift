//! How the ways out that look names up themselves do it (SPEC 6.5): which server is asked, how long and how often, with which
//! id and from which port. The tunnel and `direct` differ only in how a question leaves.

use sift_wire::{
    addr::{Contact, Filter},
    dns::{self, Answer, Name},
    egress::Resolver,
};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};

/// Names looked up at once.
pub(crate) const AT_ONCE: usize = 16;
/// How long a name server has, and how often the list of them is gone through.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(2);
const ROUNDS: usize = 2;
/// Ports drawn for one socket. The ways out use a few hundred of 16,384, and another program seldom more.
const TRIES: usize = 100;

/// Bytes nobody can guess, from the system. For the crawler too: all that Sift sends by chance comes from here (SPEC 6.6).
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::getrandom(&mut out)
        .map_err(|_| io::Error::other("the system gives no random numbers"))?;
    Ok(out)
}

/// Draws one of the ports for passing use, as likely as any other, until `take` finds one that is free. Not left to the
/// system: some hand them out in order, and whoever knows the port has only the 16 bits of the id left to guess.
pub(crate) fn on_a_port<T>(mut take: impl FnMut(u16) -> io::Result<T>) -> io::Result<T> {
    use io::ErrorKind::{AddrInUse, PermissionDenied};
    let mut tries = TRIES;
    loop {
        tries -= 1;
        match take(u16::from_le_bytes(random()?) | 0xc000) {
            // Windows says so of a port that it keeps for itself
            Err(e) if tries > 0 && matches!(e.kind(), AddrInUse | PermissionDenied) => {}
            done => return done,
        }
    }
}

/// One question to one server. Each has an id of its own, also when the same is asked again.
pub(crate) struct Question {
    server: SocketAddrV4,
    id: u16,
    name: Name,
}

impl Question {
    pub fn new(server: Resolver, name: &Name) -> io::Result<Self> {
        Ok(Self::with_id(server, name, u16::from_le_bytes(random()?)))
    }

    /// The fuzz targets choose the id, so that an input does the same again.
    pub fn with_id(server: Resolver, name: &Name, id: u16) -> Self {
        Self {
            server: server.addr(),
            id,
            name: name.clone(),
        }
    }

    pub fn server(&self) -> SocketAddrV4 {
        self.server
    }

    pub fn packet(&self) -> Vec<u8> {
        dns::question(self.id, &self.name)
    }

    /// None if this is not its answer. The real one may still come.
    pub fn answer(&self, from: SocketAddrV4, data: &[u8]) -> Option<Answer> {
        let asked = from == self.server;
        asked.then(|| dns::answer(data, self.id, &self.name))?
    }
}

/// The name servers of a way out.
pub(crate) struct Names {
    servers: Vec<Resolver>,
    free: Semaphore,
}

impl Names {
    pub fn new(servers: Vec<Resolver>) -> Self {
        let free = Semaphore::new(AT_ONCE);
        Self { servers, free }
    }

    /// Those of the name's addresses that `filter` lets through, with this port. `ask` sends a question and waits for its
    /// answer without end; an error of it ends the lookup: the way out was lost, or this machine cannot ask at all.
    pub async fn look_up<F>(
        &self,
        name: &Name,
        port: u16,
        filter: &Filter,
        ask: impl Fn(Question) -> F,
    ) -> io::Result<Vec<Contact>>
    where
        F: Future<Output = io::Result<Answer>>,
    {
        if self.servers.is_empty() {
            let why = "the config names no DNS server";
            return Err(io::Error::new(io::ErrorKind::Unsupported, why));
        }
        let Ok(_place) = self.free.try_acquire() else {
            return Err(io::ErrorKind::QuotaExceeded.into());
        };
        for server in self.servers.repeat(ROUNDS) {
            let asking = ask(Question::new(server, name)?);
            // One that stays silent, or cannot say, gives way to the next
            if let Ok(answer) = timeout(TIMEOUT, asking).await {
                match answer? {
                    Answer::Addresses(all) => return contacts(&all, port, filter),
                    Answer::Nothing => return Err(io::ErrorKind::NotFound.into()),
                    Answer::Failed => {}
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

/// Whoever wrote the answer could aim Sift at a machine in the owner's own network. None left is as good as no address.
fn contacts(all: &[Ipv4Addr], port: u16, filter: &Filter) -> io::Result<Vec<Contact>> {
    let all = all.iter().map(|ip| SocketAddrV4::new(*ip, port));
    let fine: Vec<_> = all.filter_map(|a| filter.allow(a)).collect();
    if fine.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(fine)
}

#[cfg(test)]
pub(crate) mod tests;
