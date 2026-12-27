//! The tunnel without its socket and without its driver, for the fuzz targets (SPEC 15): a datagram is handed in, and
//! what would have left is handed back. All of it is the code Sift runs with. What the system would choose at random is
//! chosen here, so that an input does the same again; only the keys of a handshake and the numbers in it are new each time.
//!
//! Built with the feature `sim` only, which the program never has.

use super::{packet::Inner, *};
use sift_wire::egress::Resolver;
use std::net::Ipv4Addr;

/// Where datagrams from nodes go.
pub const PORT: u16 = 0xc000;

/// Keeps what is sent and never has anything to read.
#[derive(Default)]
struct Kept(Mutex<Vec<Vec<u8>>>);

impl Outer for Arc<Kept> {
    fn send(&self, datagram: &[u8]) -> io::Result<()> {
        self.0.lock().unwrap().push(datagram.to_vec());
        Ok(())
    }

    fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn renew(&self) -> io::Result<()> {
        Ok(())
    }

    fn poll_room(&self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
}

/// This end of a tunnel.
pub struct Bench {
    shared: Arc<Shared>,
    kept: Arc<Kept>,
}

impl Bench {
    pub fn new(config: &Tunnel) -> Self {
        let kept = Arc::new(Kept::default());
        let shared = Shared::new(Box::new(kept.clone()), config).expect("random numbers");
        let mut core = shared.core();
        core.own.set_port(PORT);
        core.tcp = Tcp::new(config.address, config.mtu.into(), 7, Instant::now());
        drop(core);
        let shared = Arc::new(shared);
        Self { shared, kept }
    }

    /// A datagram from outside.
    pub fn deliver(&self, datagram: &[u8]) {
        self.shared.received(Ok(datagram));
        let core = self.shared.core();
        assert!(core.plain.iter().all(|b| *b == 0), "not wiped");
        assert!(core.inbox.len() <= INBOX);
    }

    /// Does what is due.
    pub fn turn(&self) {
        self.shared.turn();
    }

    /// Takes what left since it was last asked.
    pub fn left(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.kept.0.lock().unwrap())
    }

    pub fn state(&self) -> State {
        *self.shared.gate.watch().borrow()
    }

    /// The next datagram `recv` would give.
    pub fn recv(&self) -> Option<(SocketAddrV4, Vec<u8>)> {
        self.shared.core().inbox.pop_front()
    }

    /// Begins to connect from `port`, which must be free.
    pub fn connect(&self, to: Contact, port: u16) -> io::Result<Stream> {
        let mut core = self.shared.core();
        let connect = || core.tcp.connect(to.addr(), port);
        let id = self.shared.gate.pass(connect)??;
        let shared = self.shared.clone();
        Ok(Stream { shared, id })
    }

    /// Connections held, those being closed included.
    pub fn connections(&self) -> usize {
        self.shared.core().tcp.len()
    }

    /// Asks for a name from `port`. What is given back gets the answer, once.
    pub fn ask(
        &self,
        server: Resolver,
        name: &Name,
        id: u16,
        port: u16,
    ) -> oneshot::Receiver<Answer> {
        let (tell, told) = oneshot::channel();
        let ask = Ask {
            nth: 1,
            question: Question::with_id(server, name, id),
            tell,
        };
        self.shared.core().asks.insert(port, ask);
        told
    }
}

/// What an IP packet for `own` is to Sift: where from, to which port, and what a UDP one holds. `None` for one it drops.
pub fn read(packet: &[u8], own: Ipv4Addr) -> Option<(SocketAddrV4, u16, Option<&[u8]>)> {
    match packet::read(packet, own) {
        Inner::Udp { from, port, data } => Some((from, port, Some(data))),
        Inner::Tcp { from, port } => Some((from, port, None)),
        Inner::Fragment | Inner::Other => None,
    }
}

/// A UDP packet as Sift makes them.
pub fn udp(from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    packet::udp(from, to, data)
}

#[cfg(test)]
mod tests;
