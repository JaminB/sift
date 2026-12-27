//! Connections inside the tunnel, on a TCP of Sift's own (smoltcp).

use super::link::Link;
use crate::gate::Lost;
use sift_wire::wiped::wipe;
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{RecvError, Socket, SocketBuffer, State},
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::ReadBuf, time::Instant};

/// Open at once, those being closed included (SPEC 6.4).
pub const MAX_CONNECTIONS: usize = 512;
/// What a peer may send ahead. At a round trip of 0.3 s that is 430 KB a second, enough for the 4 MiB of the largest
/// info dict in the 15 s a fetch may take (SPEC 13). Used only as far as a peer fills it.
const RECEIVE: usize = 128 * 1024;
/// Sift sends a handshake and requests, never more than about 2 KB at once.
const SEND: usize = 4 * 1024;
/// How long a connection Sift is done with may take to close in good order. Then it is reset.
const LINGER: Duration = Duration::from_secs(2);

pub(super) struct Tcp {
    iface: Interface,
    sockets: SocketSet<'static>,
    /// By number, in the order they were opened.
    conns: BTreeMap<u64, Conn>,
    /// Each has a port of its own on this side.
    ports: BTreeMap<u16, u64>,
    own: Ipv4Addr,
    count: u64,
    start: Instant,
}

struct Conn {
    handle: SocketHandle,
    port: u16,
    remote: SocketAddrV4,
    /// When Sift was done with it.
    left: Option<Instant>,
}

impl Tcp {
    pub fn new(own: Ipv4Addr, mtu: usize, seed: u64, start: Instant) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        // For the first sequence numbers
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut Shape(mtu), smoltcp::time::Instant::ZERO);
        iface.update_ip_addrs(|all| {
            all.push(IpCidr::new(IpAddress::Ipv4(own), 32))
                .expect("room for one address")
        });
        let route = iface.routes_mut().add_default_ipv4_route(own);
        route.expect("room for one route");
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            conns: BTreeMap::new(),
            ports: BTreeMap::new(),
            own,
            count: 0,
            start,
        }
    }

    pub fn uses(&self, port: u16) -> bool {
        self.ports.contains_key(&port)
    }

    #[cfg(any(test, feature = "sim"))]
    pub fn len(&self) -> usize {
        self.conns.len()
    }

    #[cfg(test)]
    pub fn ports(&self) -> Vec<u16> {
        self.ports.keys().copied().collect()
    }

    /// Whether a segment from there to this port belongs to a connection. Nothing else gets as far as the stack, so
    /// a stranger's packet is neither read by it nor answered.
    pub fn knows(&self, from: SocketAddrV4, port: u16) -> bool {
        let id = self.ports.get(&port);
        id.and_then(|id| self.conns.get(id))
            .is_some_and(|c| c.remote == from)
    }

    /// Begins to connect from `port`, which must be free.
    pub fn connect(&mut self, remote: SocketAddrV4, port: u16) -> io::Result<u64> {
        if self.conns.len() >= MAX_CONNECTIONS {
            // One that is only being closed makes way
            let closing = self.conns.iter().find(|(_, c)| c.left.is_some());
            let id = closing.map(|(id, _)| *id);
            self.remove(id.ok_or(io::ErrorKind::QuotaExceeded)?);
        }
        let buffer = |n| SocketBuffer::new(vec![0; n]);
        let mut socket = Socket::new(buffer(RECEIVE), buffer(SEND));
        // Sift writes whole messages
        socket.set_nagle_enabled(false);
        let there = (IpAddress::Ipv4(*remote.ip()), remote.port());
        let here = (IpAddress::Ipv4(self.own), port);
        socket
            .connect(self.iface.context(), there, here)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        self.count += 1;
        let conn = Conn {
            handle: self.sockets.add(socket),
            port,
            remote,
            left: None,
        };
        self.conns.insert(self.count, conn);
        self.ports.insert(port, self.count);
        Ok(self.count)
    }

    fn remove(&mut self, id: u64) {
        let Some(conn) = self.conns.remove(&id) else {
            return;
        };
        self.ports.remove(&conn.port);
        let socket = self.sockets.get_mut::<Socket>(conn.handle);
        drain(socket);
        // Wakes whoever waits
        socket.abort();
        self.sockets.remove(conn.handle);
    }

    /// Every connection ends here and now, without a word to the other side.
    pub fn break_off(&mut self) {
        while let Some((id, _)) = self.conns.first_key_value() {
            self.remove(*id);
        }
    }

    /// Without it the way out was lost since it was opened: nothing else takes one away that is in use.
    fn socket(&mut self, id: u64) -> Result<&mut Socket<'static>, Lost> {
        let conn = self.conns.get(&id).ok_or(Lost)?;
        Ok(self.sockets.get_mut(conn.handle))
    }

    pub fn poll_open(&mut self, id: u64, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let socket = self.socket(id)?;
        match socket.state() {
            State::SynSent | State::SynReceived => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            State::Closed => Poll::Ready(Err(io::ErrorKind::ConnectionRefused.into())),
            _ => Poll::Ready(Ok(())),
        }
    }

    /// What was read is wiped here: it may be part of an info dict the filter refuses (SPEC 4.1).
    pub fn poll_read(
        &mut self,
        id: u64,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let socket = self.socket(id)?;
        let before = buf.remaining();
        // Twice when the bytes lie at the end and at the start of the memory
        while buf.remaining() > 0 && socket.can_recv() {
            let read = socket.recv(|bytes| {
                let n = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..n]);
                wipe(&mut bytes[..n]);
                (n, ())
            });
            read.map_err(|_| io::ErrorKind::ConnectionReset)?;
        }
        if buf.remaining() < before || before == 0 {
            return Poll::Ready(Ok(()));
        }
        match socket.recv(|_| (0, ())) {
            Ok(()) => {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Err(RecvError::Finished) => Poll::Ready(Ok(())),
            Err(RecvError::InvalidState) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
        }
    }

    pub fn poll_write(
        &mut self,
        id: u64,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let socket = self.socket(id)?;
        if !socket.may_send() {
            let kind = match socket.state() {
                State::Closed => io::ErrorKind::ConnectionReset,
                // Sift said that it was done
                _ => io::ErrorKind::BrokenPipe,
            };
            return Poll::Ready(Err(kind.into()));
        }
        let sent = socket
            .send_slice(data)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        if sent == 0 && !data.is_empty() {
            socket.register_send_waker(cx.waker());
            return Poll::Pending;
        }
        Poll::Ready(Ok(sent))
    }

    pub fn check(&mut self, id: u64) -> io::Result<()> {
        Ok(self.socket(id).map(drop)?)
    }

    /// Sift writes nothing more.
    pub fn shutdown(&mut self, id: u64) -> io::Result<()> {
        self.socket(id)?.close();
        Ok(())
    }

    /// Sift is done with it. Closes in good order; [`Tcp::send`] resets it when something is still unread.
    pub fn leave(&mut self, id: u64, now: Instant) {
        let Ok(socket) = self.socket(id) else { return };
        match socket.state() {
            // Nothing the other side would have to know
            State::SynSent | State::Closed | State::TimeWait => return self.remove(id),
            _ => socket.close(),
        }
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.left = Some(now);
        }
    }

    fn time(&self, now: Instant) -> smoltcp::time::Instant {
        let since = now.saturating_duration_since(self.start);
        smoltcp::time::Instant::from_micros(since.as_micros() as i64)
    }

    /// Takes in a segment that [`Tcp::knows`]. An answer may go out at once, so only inside `Gate::pass`.
    pub fn receive(&mut self, packet: &[u8], link: &mut Link, now: Instant) {
        let mut device = Port {
            packet: Some(packet),
            link,
            now,
        };
        let time = self.time(now);
        self.iface
            .poll_ingress_single(time, &mut device, &mut self.sockets);
    }

    /// Sends what is due, and clears away what has ended. Only inside `Gate::pass`.
    pub fn send(&mut self, link: &mut Link, now: Instant) {
        let left: Vec<_> = self
            .conns
            .iter()
            .filter_map(|(id, c)| Some((*id, c.handle, c.left?)))
            .collect();
        for (_, handle, since) in &left {
            let socket = self.sockets.get_mut::<Socket>(*handle);
            // Nobody reads this any more
            if socket.can_recv() || now.saturating_duration_since(*since) >= LINGER {
                drain(socket);
                socket.abort();
            }
        }
        let time = self.time(now);
        let mut device = Port {
            packet: None,
            link,
            now,
        };
        while self.iface.poll_egress(time, &mut device, &mut self.sockets)
            == PollResult::SocketStateChanged
        {}
        for (id, handle, _) in left {
            let state = self.sockets.get::<Socket>(handle).state();
            if matches!(state, State::Closed | State::TimeWait) {
                self.remove(id);
            }
        }
    }

    /// When the stack has something to send, if nothing happens before. A connection that lingers is not part of it: the
    /// tunnel's own tick comes often enough.
    pub fn next(&mut self, now: Instant) -> Option<Instant> {
        let time = self.time(now);
        let due = self.iface.poll_at(time, &self.sockets)?;
        Some(self.start + Duration::from_micros(due.total_micros().max(0) as u64))
    }
}

/// Takes out and wipes what nobody read. What arrived behind a gap stays: smoltcp hands it to nobody before the gap is
/// closed, so there it lies until its memory is used again.
fn drain(socket: &mut Socket<'_>) {
    while socket.can_recv() {
        let emptied = socket.recv(|bytes| {
            wipe(bytes);
            (bytes.len(), ())
        });
        if emptied.is_err() {
            return;
        }
    }
}

/// Where the stack meets the link, for one call.
struct Port<'l> {
    packet: Option<&'l [u8]>,
    link: &'l mut Link,
    now: Instant,
}

struct In<'a>(&'a [u8]);

struct Out<'a>(&'a mut Link, Instant);

impl Device for Port<'_> {
    type RxToken<'a>
        = In<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Out<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(In<'_>, Out<'_>)> {
        Some((In(self.packet.take()?), Out(self.link, self.now)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Out<'_>> {
        self.link.room().then_some(Out(self.link, self.now))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities(self.link.mtu())
    }
}

impl RxToken for In<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let out = f(&mut packet);
        self.0.put(&packet, self.1);
        out
    }
}

fn capabilities(mtu: usize) -> DeviceCapabilities {
    let mut all = DeviceCapabilities::default();
    all.medium = Medium::Ip;
    all.max_transmission_unit = mtu;
    all
}

/// Only says how long a packet may be: the interface wants to know when it is made.
struct Shape(usize);

impl Device for Shape {
    type RxToken<'a> = In<'a>;
    type TxToken<'a> = Out<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(In<'_>, Out<'_>)> {
        None
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Out<'_>> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        capabilities(self.0)
    }
}
