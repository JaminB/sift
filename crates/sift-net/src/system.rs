//! The system's own sockets: one for datagrams, one for each connection and one for each question to a name server. The only
//! file of `sift-net` that opens any.
//!
//! IPv4 only, and nothing here can wait for a connection from outside. Whoever holds a [`System`] says which addresses it
//! may be told ([`Direct`](crate::direct::Direct): contacts, and the name server of the config;
//! [`Socks`](crate::socks::Socks): the proxy), and whether the way out is there. A loss closes every connection at once and in
//! here, not when its owner next looks: a socket that stays open goes on sending by itself what the system still holds, and
//! asks again for what it misses.

use crate::{
    gate::{Gate, Lost, Outage, State},
    names::on_a_port,
    transport::{Inspect, MAX_DATAGRAM, MAX_SENT},
};
use socket2::SockRef;
use std::{
    future::{Future, poll_fn},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Notify, watch},
    time::{Instant, sleep},
};

/// A build with the simulator is one for tests. It can reach this machine and nothing else, whatever a test does.
const FENCED: bool = cfg!(any(test, feature = "sim"));
/// The address that sockets are bound to: any of this machine, since the system chooses.
const HERE: Ipv4Addr = if FENCED {
    Ipv4Addr::LOCALHOST
} else {
    Ipv4Addr::UNSPECIFIED
};
/// Where [`look`] asks for the way to. Nobody has this address: it is set aside for documents (RFC 5737). Nothing is sent
/// there.
const OUTSIDE: SocketAddrV4 = SocketAddrV4::new(
    if FENCED {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::new(192, 0, 2, 1)
    },
    9,
);

/// Asked of the system for what arrived and was not read yet, so that a pause of the crawler loses no answers. Windows gives
/// 64 KiB unasked, Linux less than this when its `net.core.rmem_max` says so.
const RECEIVE_BUFFER: usize = 1 << 20;
/// Datagrams thrown away at a loss, at most: whoever goes on sending must not keep Sift here. More than fit in the buffer
/// that was asked for, since the system counts at least 256 bytes for each.
const UNREAD: usize = RECEIVE_BUFFER / 256;

fn fence(to: SocketAddrV4) {
    assert!(
        !FENCED || to.ip().is_loopback(),
        "a build for tests sends nothing off this machine"
    );
}

/// What the system says about the way to the network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// There is one, and packets would leave from this address of the machine.
    From(Ipv4Addr),
    /// There is none, and what the system says.
    Nowhere(io::ErrorKind),
    /// The system had no socket to spare, so nothing is known.
    Unknown,
}

/// Asks the system which address it would send from. To connect a socket for datagrams sends nothing: the system only looks
/// the way up. A new one each time, since Linux ties a socket to the first answer.
pub(crate) fn look() -> Look {
    ask(std::net::UdpSocket::bind((HERE, 0)))
}

fn ask(socket: io::Result<std::net::UdpSocket>) -> Look {
    let Ok(socket) = socket else {
        return Look::Unknown;
    };
    match socket.connect(OUTSIDE).and_then(|()| socket.local_addr()) {
        Ok(SocketAddr::V4(own)) => leaves_from(*own.ip(), *OUTSIDE.ip()),
        Ok(_) => Look::Nowhere(io::ErrorKind::NetworkUnreachable),
        Err(e) => Look::Nowhere(e.kind()),
    }
}

/// An address of the machine's inside is no way out of it.
fn leaves_from(own: Ipv4Addr, to: Ipv4Addr) -> Look {
    let fine = !own.is_unspecified() && own.is_loopback() == to.is_loopback();
    if fine {
        Look::From(own)
    } else {
        Look::Nowhere(io::ErrorKind::NetworkUnreachable)
    }
}

/// Makes this socket one for a question, which hears only this server. The system finds the way there and sends nothing
/// yet. With `elsewhere` a server that is this machine is refused.
fn asking(udp: std::net::UdpSocket, to: SocketAddrV4, elsewhere: bool) -> io::Result<UdpSocket> {
    udp.connect(to)?;
    if elsewhere {
        let own = udp.local_addr()?.ip();
        // A system lets nobody bind to an address that it does not have. Closed again at once
        let bound = std::net::UdpSocket::bind((*to.ip(), 0)).map(drop);
        not_here(bound, own, (*to.ip()).into())?;
    }
    udp.set_nonblocking(true)?;
    UdpSocket::from_std(udp)
}

/// A name server on this machine asks onward by its own way, not by the way out. `bound` is what the system says to the use
/// of its address as one's own, and `own` the address that it would be asked from, often the server's when both are here.
/// With an error that says something else nothing is known, and the server is not asked either.
fn not_here(bound: io::Result<()>, own: IpAddr, server: IpAddr) -> io::Result<()> {
    match bound {
        Err(e) if e.kind() != io::ErrorKind::AddrNotAvailable => Err(e),
        Err(_) if !own.is_loopback() && own != server => Ok(()),
        _ => {
            let why = "the DNS server is this machine itself";
            Err(io::Error::new(io::ErrorKind::InvalidInput, why))
        }
    }
}

pub(crate) struct System {
    udp: UdpSocket,
    /// Held while a datagram is read and inspected, after all other locks of this file: at a loss the sender and the bytes are read one after the other.
    reading: Mutex<()>,
    inspect: OnceLock<Inspect>,
    gate: Gate,
    /// Open until all sending ends for good: for the connection by which a way out is made ready, see
    /// [`System::control`].
    until_stop: Gate,
    /// Always locked before a connection, and a connection before the gate.
    core: Mutex<Core>,
    /// Something could not be sent: the time to look whether the way out is still there.
    trouble: Notify,
}

struct Core {
    /// Since when, and what the system said of it. None while the way out is there.
    lost: Option<(Instant, Option<io::ErrorKind>)>,
    /// Lost for good.
    stopped: bool,
    connections: Vec<Weak<Connection>>,
    /// Those that a loss leaves open.
    controls: Vec<Weak<Connection>>,
}

impl System {
    /// Lost until [`System::ready`].
    pub async fn open() -> io::Result<Self> {
        let udp = UdpSocket::bind((HERE, 0)).await?;
        // A smaller one costs answers and nothing else
        let _ = SockRef::from(&udp).set_recv_buffer_size(RECEIVE_BUFFER);
        // tokio knows only from here on that there is room, and drops what is sent before
        udp.writable().await?;
        let until_stop = Gate::default();
        until_stop.set(State::Ready);
        Ok(Self {
            udp,
            reading: Mutex::default(),
            inspect: OnceLock::new(),
            gate: Gate::default(),
            until_stop,
            core: Mutex::new(Core {
                lost: Some((Instant::now(), None)),
                stopped: false,
                connections: Vec::new(),
                controls: Vec::new(),
            }),
            trouble: Notify::new(),
        })
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().expect("no panic while it was held")
    }

    pub fn ready(&self) {
        let mut core = self.core();
        if !core.stopped {
            core.lost = None;
            self.gate.set(State::Ready);
        }
    }

    /// When this returns nothing is being sent and every connection is closed. The system tells the other end of each with
    /// one packet that it does not repeat. `why` is what the system said, if it did.
    pub fn lose(&self, why: Option<io::ErrorKind>) {
        self.close(&mut self.core(), why);
    }

    /// How long the way out has been lost, and what the system said last. `None` while it is there.
    pub fn outage(&self) -> Option<Outage> {
        let (since, socket) = self.core().lost?;
        Some(Outage {
            lasts: since.elapsed(),
            socket,
            // Each look has a new socket
            fixed: false,
        })
    }

    /// The same, for good.
    pub fn stop(&self) {
        let mut core = self.core();
        core.stopped = true;
        self.close(&mut core, None);
    }

    pub fn stopped(&self) -> bool {
        self.core().stopped
    }

    /// Throws away what came in during a loss and nobody read, though not before it was inspected.
    pub fn forget(&self) {
        let mut core = self.core();
        if self.forget_unread() {
            core.stopped = true;
            self.close(&mut core, None);
        }
    }

    fn close(&self, core: &mut Core, why: Option<io::ErrorKind>) {
        self.gate.set(State::Lost);
        let since = core.lost.map_or_else(Instant::now, |(since, _)| since);
        if core.lost.replace((since, why)).is_none() {
            core.stopped |= self.forget_unread();
        }
        let mut all = std::mem::take(&mut core.connections);
        if core.stopped {
            self.until_stop.set(State::Lost);
            all.append(&mut core.controls);
        }
        all.iter()
            .filter_map(Weak::upgrade)
            .for_each(|c| c.break_off());
    }

    /// What waits to be read answers questions from before the loss: it is thrown away, though not before it was inspected.
    /// True if one of them ends all sending. Asked of the system itself, since tokio may not know yet that something came.
    fn forget_unread(&self) -> bool {
        let mut buffer = [0; MAX_DATAGRAM + 1];
        let mut ends = false;
        let _alone = self.reading();
        let socket = SockRef::from(&self.udp);
        for _ in 0..UNREAD {
            let sender = socket.peek_sender().map(|from| from.as_socket_ipv4());
            match (sender, (&*socket).read(&mut buffer)) {
                (Ok(Some(from)), Ok(n)) => ends |= self.ends(from, &buffer[..n]),
                (_, Err(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                // Windows: one that is too long, or a node that is not there
                _ => {}
            }
        }
        ends
    }

    fn reading(&self) -> MutexGuard<'_, ()> {
        self.reading.lock().expect("no panic while it was held")
    }

    pub fn inspect(&self, by: Inspect) {
        assert!(self.inspect.set(by).is_ok(), "there is one already");
    }

    fn ends(&self, from: SocketAddrV4, packet: &[u8]) -> bool {
        self.inspect.get().is_some_and(|look| look(from, packet))
    }

    pub fn state(&self) -> watch::Receiver<State> {
        self.gate.watch()
    }

    pub async fn trouble(&self) {
        self.trouble.notified().await;
    }

    pub fn send(&self, to: SocketAddrV4, packet: &[u8]) -> Result<(), Lost> {
        self.send_behind(to, &[], packet)
    }

    /// The same, with what a proxy wants in front of it.
    pub fn send_behind(&self, to: SocketAddrV4, front: &[u8], packet: &[u8]) -> Result<(), Lost> {
        assert!(packet.len() <= MAX_SENT, "Sift sends nothing this long");
        fence(to);
        let packet = &[front, packet].concat();
        let sent = self.gate.pass(|| self.udp.try_send_to(packet, to.into()))?;
        if sent.is_err_and(|e| e.kind() != io::ErrorKind::WouldBlock) {
            self.trouble.notify_one();
        }
        Ok(())
    }

    pub async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        // One more, to tell a datagram that is too long. Windows gives an error for one instead
        let mut buffer = [0; MAX_DATAGRAM + 1];
        let mut errors = 0u32;
        loop {
            let mut into = ReadBuf::new(&mut buffer);
            let mut ends = false;
            let from = poll_fn(|cx| {
                // Until it was inspected too: whoever throws away what is unread must not miss the one in between
                let _alone = self.reading();
                let from = self.udp.poll_recv_from(cx, &mut into);
                if let Poll::Ready(Ok(SocketAddr::V4(from))) = from {
                    ends = self.ends(from, into.filled());
                }
                from
            });
            match (from.await, into.filled().len()) {
                (Ok(SocketAddr::V4(from)), n) => {
                    errors = 0;
                    if ends {
                        self.stop();
                    }
                    // What comes in during a loss belongs to questions from before it
                    if n <= MAX_DATAGRAM && self.gate.pass(|| ()).is_ok() {
                        return (from, buffer[..n].to_vec());
                    }
                }
                (Ok(_), _) => {}
                // Windows reports here that a node is not there. One that stays must not keep a processor busy
                (Err(_), _) => {
                    errors += 1;
                    if errors.is_multiple_of(64) {
                        sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    pub async fn connect(self: &Arc<Self>, to: SocketAddrV4) -> io::Result<Stream> {
        self.open_stream(to, false).await
    }

    /// A connection to the other end of the way out itself, without which there is no way out. It can be made and used
    /// while that is lost, and only the end of all sending closes it.
    pub async fn control(self: &Arc<Self>, to: SocketAddrV4) -> io::Result<Stream> {
        self.open_stream(to, true).await
    }

    async fn open_stream(self: &Arc<Self>, to: SocketAddrV4, control: bool) -> io::Result<Stream> {
        fence(to);
        // Nothing of it happens before the first poll, inside the gate
        let opening = async move {
            let socket = TcpSocket::new_v4()?;
            // However it ends, also with this process, the system keeps nothing to send
            socket.set_zero_linger()?;
            // Else a request waits until the one before it has arrived
            socket.set_nodelay(true)?;
            socket.connect(to.into()).await
        };
        let stream = self.hold(control, || Ok(Slot::Opening(Box::pin(opening))))?;
        let opened = poll_fn(|cx| stream.poll_open(cx)).await;
        if opened.is_err() {
            self.trouble.notify_one();
        }
        opened.map(|()| stream)
    }

    /// Found by a loss from here on, or there was one.
    fn hold(
        self: &Arc<Self>,
        control: bool,
        slot: impl FnOnce() -> io::Result<Slot>,
    ) -> io::Result<Stream> {
        let mut core = self.core();
        let (gate, all) = match control {
            true => (&self.until_stop, &mut core.controls),
            false => (&self.gate, &mut core.connections),
        };
        let connection = gate.pass(|| {
            let waiting = [None, None];
            let inside = Inside {
                slot: slot()?,
                waiting,
            };
            let connection = Arc::new(Connection(Mutex::new(inside)));
            all.retain(|c| c.strong_count() > 0);
            all.push(Arc::downgrade(&connection));
            io::Result::Ok(connection)
        })??;
        Ok(Stream {
            system: self.clone(),
            control,
            connection,
        })
    }

    /// Puts a question to a name server from a socket and a port of its own, and waits without end for what `read` takes for
    /// the answer. A server that is not there is as good as a silent one. Only a loss, or no socket, is an error.
    pub async fn ask<T>(
        self: &Arc<Self>,
        to: SocketAddrV4,
        question: &[u8],
        read: impl Fn(SocketAddrV4, &[u8]) -> Option<T>,
    ) -> io::Result<T> {
        assert!(question.len() <= MAX_SENT, "Sift sends nothing this long");
        fence(to);
        // Only a port that is taken is drawn again: what `asking` says is not about the port
        let open = || {
            let udp = on_a_port(|port| std::net::UdpSocket::bind((HERE, port)))?;
            asking(udp, to, !FENCED)
        };
        let held = self.hold(false, || {
            open()
                .map(Slot::Asking)
                .inspect_err(|_| self.trouble.notify_one())
        })?;
        let sent = poll_fn(|cx| held.asking(WRITER, cx, |udp, cx| udp.poll_send(cx, question)));
        if sent.await?.is_err() {
            self.trouble.notify_one();
        }
        let mut buffer = [0; MAX_DATAGRAM + 1];
        loop {
            let mut into = ReadBuf::new(&mut buffer);
            let from =
                poll_fn(|cx| held.asking(READER, cx, |udp, cx| udp.poll_recv_from(cx, &mut into)));
            match from.await? {
                Ok(SocketAddr::V4(from)) => {
                    if let Some(answer) = read(from, into.filled()) {
                        return Ok(answer);
                    }
                }
                Ok(_) => {}
                // The server is not there, or its answer is too long
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
    }
}

type Opening = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

enum Slot {
    Opening(Opening),
    Open(TcpStream),
    /// For one question.
    Asking(UdpSocket),
    /// The way out was lost since it began.
    Broken,
}

struct Connection(Mutex<Inside>);

struct Inside {
    slot: Slot,
    /// Who waits to read, and who to write. The system's socket wakes nobody when it is closed from here.
    waiting: [Option<Waker>; 2],
}

const READER: usize = 0;
const WRITER: usize = 1;

impl Connection {
    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.0.lock().expect("no panic while it was held")
    }

    fn break_off(&self) {
        let mut inside = self.inside();
        inside.slot = Slot::Broken;
        let waiting = std::mem::take(&mut inside.waiting);
        drop(inside);
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

/// A connection. Dropping it ends it at once: the system sends nothing more of it but that it is over.
pub struct Stream {
    system: Arc<System>,
    /// See [`System::control`].
    control: bool,
    connection: Arc<Connection>,
}

impl Stream {
    fn gate(&self) -> &Gate {
        match self.control {
            true => &self.system.until_stop,
            false => &self.system.gate,
        }
    }

    fn poll_open(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(READER, cx, |slot, cx| match slot {
            Slot::Opening(opening) => opening.as_mut().poll(cx).map_ok(|tcp| {
                *slot = Slot::Open(tcp);
            }),
            Slot::Open(_) => Poll::Ready(Ok(())),
            Slot::Asking(_) | Slot::Broken => Poll::Ready(Err(Lost.into())),
        })
    }

    fn on<T>(
        &self,
        who: usize,
        cx: &mut Context<'_>,
        f: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        self.with(who, cx, |slot, cx| match slot {
            Slot::Open(tcp) => f(Pin::new(tcp), cx),
            Slot::Opening(_) | Slot::Asking(_) | Slot::Broken => Poll::Ready(Err(Lost.into())),
        })
    }

    /// The outer error is a loss, the inner one what the system says.
    fn asking<T>(
        &self,
        who: usize,
        cx: &mut Context<'_>,
        f: impl FnOnce(&UdpSocket, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<io::Result<T>>> {
        self.with(who, cx, |slot, cx| match slot {
            Slot::Asking(udp) => f(udp, cx).map(Ok),
            _ => Poll::Ready(Err(Lost.into())),
        })
    }

    /// Everything that is asked of the system for this connection, inside the gate.
    fn with<T>(
        &self,
        who: usize,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut Slot, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut inside = self.connection.inside();
        let done = self.gate().pass(|| f(&mut inside.slot, cx))?;
        if done.is_pending() {
            inside.waiting[who] = Some(cx.waker().clone());
        }
        done
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.on(READER, cx, |tcp, cx| tcp.poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.on(WRITER, cx, |tcp, cx| tcp.poll_write(cx, data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.on(WRITER, cx, |tcp, cx| tcp.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.on(WRITER, cx, |tcp, cx| tcp.poll_shutdown(cx))
    }
}

#[cfg(test)]
pub(crate) mod tests;
