//! The `wireguard` way out (SPEC 6.4): a tunnel inside Sift. This machine's own network sees one UDP socket and one
//! address. Every packet to a node or peer is built in this memory and sealed before it reaches that socket, and
//! without a session with the endpoint there is nothing to seal it with.
//!
//! ```text
//! send, streams, resolve -> packet, tcp -> link (noise seals) -> outer (the socket)
//! ```
//!
//! No route, interface or right of an administrator is involved. After [`Wireguard::open`] no further socket is made,
//! so the crawler can give up the right to (SPEC 3). When this machine gets another address, the same socket is connected
//! anew, to the same endpoint. Where the sandbox forbids that too, on Linux, [`Outage::fixed`] says so, and a new crawler
//! has to take over.

mod health;
mod link;
mod noise;
mod outer;
mod packet;
mod tcp;
#[cfg(any(test, feature = "sim"))]
pub mod testkit;

pub use tcp::MAX_CONNECTIONS;

use crate::{
    gate::{Gate, Lost, Outage, State},
    transport::{Inspect, MAX_DATAGRAM, MAX_SENT, Transport},
};
use link::Link;
use noise::{Heard, Noise};
use outer::{Outer, Socket};
use packet::Inner;
use sift_wire::{
    addr::Contact,
    dns::{self, Answer, Name},
    tunnel::{Resolver, Tunnel},
    wiped::wipe,
};
use std::{
    collections::{BTreeMap, VecDeque},
    future::{Future, poll_fn},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tcp::Tcp;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout},
};

/// How often the tunnel's own timers are looked at.
const TICK: Duration = Duration::from_millis(250);
/// The longest thing a UDP socket can hand over.
const OUTSIDE: usize = 64 * 1024;
/// Datagrams from outside taken in before anything else is looked at.
const BATCH: usize = 64;
/// Datagrams that wait for `recv`. One more is dropped.
const INBOX: usize = 1024;
/// Names looked up at once.
const ASKS: usize = 16;
/// How long a name server has, and how often the list of them is gone through.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_ROUNDS: usize = 2;
/// After an error of the socket, so that one that stays does not keep a processor busy.
const PAUSE: Duration = Duration::from_millis(10);

/// The tunnel. Dropping it ends everything.
pub struct Wireguard {
    shared: Arc<Shared>,
    dns: Vec<Resolver>,
    driver: JoinHandle<()>,
}

/// What was dropped, for the statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Of Sift's packets, for want of room or a session.
    pub unsent: u64,
    /// Datagrams that came while [`Transport::recv`] was too far behind.
    pub unread: u64,
    /// Pieces of packets cut up on the way. Many would mean that nodes send answers longer than the tunnel carries.
    pub fragments: u64,
}

struct Shared {
    outer: Box<dyn Outer>,
    gate: Gate,
    inspect: OnceLock<Inspect>,
    /// Always locked before the gate.
    core: Mutex<Core>,
    /// Something is there for the driver to do.
    kick: Notify,
    arrived: Notify,
}

struct Core {
    link: Link,
    tcp: Tcp,
    /// This end inside the tunnel, with the port all datagrams to nodes come from in this run.
    own: SocketAddrV4,
    inbox: VecDeque<(SocketAddrV4, Vec<u8>)>,
    /// Questions to name servers, by the port each was sent from.
    asks: BTreeMap<u16, Ask>,
    /// How many there were, to tell apart two that had the same port one after the other.
    asked: u64,
    /// The last packet opened, wiped after use.
    plain: Vec<u8>,
    unread: u64,
    fragments: u64,
    /// The tunnel was dropped or stopped. The driver may be in the middle of a turn, which must not open the gate again.
    closed: bool,
}

struct Ask {
    /// Which one of the run.
    nth: u64,
    id: u16,
    name: Name,
    server: SocketAddrV4,
    tell: oneshot::Sender<Answer>,
}

/// Bytes nobody can guess, from the system.
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::getrandom(&mut out)
        .map_err(|_| io::Error::other("the system gives no random numbers"))?;
    Ok(out)
}

impl Wireguard {
    /// Opens the socket and begins the handshake. Lost until it is answered. The config's keys are wiped when this
    /// returns; the protocol keeps its own copies.
    pub async fn open(config: Tunnel) -> io::Result<Self> {
        let outer = Socket::open(config.endpoint).await?;
        Self::over(Box::new(outer), config)
    }

    fn over(outer: Box<dyn Outer>, config: Tunnel) -> io::Result<Self> {
        let shared = Arc::new(Shared::new(outer, &config)?);
        let driver = tokio::spawn(shared.clone().drive());
        Ok(Self {
            shared,
            dns: config.dns,
            driver,
        })
    }

    pub fn counts(&self) -> Counts {
        let core = self.shared.core();
        Counts {
            unsent: core.link.dropped,
            unread: core.unread,
            fragments: core.fragments,
        }
    }

    /// How long the tunnel has been lost and what is known of why. `None` while it is there.
    /// Not told of one that was stopped, which has no way back.
    pub fn outage(&self) -> Option<Outage> {
        self.shared.core().link.health.outage(Instant::now())
    }

    /// Asks the config's name servers, inside the tunnel, for the IPv4 addresses of a name. Each server has 2 s, and all
    /// are asked twice at most. The addresses are a stranger's claim: each has to pass the address filter.
    pub async fn resolve(&self, name: &Name) -> io::Result<Vec<Ipv4Addr>> {
        if self.dns.is_empty() {
            let why = "the tunnel's config names no DNS server";
            return Err(io::Error::new(io::ErrorKind::Unsupported, why));
        }
        for server in self.dns.repeat(DNS_ROUNDS) {
            let asking = self.ask(server, name);
            // One that stays silent, or cannot say, gives way to the next
            if let Ok(answer) = timeout(DNS_TIMEOUT, asking).await {
                match answer? {
                    Answer::Addresses(all) => return Ok(all),
                    Answer::Nothing => return Err(io::ErrorKind::NotFound.into()),
                    Answer::Failed => {}
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    async fn ask(&self, server: Resolver, name: &Name) -> io::Result<Answer> {
        let id = u16::from_le_bytes(random()?);
        let (tell, told) = oneshot::channel();
        // Takes the question back when this future is dropped
        let asked = {
            let mut core = self.shared.core();
            if core.asks.len() >= ASKS {
                return Err(io::ErrorKind::QuotaExceeded.into());
            }
            let port = core.free_port()?;
            core.asked += 1;
            let nth = core.asked;
            let ask = Ask {
                nth,
                id,
                name: name.clone(),
                server: server.addr(),
                tell,
            };
            self.shared.gate.pass(|| {
                core.asks.insert(port, ask);
                core.datagram(port, server.addr(), &dns::question(id, name));
                core.link.flush_data(&*self.shared.outer, Instant::now());
            })?;
            Asked {
                shared: &self.shared,
                port,
                nth,
            }
        };
        self.shared.kick.notify_one();
        let answer = told.await;
        drop(asked);
        // The sender goes unused only when the way out was lost
        Ok(answer.map_err(|_| Lost)?)
    }
}

struct Asked<'a> {
    shared: &'a Shared,
    port: u16,
    nth: u64,
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        let mut core = self.shared.core();
        // Once answered the port is free, and another question may have it by now
        if core.asks.get(&self.port).is_some_and(|a| a.nth == self.nth) {
            core.asks.remove(&self.port);
        }
    }
}

impl Drop for Wireguard {
    fn drop(&mut self) {
        self.driver.abort();
        self.stop();
    }
}

impl Shared {
    fn new(outer: Box<dyn Outer>, config: &Tunnel) -> io::Result<Self> {
        let mtu = usize::from(config.mtu);
        let seed = u64::from_le_bytes(random()?);
        let mut core = Core {
            link: Link::new(Noise::new(config)?, mtu, Instant::now()),
            tcp: Tcp::new(config.address, mtu, seed, Instant::now()),
            own: SocketAddrV4::new(config.address, 0),
            inbox: VecDeque::new(),
            asks: BTreeMap::new(),
            asked: 0,
            plain: vec![0; OUTSIDE],
            unread: 0,
            fragments: 0,
            closed: false,
        };
        core.own.set_port(core.free_port()?);
        Ok(Self {
            outer,
            gate: Gate::default(),
            inspect: OnceLock::new(),
            core: Mutex::new(core),
            kick: Notify::new(),
            arrived: Notify::new(),
        })
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().expect("no panic while it was held")
    }

    /// Runs as long as the tunnel: takes in what comes, and sends what is due.
    async fn drive(self: Arc<Self>) {
        let mut buf = vec![0; OUTSIDE];
        loop {
            let (next, waits) = self.turn();
            let (mut kick, mut due) = (pin!(self.kick.notified()), pin!(sleep_until(next)));
            let mut failed = false;
            poll_fn(|cx| {
                let mut any = false;
                for _ in 0..BATCH {
                    let Poll::Ready(got) = self.outer.poll_recv(cx, &mut buf) else {
                        break;
                    };
                    any = true;
                    failed = got.is_err();
                    self.received(got.map(|n| &buf[..n]));
                    if failed {
                        break;
                    }
                }
                any |= kick.as_mut().poll(cx).is_ready();
                any |= waits && self.outer.poll_room(cx).is_ready();
                any |= due.as_mut().poll(cx).is_ready();
                match any {
                    true => Poll::Ready(()),
                    false => Poll::Pending,
                }
            })
            .await;
            if failed {
                sleep(PAUSE).await;
            }
        }
    }

    /// Does everything that is due. Gives the time of the next turn, and whether something waits for room.
    fn turn(&self) -> (Instant, bool) {
        let now = Instant::now();
        let mut guard = self.core();
        let core = &mut *guard;
        if core.closed {
            return (now + TICK, false);
        }
        core.link.tick(&*self.outer, now);
        self.judge(core, now);
        core.link.flush_control(&*self.outer, now);
        let sent = self.gate.pass(|| {
            core.tcp.send(&mut core.link, now);
            core.link.flush_data(&*self.outer, now);
        });
        let mut next = now + TICK;
        // While the line is full, room is what TCP waits for, not time
        if sent.is_ok()
            && core.link.room()
            && let Some(due) = core.tcp.next(now)
        {
            next = next.min(due.max(now + Duration::from_millis(1)));
        }
        (next, core.link.waits())
    }

    /// Something came from outside, or the socket complained.
    fn received(&self, datagram: io::Result<&[u8]>) {
        let now = Instant::now();
        let mut guard = self.core();
        let core = &mut *guard;
        if core.closed {
            return;
        }
        let datagram = match datagram {
            Ok(datagram) => datagram,
            Err(e) => return core.link.health.socket_failed(now, e.kind()),
        };
        let mut plain = std::mem::take(&mut core.plain);
        let heard = core.link.open(datagram, &mut plain, now);
        self.judge(core, now);
        core.link.flush_control(&*self.outer, now);
        if let Heard::Packet(n) = heard {
            let inspect = self.inspect.get();
            let ends = inspect.is_some_and(|look| core.for_nodes(&plain[..n], look));
            if ends {
                core.closed = true;
                self.lose(core);
            }
            // What still comes for a session that was given up is not looked at
            let taken = self.gate.pass(|| core.inner(&plain[..n], now));
            if taken == Ok(true) {
                self.arrived.notify_one();
            }
        }
        // Opened or not, it was written there
        let used = datagram.len().min(plain.len());
        wipe(&mut plain[..used]);
        core.plain = plain;
    }

    fn judge(&self, core: &mut Core, now: Instant) {
        match core.link.judge(now) {
            State::Ready => self.gate.set(State::Ready),
            State::Lost => self.lose(core),
        }
    }

    /// Nothing that began before a loss goes on after it.
    fn lose(&self, core: &mut Core) {
        self.gate.set(State::Lost);
        core.link.forget();
        core.tcp.break_off();
        core.inbox.clear();
        core.asks.clear();
    }
}

impl Core {
    /// One of the ports for passing use that is free, as likely as any other.
    fn free_port(&self) -> io::Result<u16> {
        loop {
            let port = u16::from_le_bytes(random()?) | 0xc000;
            if port != self.own.port() && !self.tcp.uses(port) && !self.asks.contains_key(&port) {
                return Ok(port);
            }
        }
    }

    /// Only inside `Gate::pass`.
    fn datagram(&mut self, port: u16, to: SocketAddrV4, data: &[u8]) {
        let from = SocketAddrV4::new(*self.own.ip(), port);
        self.link.put(&packet::udp(from, to, data), Instant::now());
    }

    /// Shows the datagram to `look` if the packet holds one for the port that nodes answer to.
    fn for_nodes(&self, packet: &[u8], look: &Inspect) -> bool {
        match packet::read(packet, *self.own.ip()) {
            Inner::Udp { from, port, data } => port == self.own.port() && look(from, data),
            _ => false,
        }
    }

    /// Takes in an IP packet from the tunnel. True when `recv` has something new. Only inside `Gate::pass`.
    fn inner(&mut self, packet: &[u8], now: Instant) -> bool {
        match packet::read(packet, *self.own.ip()) {
            Inner::Udp { from, port, data } if port == self.own.port() => {
                if data.len() > MAX_DATAGRAM || self.inbox.len() >= INBOX {
                    self.unread += 1;
                    return false;
                }
                self.inbox.push_back((from, data.to_vec()));
                return true;
            }
            Inner::Udp { from, port, data } => {
                let ask = self.asks.get(&port).filter(|a| a.server == from);
                if let Some(answer) = ask.and_then(|a| dns::answer(data, a.id, &a.name))
                    && let Some(ask) = self.asks.remove(&port)
                {
                    // Whoever asked may have given up
                    drop(ask.tell.send(answer));
                }
            }
            Inner::Tcp { from, port } if self.tcp.knows(from, port) => {
                self.tcp.receive(packet, &mut self.link, now);
            }
            Inner::Fragment => self.fragments += 1,
            Inner::Tcp { .. } | Inner::Other => {}
        }
        false
    }
}

impl Transport for Wireguard {
    type Stream = Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        assert!(packet.len() <= MAX_SENT, "Sift sends nothing this long");
        let mut core = self.shared.core();
        self.shared.gate.pass(|| {
            let port = core.own.port();
            core.datagram(port, to.addr(), packet);
            core.link.flush_data(&*self.shared.outer, Instant::now());
        })?;
        let waits = core.link.waits();
        drop(core);
        if waits {
            self.shared.kick.notify_one();
        }
        Ok(())
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        loop {
            // On its own line: the lock must not be held while waiting
            let first = self.shared.core().inbox.pop_front();
            match first {
                Some(datagram) => return datagram,
                None => self.shared.arrived.notified().await,
            }
        }
    }

    async fn connect(&self, to: Contact) -> io::Result<Stream> {
        let id = {
            let mut core = self.shared.core();
            let port = core.free_port()?;
            self.shared
                .gate
                .pass(|| core.tcp.connect(to.addr(), port))??
        };
        // Dropped with this future, which gives the attempt up
        let stream = Stream {
            shared: self.shared.clone(),
            id,
        };
        stream.shared.kick.notify_one();
        poll_fn(|cx| stream.shared.core().tcp.poll_open(id, cx)).await?;
        Ok(stream)
    }

    fn state(&self) -> watch::Receiver<State> {
        self.shared.gate.watch()
    }

    /// Not even a handshake leaves after this.
    fn stop(&self) {
        let mut core = self.shared.core();
        core.closed = true;
        self.shared.lose(&mut core);
    }

    fn inspect(&self, by: Inspect) {
        let set = self.shared.inspect.set(by);
        assert!(set.is_ok(), "there is one already");
    }
}

/// A connection to a peer, through the tunnel. Dropping it closes the connection.
pub struct Stream {
    shared: Arc<Shared>,
    id: u64,
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.remaining();
        let read = self.shared.core().tcp.poll_read(self.id, cx, buf);
        if buf.remaining() < before {
            // The other side may hear that there is room again
            self.shared.kick.notify_one();
        }
        read
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = self.shared.core().tcp.poll_write(self.id, cx, data);
        if written.is_ready() {
            self.shared.kick.notify_one();
        }
        written
    }

    /// Does not wait until the other side has it: nothing here is held back that it could push on.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.shared.core().tcp.check(self.id))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shut = self.shared.core().tcp.shutdown(self.id);
        self.shared.kick.notify_one();
        Poll::Ready(shut)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.shared.core().tcp.leave(self.id, Instant::now());
        self.shared.kick.notify_one();
    }
}

#[cfg(test)]
mod tests;
