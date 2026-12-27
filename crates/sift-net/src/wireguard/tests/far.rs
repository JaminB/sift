//! The other end of the tunnel, and the internet behind it, in this process. Its WireGuard is boringtun again, used
//! without the code under test; its TCP is smoltcp, answering for every address.

use crate::{
    sim::Rng,
    wireguard::{
        outer::Outer,
        packet::{self, Inner},
    },
};
use boringtun::{
    noise::{Tunn, TunnResult, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use sift_wire::tunnel::{self, Tunnel};
use smoltcp::{
    iface::{Config, Interface, PollResult, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet},
};
use std::{
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex},
    time::{Instant, sleep},
};

pub const OWN: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 2);
/// What a connection to each of these ports of any address meets. Any other is closed.
pub const ECHO: u16 = 6881;
/// Resets as soon as it was sent something.
pub const RESET: u16 = 6882;
/// Sends [`flood`] and closes.
pub const FLOOD: u16 = 6883;
/// Accepts and never reads.
pub const DEAF: u16 = 6884;
/// Never answers.
pub const GONE: u16 = 6885;
/// Sends without end.
pub const ENDLESS: u16 = 6886;
/// Whatever [`Far::web`] is.
pub const WEB: u16 = 443;
const PORTS: [u16; 6] = [ECHO, RESET, FLOOD, DEAF, ENDLESS, WEB];

pub fn flood() -> Vec<u8> {
    let mut rng = Rng::new(9);
    (0..1 << 20).map(|_| rng.number() as u8).collect()
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let n = (0..3).fold(0, |n, i| n << 8 | u32::from(*three.get(i).unwrap_or(&0)));
        for i in 0..4 {
            out.push(match i <= three.len() {
                true => ABC[(n >> (18 - 6 * i)) as usize & 63] as char,
                false => '=',
            });
        }
    }
    out
}

/// Invented keys: nothing outside these tests knows them.
pub fn secret(n: u8) -> StaticSecret {
    StaticSecret::from(std::array::from_fn(|i| {
        n.wrapping_mul(31).wrapping_add((i as u8).wrapping_mul(7))
    }))
}

/// What Sift gets: its key is `secret(1)` and the other end's `secret(peer)`. `more` are lines for the interface.
pub fn config(peer: u8, endpoint: &str, more: &str, preshared: bool) -> Tunnel {
    let shared = match preshared {
        true => format!("PresharedKey = {}\n", base64(&[7; 32])),
        false => String::new(),
    };
    let text = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {OWN}/32\n{more}\n[Peer]\nPublicKey = {}\n{shared}\
         Endpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n",
        base64(&secret(1).to_bytes()),
        base64(PublicKey::from(&secret(peer)).as_bytes()),
    );
    tunnel::parse(text.as_bytes()).unwrap().0
}

/// The network outside: two lines of datagrams, and a record of all that Sift's end was handed.
#[derive(Default)]
pub struct Wire(Mutex<Lines>);

#[derive(Default)]
pub struct Lines {
    pub to_sift: VecDeque<Vec<u8>>,
    pub to_far: Vec<Vec<u8>>,
    /// Everything that left, with the time.
    pub sent: Vec<(Instant, Vec<u8>)>,
    /// Everything the far end sent.
    pub came: Vec<Vec<u8>>,
    pub full: bool,
    pub fails: Option<io::ErrorKind>,
    /// This machine has another address than the one the socket was tied to: nothing leaves before it is connected anew.
    pub moved: bool,
    /// There is no network at all, so connecting fails too.
    pub unplugged: bool,
    /// The sandbox lets no socket be connected any more. Each time it was asked.
    pub forbidden: bool,
    pub refused: usize,
    /// When the socket was connected anew.
    pub renewed: Vec<Instant>,
    /// How often the driver asked for something to read.
    pub polls: usize,
    wakers: Vec<Waker>,
}

impl Wire {
    pub fn lines(&self) -> MutexGuard<'_, Lines> {
        self.0.lock().unwrap()
    }

    /// The socket takes datagrams again.
    pub fn has_room(&self) {
        let mut lines = self.lines();
        lines.full = false;
        lines.wake();
    }

    /// Hands Sift's end a datagram from outside.
    pub fn deliver(&self, datagram: Vec<u8>) {
        let mut lines = self.lines();
        lines.to_sift.push_back(datagram);
        lines.wake();
    }
}

impl Lines {
    pub fn wake(&mut self) {
        self.wakers.drain(..).for_each(Waker::wake);
    }
}

impl Outer for Arc<Wire> {
    fn send(&self, datagram: &[u8]) -> io::Result<()> {
        let mut lines = self.lines();
        if let Some(kind) = lines.fails {
            return Err(kind.into());
        }
        if lines.moved || lines.unplugged {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        if lines.full {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        lines.sent.push((Instant::now(), datagram.to_vec()));
        lines.to_far.push(datagram.to_vec());
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut lines = self.lines();
        lines.polls += 1;
        if let Some(kind) = lines.fails {
            return Poll::Ready(Err(kind.into()));
        }
        match lines.to_sift.pop_front() {
            Some(d) => {
                buf[..d.len()].copy_from_slice(&d);
                Poll::Ready(Ok(d.len()))
            }
            None => {
                lines.wakers.push(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn renew(&self) -> io::Result<()> {
        let mut lines = self.lines();
        if lines.forbidden {
            lines.refused += 1;
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if lines.unplugged {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        lines.moved = false;
        lines.renewed.push(Instant::now());
        Ok(())
    }

    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut lines = self.lines();
        if !lines.full {
            return Poll::Ready(());
        }
        lines.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

/// What answers datagrams: gets where one went and what it held, gives where answers come from and what they hold.
pub type Answers = Box<dyn FnMut(SocketAddrV4, &[u8]) -> Vec<(SocketAddrV4, Vec<u8>)> + Send>;

/// Gets every connection to [`WEB`], and the address it was made to.
pub type Webs = Box<dyn FnMut(SocketAddrV4, DuplexStream) + Send>;

pub struct Far {
    tunn: Tunn,
    start: Instant,
    iface: Interface,
    sockets: SocketSet<'static>,
    conns: Vec<(u16, SocketHandle, usize)>,
    flood: Vec<u8>,
    mtu: usize,
    /// Takes nothing in and sends nothing.
    pub silent: bool,
    /// Every IP packet Sift sent, as it left the tunnel here.
    pub inside: Vec<Vec<u8>>,
    pub answers: Answers,
    pub web: Option<Webs>,
    /// The connections it has, each with the end that is held here.
    webs: Vec<(SocketHandle, DuplexStream)>,
    /// Of 1,000 messages in each direction, how many are lost.
    pub lossy: u64,
    pub shuffles: bool,
    /// IP packets to send into the tunnel.
    pub inject: Vec<Vec<u8>>,
    /// Handshakes that Sift began and this end answered.
    pub handshakes: usize,
    /// Begin a handshake from this end.
    pub begin: bool,
    /// Answers no handshake of Sift's.
    pub declines: bool,
    /// Says that it is too busy: every handshake gets a cookie, and nothing else gets an answer.
    pub busy: bool,
    rng: Rng,
}

impl Far {
    pub fn new(key: u8, preshared: bool, mtu: usize) -> Self {
        mock_instant::MockClock::set_time(Duration::ZERO);
        let zero = smoltcp::time::Instant::ZERO;
        let config = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut Lane::new(mtu), zero);
        let own = Ipv4Addr::new(10, 64, 0, 1);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv4(own), 32)).unwrap());
        iface.routes_mut().add_default_ipv4_route(own).unwrap();
        iface.set_any_ip(true);
        let public = PublicKey::from(&secret(1));
        let shared = preshared.then_some([7; 32]);
        let mut far = Self {
            tunn: Tunn::new(secret(key), public, shared, None, 77, None),
            start: Instant::now(),
            iface,
            sockets: SocketSet::new(Vec::new()),
            conns: Vec::new(),
            flood: flood(),
            mtu,
            silent: false,
            inside: Vec::new(),
            answers: Box::new(|to, data| vec![(to, data.to_vec())]),
            web: None,
            webs: Vec::new(),
            lossy: 0,
            shuffles: false,
            inject: Vec::new(),
            handshakes: 0,
            begin: false,
            declines: false,
            busy: false,
            rng: Rng::new(5),
        };
        PORTS.iter().for_each(|p| far.listen(*p));
        far
    }

    fn listen(&mut self, port: u16) {
        let buffer = || SocketBuffer::new(vec![0; 32 * 1024]);
        let mut socket = Socket::new(buffer(), buffer());
        socket.listen(port).unwrap();
        self.conns.push((port, self.sockets.add(socket), 0));
    }

    /// The state of every connection anyone made to `port`.
    pub fn states(&self, port: u16) -> Vec<State> {
        let mine = self.conns.iter().filter(|c| c.0 == port);
        mine.map(|c| self.sockets.get::<Socket>(c.1).state())
            .filter(|s| *s != State::Listen)
            .collect()
    }

    /// Takes in what came from Sift and gives what goes back.
    pub fn step(&mut self, came: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        mock_instant::MockClock::set_time(self.start.elapsed());
        if self.silent {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut buf = vec![0; 70_000];
        if let TunnResult::WriteToNetwork(m) = self.tunn.update_timers(&mut buf) {
            out.push(m.to_vec());
        }
        if std::mem::take(&mut self.begin)
            && let TunnResult::WriteToNetwork(m) =
                self.tunn.format_handshake_initiation(&mut buf, true)
        {
            out.push(m.to_vec());
        }
        let mut lane = Lane::new(self.mtu);
        lane.out = std::mem::take(&mut self.inject);
        for datagram in came {
            if self.rng.below(1000) < self.lossy {
                continue;
            }
            if self.busy {
                // From another address each time, so that no cookie is ever the right one
                let from = Ipv4Addr::from(self.rng.number() as u32);
                let limit = RateLimiter::new(&PublicKey::from(&secret(2)), 0);
                if let Err(TunnResult::WriteToNetwork(cookie)) =
                    limit.verify_packet(Some(from.into()), &datagram, &mut buf)
                {
                    out.push(cookie.to_vec());
                }
                continue;
            }
            if self.declines && datagram[0] == 1 {
                continue;
            }
            let packet = match self.tunn.decapsulate(None, &datagram, &mut buf) {
                TunnResult::WriteToTunnelV4(packet, _) => packet.to_vec(),
                TunnResult::WriteToNetwork(m) => {
                    self.handshakes += usize::from(m[0] == 2);
                    out.push(m.to_vec());
                    continue;
                }
                _ => continue,
            };
            self.inside.push(packet.clone());
            self.route(packet, &mut lane);
        }
        self.serve();
        let now = self.time();
        while self.iface.poll_egress(now, &mut lane, &mut self.sockets)
            == PollResult::SocketStateChanged
        {}
        for packet in lane.out {
            if let TunnResult::WriteToNetwork(m) = self.tunn.encapsulate(&packet, &mut buf) {
                out.push(m.to_vec());
            }
        }
        out.retain(|_| self.rng.below(1000) >= self.lossy);
        if self.shuffles {
            for i in (1..out.len()).rev() {
                out.swap(i, self.rng.below(i as u64 + 1) as usize);
            }
        }
        out
    }

    fn time(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    fn route(&mut self, packet: Vec<u8>, lane: &mut Lane) {
        let ip = Ipv4Packet::new_checked(&packet[..]).expect("Sift sends whole packets");
        let to = ip.dst_addr();
        match packet::read(&packet, to) {
            Inner::Udp { from, port, data } => {
                for (source, data) in (self.answers)(SocketAddrV4::new(to, port), data) {
                    lane.out.push(packet::udp(source, from, &data));
                }
            }
            Inner::Tcp { port, .. } if port != GONE => {
                lane.packet = Some(packet);
                let now = self.time();
                self.iface.poll_ingress_single(now, lane, &mut self.sockets);
                // A listener that became a connection needs a successor
                let listens = |c: &(u16, SocketHandle, usize)| {
                    c.0 == port && self.sockets.get::<Socket>(c.1).state() == State::Listen
                };
                if PORTS.contains(&port) && !self.conns.iter().any(listens) {
                    self.listen(port);
                }
            }
            _ => {}
        }
    }

    fn serve(&mut self) {
        for (port, handle, done) in &mut self.conns {
            let s = self.sockets.get_mut::<Socket>(*handle);
            match *port {
                ECHO => {
                    while s.can_recv() && s.can_send() {
                        let mut bytes = vec![0; s.send_capacity() - s.send_queue()];
                        let n = s.recv_slice(&mut bytes).unwrap();
                        assert_eq!(s.send_slice(&bytes[..n]).unwrap(), n);
                    }
                    if s.state() == State::CloseWait && !s.can_recv() {
                        s.close();
                    }
                }
                RESET if s.can_recv() => s.abort(),
                FLOOD if s.can_send() => {
                    *done += s.send_slice(&self.flood[*done..]).unwrap();
                    if *done == self.flood.len() {
                        s.close();
                    }
                }
                ENDLESS if s.can_send() => {
                    s.send_slice(&[1; 32 * 1024]).unwrap();
                }
                WEB if s.may_send()
                    && let Some(web) = &mut self.web
                    && !self.webs.iter().any(|w| w.0 == *handle) =>
                {
                    let to = s.local_endpoint().unwrap();
                    let IpAddress::Ipv4(ip) = to.addr;
                    let (here, there) = duplex(16 << 10);
                    web(SocketAddrV4::new(ip, to.port), there);
                    self.webs.push((*handle, here));
                }
                _ => {}
            }
        }
        for (handle, stream) in &mut self.webs {
            carry(self.sockets.get_mut::<Socket>(*handle), stream);
        }
    }
}

/// Moves what there is, and waits for nothing.
fn carry(s: &mut Socket, stream: &mut DuplexStream) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut stream = Pin::new(stream);
    while s.can_recv() {
        let mut taken = 0;
        let read = s.recv(|bytes| {
            if let Poll::Ready(Ok(n)) = stream.as_mut().poll_write(&mut cx, bytes) {
                taken = n;
            }
            (taken, ())
        });
        read.unwrap();
        if taken == 0 {
            break;
        }
    }
    if !s.may_recv() && !s.can_recv() {
        let _ = stream.as_mut().poll_shutdown(&mut cx);
    }
    while s.can_send() {
        let mut bytes = vec![0; s.send_capacity() - s.send_queue()];
        let mut into = ReadBuf::new(&mut bytes);
        match stream.as_mut().poll_read(&mut cx, &mut into) {
            Poll::Ready(Ok(())) if !into.filled().is_empty() => {
                let n = s.send_slice(into.filled()).unwrap();
                assert_eq!(n, into.filled().len());
            }
            Poll::Ready(_) => return s.close(),
            Poll::Pending => return,
        }
    }
}

/// Both ends of the outside, joined by a task that looks every 5 ms.
pub fn join(wire: &Arc<Wire>, far: Far) -> Arc<Mutex<Far>> {
    let far = Arc::new(Mutex::new(far));
    let (wire, end) = (wire.clone(), far.clone());
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(5)).await;
            let came = std::mem::take(&mut wire.lines().to_far);
            let back = end.lock().unwrap().step(came);
            wire.lines().came.extend(back.iter().cloned());
            back.into_iter().for_each(|d| wire.deliver(d));
        }
    });
    far
}

/// Packets between the stack and the tunnel, on the far side.
struct Lane {
    packet: Option<Vec<u8>>,
    out: Vec<Vec<u8>>,
    mtu: usize,
}

impl Lane {
    fn new(mtu: usize) -> Self {
        Self {
            packet: None,
            out: Vec::new(),
            mtu,
        }
    }
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl Device for Lane {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.packet.take()?), Tx(&mut self.out)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut all = DeviceCapabilities::default();
        all.medium = Medium::Ip;
        all.max_transmission_unit = self.mtu;
        all
    }
}

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let out = f(&mut packet);
        self.0.push(packet);
        out
    }
}
