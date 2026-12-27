use super::*;
use crate::{
    direct::tests::{Far, MS, crawl, far, live, named, random},
    sim::{
        Rng, Sent, What,
        emission::{
            Event, Rule,
            proxied::{self, Agreed, Reached},
        },
    },
    system::tests::NOBODY,
};
use sift_wire::{
    addr::Filter,
    egress::Prefix4,
    id::NodeId,
    krpc::{Query, Tx},
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
};

/// For tests in which the proxy answers. A slow machine must not look like silence.
const QUICK: Times = Times {
    silence: Duration::from_millis(5000),
    setup: Duration::from_millis(5000),
    pause: Duration::from_millis(100),
    steady: Duration::from_millis(60_000),
};
/// For those in which it does not, or that wait for the look at the silence.
const HASTY: Times = Times {
    silence: Duration::from_millis(1000),
    setup: Duration::from_millis(1000),
    ..QUICK
};
const USER: &str = "plum";
const PASSWORD: &str = "pe ar";
const HOST: &str = "node.example";

/// How the proxy behaves from now on.
#[derive(Clone)]
pub(crate) struct How {
    /// Asks for this login.
    login: Option<(&'static str, &'static str)>,
    /// Instead of the answer to the greeting.
    method: Option<&'static [u8]>,
    /// The answer to the wish for a relay on this port.
    relay: fn(u16) -> Vec<u8>,
    /// The answer to the wish for a connection, instead of making one.
    pub connect: Option<Vec<u8>>,
    /// Takes connections and says nothing.
    silent: bool,
    /// Carries datagrams there and nothing back.
    mute: bool,
    /// Refuses every login while there is a relay.
    full: bool,
}

impl Default for How {
    fn default() -> Self {
        Self {
            login: None,
            method: None,
            relay: |port| bound([127, 0, 0, 1], port),
            connect: None,
            silent: false,
            mute: false,
            full: false,
        }
    }
}

fn bound(ip: [u8; 4], port: u16) -> Vec<u8> {
    [&[5, 0, 0, 1][..], &ip, &port.to_be_bytes()].concat()
}

/// A proxy in this process, on 127.0.0.1. It carries to sockets on this machine, and writes down what reaches it.
pub(crate) struct Fake {
    at: Proxy,
    times: Times,
    inside: Arc<Inside>,
    accepting: JoinSet<()>,
}

struct Inside {
    how: Mutex<How>,
    begun: Instant,
    reached: Mutex<Vec<(Duration, Reached)>>,
    /// Where the host of that name is.
    host: Mutex<Option<SocketAddrV4>>,
    /// The connections that relays hang on.
    controls: Mutex<JoinSet<()>>,
    /// The last relay, and where the datagrams to it come from.
    relay: Mutex<Option<(Arc<UdpSocket>, SocketAddr)>>,
    count: AtomicU64,
    relays: AtomicU64,
    /// Logins refused because it was full.
    refusals: AtomicU64,
}

impl Fake {
    pub async fn new(how: How) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(at) = listener.local_addr().unwrap() else {
            panic!()
        };
        let inside = Arc::new(Inside {
            how: Mutex::new(how),
            begun: Instant::now(),
            reached: Mutex::default(),
            host: Mutex::default(),
            controls: Mutex::default(),
            relay: Mutex::default(),
            count: AtomicU64::new(0),
            relays: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
        });
        let mut accepting = JoinSet::new();
        accepting.spawn(inside.clone().accept(listener));
        Self {
            at: Proxy::new(at).unwrap(),
            times: QUICK,
            inside,
            accepting,
        }
    }

    fn set(&self, change: impl FnOnce(&mut How)) {
        change(&mut self.inside.how.lock().unwrap());
    }

    /// All names are of this machine, whatever the port.
    pub fn knows_names(&self) {
        *self.inside.host.lock().unwrap() = Some("127.0.0.1:0".parse().unwrap());
    }

    pub async fn way(&self) -> Socks {
        self.way_with(None).await
    }

    async fn way_with(&self, login: Option<&str>) -> Socks {
        let login = login.map(|l| Login::read(l.as_bytes()).unwrap());
        Socks::over(self.at, login, self.times).await.unwrap()
    }

    /// Ends every connection that a relay hangs on, and the relay with it.
    pub fn hang_up(&self) {
        self.inside.controls.lock().unwrap().abort_all();
    }

    pub fn reached(&self) -> Vec<(Duration, Reached)> {
        self.inside.reached.lock().unwrap().clone()
    }

    fn datagrams(&self) -> usize {
        let all = self.reached();
        let datagram = |r: &&(_, Reached)| matches!(r.1, Reached::Datagram(_));
        all.iter().filter(datagram).count()
    }

    fn connections(&self) -> u64 {
        self.inside.count.load(SeqCst)
    }

    /// From the relay, as it stands here.
    async fn says(&self, bytes: &[u8]) {
        let (relay, sift) = self.inside.relay.lock().unwrap().clone().unwrap();
        relay.send_to(bytes, sift).await.unwrap();
    }
}

impl Inside {
    fn how(&self) -> How {
        self.how.lock().unwrap().clone()
    }

    fn reach(&self, what: Reached) {
        let at = self.begun.elapsed();
        self.reached.lock().unwrap().push((at, what));
    }

    async fn accept(self: Arc<Self>, listener: TcpListener) {
        let mut serving = JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let id = self.count.fetch_add(1, SeqCst) + 1;
            self.reach(Reached::Connect(id));
            serving.spawn(self.clone().serve(stream, id));
        }
    }

    async fn hear(&self, stream: &mut TcpStream, id: u64, n: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; n];
        stream.read_exact(&mut bytes).await?;
        self.reach(Reached::Bytes(id, bytes.clone()));
        Ok(bytes)
    }

    async fn serve(self: Arc<Self>, stream: TcpStream, id: u64) {
        let _ = self.try_to_serve(stream, id).await;
    }

    async fn try_to_serve(self: Arc<Self>, mut stream: TcpStream, id: u64) -> io::Result<()> {
        let how = self.how();
        let head = self.hear(&mut stream, id, 2).await?;
        let offered = self.hear(&mut stream, id, head[1].into()).await?;
        if how.silent {
            sleep(60_000 * MS).await;
        }
        if let Some(answer) = how.method {
            stream.write_all(answer).await?;
            sleep(100 * MS).await;
            return Ok(());
        }
        if let Some((user, password)) = how.login {
            if !offered.contains(&2) {
                return stream.write_all(&[5, 0xff]).await;
            }
            stream.write_all(&[5, 2]).await?;
            let mut said = Vec::new();
            for _ in 0..2 {
                let skip = usize::from(said.is_empty());
                let n = self.hear(&mut stream, id, 1 + skip).await?[skip];
                let part = self.hear(&mut stream, id, n.into()).await?;
                said.push(String::from_utf8(part).unwrap());
            }
            if how.full && self.relays.load(SeqCst) > 0 {
                self.refusals.fetch_add(1, SeqCst);
                return stream.write_all(&[1, 1]).await;
            }
            if said != [user, password] {
                return stream.write_all(&[1, 1]).await;
            }
            stream.write_all(&[1, 0]).await?;
        } else {
            stream.write_all(&[5, 0]).await?;
        }
        let head = self.hear(&mut stream, id, 4).await?;
        let to = self.destination(&mut stream, id, head[3]).await?;
        if head[1] == 3 {
            let own = self.clone();
            let control = own.relay(stream, id);
            self.controls.lock().unwrap().spawn(control);
            return Ok(());
        }
        if let Some(answer) = how.connect {
            stream.write_all(&answer).await?;
            sleep(100 * MS).await;
            return Ok(());
        }
        let mut far = TcpStream::connect(to).await?;
        stream.write_all(&bound([127, 0, 0, 1], 9)).await?;
        let (mut here, mut there) = ([0; 1000], [0; 1000]);
        loop {
            // Whichever has something
            let (near_ready, far_ready) = poll_fn(|cx| {
                let near = stream.poll_read_ready(cx).is_ready();
                let far = far.poll_read_ready(cx).is_ready();
                match near || far {
                    true => Poll::Ready((near, far)),
                    false => Poll::Pending,
                }
            })
            .await;
            if near_ready && let Some(n) = now(stream.try_read(&mut here))? {
                self.reach(Reached::Bytes(id, here[..n].to_vec()));
                far.write_all(&here[..n]).await?;
            }
            if far_ready && let Some(n) = now(far.try_read(&mut there))? {
                stream.write_all(&there[..n]).await?;
            }
        }
    }

    async fn destination(
        &self,
        stream: &mut TcpStream,
        id: u64,
        kind: u8,
    ) -> io::Result<SocketAddrV4> {
        if kind == 1 {
            let at = self.hear(stream, id, 6).await?;
            return Ok(address(&at));
        }
        let n = self.hear(stream, id, 1).await?[0];
        let named = self.hear(stream, id, usize::from(n) + 2).await?;
        let port = u16::from_be_bytes(*named.last_chunk().unwrap());
        let host = self.host.lock().unwrap().unwrap();
        Ok(SocketAddrV4::new(*host.ip(), port))
    }

    /// Until the connection ends.
    async fn relay(self: Arc<Self>, mut control: TcpStream, id: u64) {
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let out = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        self.relays.fetch_add(1, SeqCst);
        let answer = (self.how().relay)(relay.local_addr().unwrap().port());
        control.write_all(&answer).await.unwrap();
        let mut both = JoinSet::new();
        let (own, to, from) = (self.clone(), out.clone(), relay.clone());
        both.spawn(async move {
            let mut buffer = [0; 3000];
            loop {
                let Ok((n, sift)) = from.recv_from(&mut buffer).await else {
                    continue;
                };
                own.reach(Reached::Datagram(buffer[..n].to_vec()));
                *own.relay.lock().unwrap() = Some((from.clone(), sift));
                let (at, front) = match buffer[3] {
                    1 => (address(&buffer[4..10]), 10),
                    _ => {
                        let host = own.host.lock().unwrap().unwrap();
                        (host, 7 + usize::from(buffer[4]))
                    }
                };
                let _ = to.send_to(&buffer[front..n], at).await;
            }
        });
        let own = self.clone();
        both.spawn(async move {
            let mut buffer = [0; 3000];
            loop {
                let Ok((n, SocketAddr::V4(from))) = out.recv_from(&mut buffer).await else {
                    continue;
                };
                if own.how().mute {
                    continue;
                }
                let sift = own.relay.lock().unwrap().clone().unwrap().1;
                let packet = in_front(from, &buffer[..n]);
                relay.send_to(&packet, sift).await.unwrap();
            }
        });
        let mut buffer = [0; 100];
        while let Ok(n @ 1..) = control.read(&mut buffer).await {
            self.reach(Reached::Bytes(id, buffer[..n].to_vec()));
        }
        self.relays.fetch_sub(1, SeqCst);
    }
}

/// What was read, if there was something. The end is an error here.
fn now(read: io::Result<usize>) -> io::Result<Option<usize>> {
    match read {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        read => read.map(Some),
    }
}

fn address(bytes: &[u8]) -> SocketAddrV4 {
    let ip: [u8; 4] = bytes[..4].try_into().unwrap();
    SocketAddrV4::new(ip.into(), u16::from_be_bytes([bytes[4], bytes[5]]))
}

fn in_front(from: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let (ip, port) = (from.ip().octets(), from.port().to_be_bytes());
    [&[0, 0, 0, 1][..], &ip, &port, data].concat()
}

fn contact(at: SocketAddrV4) -> Contact {
    Filter::only_loopback().allow(at).unwrap()
}

pub(crate) async fn ready(way: &impl Transport) {
    let mut state = way.state();
    state.wait_for(|s| *s == State::Ready).await.unwrap();
}

async fn lost(way: &impl Transport) {
    let mut state = way.state();
    state.wait_for(|s| *s == State::Lost).await.unwrap();
}

async fn trouble(way: &Socks) -> Trouble {
    let mut trouble = way.trouble();
    let why = trouble.wait_for(Option::is_some).await.unwrap();
    why.unwrap()
}

/// A node that repeats what it hears.
async fn echo() -> (Contact, JoinSet<()>) {
    let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(at) = node.local_addr().unwrap() else {
        panic!()
    };
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut buffer = [0; 3000];
        loop {
            if let Ok((n, from)) = node.recv_from(&mut buffer).await {
                let _ = node.send_to(&buffer[..n], from).await;
            }
        }
    });
    (contact(at), tasks)
}

async fn listener() -> (TcpListener, Contact) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(at) = listener.local_addr().unwrap() else {
        panic!()
    };
    (listener, contact(at))
}

fn question(seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let target = NodeId(random(&mut rng));
    let (own, tx) = (NodeId(random(&mut rng)), Tx(random(&mut rng)));
    Query::FindNode { target }.encode(&own, tx)
}

/// What went to each datagram's destination, and each connection with all its bytes in one piece.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sum {
    datagrams: Vec<(SocketAddrV4, Vec<u8>)>,
    connections: BTreeMap<SocketAddrV4, Vec<u8>>,
}

fn sum(events: &[Event]) -> Sum {
    let mut all = Sum::default();
    for event in events {
        let Event::Sent(Sent { to, what, .. }) = event else {
            continue;
        };
        // The far end has given it its other name already
        let to = match to.ip().is_loopback() {
            true => named((*to).into()),
            false => *to,
        };
        match what {
            What::Datagram(bytes) => all.datagrams.push((to, bytes.clone())),
            What::Connect(_) => assert!(all.connections.insert(to, vec![]).is_none()),
            What::Bytes(_, bytes) => all.connections.get_mut(&to).unwrap().extend(bytes),
        }
    }
    all
}

/// SPEC 15, row 10 of 6.2: what reached the proxy is SOCKS5 as the owner arranged it, and in it exactly what the node and
/// the peer got, which is held to the rest of the table.
#[test]
fn what_reaches_the_proxy_is_in_the_table() {
    let file = format!("{USER}\n{PASSWORD}\n");
    for (has, asks) in [(false, false), (true, false), (true, true)] {
        live(async {
            let Far { node, recording } = far([192, 0, 2, 7]).await;
            let fake = Fake::new(How {
                login: asks.then_some((USER, PASSWORD)),
                ..How::default()
            })
            .await;
            let way = fake.way_with(has.then_some(&file)).await;
            ready(&way).await;
            assert_eq!(*way.trouble().borrow(), None);
            assert!(way.outage().is_none());
            crawl(&way, node).await;
            drop(way);
            sleep(200 * MS).await;
            let agreed = Agreed {
                login: has.then_some((USER.as_bytes(), PASSWORD.as_bytes())),
                asks,
                names: &[],
            };
            let through = proxied::unwrap(&fake.reached(), &agreed).unwrap();
            let events = recording.0.lock().unwrap().clone();
            assert_eq!(sum(&through), sum(&events));
            assert_eq!(sum(&through).datagrams.len(), 20);
            recording.check().unwrap();
            // The one for the relay, and the one for the peer
            assert_eq!(fake.connections(), 2);
        });
    }
}

/// Else a recording that misses things would pass.
#[test]
fn what_is_not_in_the_table_is_found_behind_the_proxy() {
    live(async {
        let Far { node, recording } = far([192, 0, 2, 7]).await;
        let fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        let ping = b"d1:ad2:id20:aaaaaaaaaaaaaaaaaaaae1:q4:ping1:t4:aaaa1:y1:qe";
        way.send(node, ping).unwrap();
        way.recv().await;
        proxied::unwrap(&fake.reached(), &Agreed::default()).unwrap();
        let broken = recording.check().unwrap_err();
        assert_eq!(broken.faults[0].rule, Rule::Ping);
        // And with something in front that nobody arranged
        way.shared
            .system
            .send(way.shared.relayed.now().relay.unwrap().addr(), ping)
            .unwrap();
        sleep(200 * MS).await;
        let fault = proxied::unwrap(&fake.reached(), &Agreed::default());
        assert_eq!(fault.unwrap_err().wrong, proxied::Wrong::Front);
    });
}

/// Each stops all sending, before the first packet to anybody, and says why.
#[test]
fn a_proxy_that_does_not_do_stops_all_sending_and_is_told() {
    fn refuses(_: u16) -> Vec<u8> {
        vec![5, 7, 0, 1, 0, 0, 0, 0, 0, 0]
    }
    fn refuses_and_says_no_more(_: u16) -> Vec<u8> {
        vec![5, 1, 0, 0]
    }
    fn elsewhere(port: u16) -> Vec<u8> {
        bound([127, 0, 0, 2], port)
    }
    fn no_port(_: u16) -> Vec<u8> {
        bound([127, 0, 0, 1], 0)
    }
    fn long(_: u16) -> Vec<u8> {
        let mut all = vec![5, 0, 0, 4];
        all.extend([0; 18]);
        all
    }
    fn by_name(_: u16) -> Vec<u8> {
        b"\x05\x00\x00\x03\x04plum\x01\x01".to_vec()
    }
    fn talks_on(port: u16) -> Vec<u8> {
        [bound([127, 0, 0, 1], port), vec![0]].concat()
    }
    let how = How::default;
    let login = Some((USER, PASSWORD));
    let relay = |relay| How { relay, ..how() };
    let method = |method| How {
        method: Some(method),
        ..how()
    };
    for (n, (how, file, want)) in [
        (How { login, ..how() }, None, Trouble::Login),
        (How { login, ..how() }, Some("plum\nfig"), Trouble::Login),
        (method(&[5, 0xff]), Some("plum\nfig"), Trouble::Login),
        (method(b"HT"), None, Trouble::Nonsense),
        (method(&[5, 2]), None, Trouble::Nonsense),
        (method(&[]), None, Trouble::Closed),
        (method(&[5]), None, Trouble::Closed),
        (relay(refuses), None, Trouble::NoDatagrams),
        (relay(refuses_and_says_no_more), None, Trouble::Refused),
        (relay(elsewhere), None, Trouble::Relay),
        (relay(no_port), None, Trouble::Relay),
        (relay(long), None, Trouble::Relay),
        (relay(by_name), None, Trouble::Relay),
        (relay(talks_on), None, Trouble::Nonsense),
        (
            How {
                silent: true,
                ..how()
            },
            None,
            Trouble::Silent,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        live(async {
            let silent = how.silent;
            let mut fake = Fake::new(how).await;
            if silent {
                fake.times = HASTY;
            }
            let way = fake.way_with(file).await;
            let (_echo, _tasks) = echo().await;
            assert_eq!(trouble(&way).await, want, "{n}");
            lost(&way).await;
            assert_eq!(way.send(_echo, b"question"), Err(Lost));
            let e = way.connect(_echo).await.err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
            assert!(way.outage().is_some());
            sleep(50 * MS).await;
            assert_eq!(fake.datagrams(), 0);
            // Only the greeting, the login and the wish for a relay
            let mut agreed = Agreed::default();
            let login = file.map(|f| f.split_once('\n').unwrap());
            agreed.login = login.map(|(a, b)| (a.as_bytes(), b.as_bytes()));
            agreed.asks = fake.inside.how().login.is_some() && file.is_some();
            assert_eq!(proxied::unwrap(&fake.reached(), &agreed), Ok(vec![]));
        });
    }
}

#[test]
fn a_proxy_that_is_not_there_is_told_with_what_the_system_says() {
    live(async {
        let nobody = Proxy::new(NOBODY).unwrap();
        let times = Times {
            setup: 10_000 * MS,
            ..QUICK
        };
        let way = Socks::over(nobody, None, times).await.unwrap();
        assert_eq!(trouble(&way).await, Trouble::Unreachable);
        assert_eq!(way.send(contact(NOBODY), b"question"), Err(Lost));
        while way.outage().unwrap().socket.is_none() {
            sleep(MS).await;
        }
        let outage = way.outage().unwrap();
        assert_eq!(outage.socket, Some(io::ErrorKind::ConnectionRefused));
        // It comes back when the proxy does
        assert!(!outage.fixed);
    });
}

/// The relay ends with the connection it was asked on, so nothing may leave until there is another.
#[test]
fn a_connection_that_the_proxy_ends_closes_everything_until_there_is_a_new_relay() {
    live(async {
        let mut fake = Fake::new(How::default()).await;
        fake.times = HASTY;
        let way = fake.way().await;
        ready(&way).await;
        let (node, _tasks) = echo().await;
        let (listener, peer) = listener().await;
        way.send(node, b"question").unwrap();
        assert_eq!(way.recv().await, (node.addr(), b"question".to_vec()));
        let mut stream = way.connect(peer).await.unwrap();
        let (mut far_end, _) = listener.accept().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        assert_eq!(far_end.read_u8().await.unwrap(), b'x');

        fake.set(|how| how.silent = true);
        fake.hang_up();
        lost(&way).await;
        assert_eq!(trouble(&way).await, Trouble::Closed);
        let e = stream.read(&mut [0]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        // At once at the other end too, though nobody touched it
        let mut rest = Vec::new();
        let _ = far_end.read_to_end(&mut rest).await;
        assert!(rest.is_empty());
        let before = fake.datagrams();
        // Through a whole try that comes to nothing
        for _ in 0..30 {
            assert_eq!(way.send(node, b"late"), Err(Lost));
            assert!(way.connect(peer).await.is_err());
            sleep(50 * MS).await;
        }
        assert_eq!(fake.datagrams(), before);
        assert_eq!(*way.trouble().borrow(), Some(Trouble::Silent));

        fake.set(|how| how.silent = false);
        ready(&way).await;
        assert_eq!(*way.trouble().borrow(), None);
        way.send(node, b"again").unwrap();
        assert_eq!(way.recv().await, (node.addr(), b"again".to_vec()));
        assert!(way.connect(peer).await.is_ok());
        assert!(stream.write(b"x").await.is_err());
        proxied::unwrap(&fake.reached(), &Agreed::default()).unwrap();
    });
}

#[test]
fn a_relay_that_gives_nothing_back_is_noticed_without_a_packet() {
    live(async {
        let mut fake = Fake::new(How::default()).await;
        fake.times = HASTY;
        let way = fake.way().await;
        ready(&way).await;
        let (node, _tasks) = echo().await;
        // Nothing was asked, so nothing is missing
        let mut state = way.state();
        state.borrow_and_update();
        assert!(timeout(2 * HASTY.silence, state.changed()).await.is_err());
        // Answered each time, for longer than the silence may last
        for _ in 0..10 {
            way.send(node, b"question").unwrap();
            timeout(HASTY.silence, way.recv()).await.unwrap();
            sleep(HASTY.silence / 5).await;
        }
        sleep(2 * HASTY.silence).await;
        assert!(!state.has_changed().unwrap());

        fake.set(|how| how.mute = true);
        let (before, begun) = (fake.reached().len(), Instant::now());
        way.send(node, b"question").unwrap();
        // One more does not start the clock again
        sleep(HASTY.silence * 4 / 5).await;
        way.send(node, b"question").unwrap();
        state.changed().await.unwrap();
        assert_eq!(*state.borrow(), State::Lost);
        let took = begun.elapsed();
        assert!(took >= HASTY.silence && took < HASTY.silence * 9 / 5);
        assert_eq!(trouble(&way).await, Trouble::Silent);
        assert_eq!(fake.reached()[before..].len(), 2, "only what was asked");
    });
}

/// Else a login that no longer holds is tried again with each peer.
#[test]
fn a_login_that_is_refused_later_stops_all_sending() {
    live(async {
        let login = Some((USER, PASSWORD));
        let mut fake = Fake::new(How {
            login,
            ..How::default()
        })
        .await;
        fake.times = HASTY;
        let way = fake.way_with(Some("plum\npe ar")).await;
        ready(&way).await;
        let (_listener, peer) = listener().await;
        fake.set(|how| how.login = Some((USER, "another")));
        assert!(way.connect(peer).await.is_err());
        // At once, before anything else had its turn
        assert_eq!(way.send(peer, b"question"), Err(Lost));
        assert_eq!(*way.state().borrow(), State::Lost);
        // And the next relay is asked for without waiting for the look at the silence
        let before = fake.connections();
        let again = async {
            while fake.connections() == before {
                sleep(5 * MS).await;
            }
        };
        timeout(HASTY.silence / 2, again).await.unwrap();
        assert_eq!(trouble(&way).await, Trouble::Login);
        // The proxy has it as before
        fake.set(|how| how.login = login);
        ready(&way).await;
        assert!(way.connect(peer).await.is_ok());
        // And that is over, also after that look
        let mut state = way.state();
        let changed = timeout(HASTY.silence * 3 / 2, state.changed()).await;
        assert!(changed.is_err());
    });
}

/// It was read before the loss and is told after it.
#[test]
fn a_refused_login_says_nothing_of_the_next_relay() {
    live(async {
        let fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        let old = way.shared.turn().number;
        fake.hang_up();
        lost(&way).await;
        ready(&way).await;
        way.shared.refused(old);
        assert_eq!(*way.state().borrow(), State::Ready);
        way.shared.refused(old + 1);
        assert_eq!(*way.state().borrow(), State::Lost);
        ready(&way).await;
    });
}

/// Else an answer to something earlier could stop the clock of what leaves, or it could go to a relay that is no more.
#[test]
fn nothing_changes_while_something_is_sent_to_the_relay() {
    let relayed = Relayed::default();
    assert_eq!(relayed.send(|_| panic!("there is no relay")), Err(Lost));
    assert!(relayed.now().waits.is_none());
    let proxy = Proxy::new(NOBODY).unwrap();
    relayed.now().relay = proxy.relay(NOBODY);
    let sent = relayed.send(|relay| {
        assert_eq!(relay.addr(), NOBODY);
        let now = relayed.now.try_lock();
        assert!(now.is_err(), "somebody else can change it");
        Ok(())
    });
    assert_eq!(sent, Ok(()));
    assert!(relayed.now().waits.is_some());
}

/// What waits unread was not shown to the guard either, so the way out ends rather than going on like that.
#[test]
fn a_relay_that_nobody_listens_to_counts_as_silent() {
    live(async {
        let mut fake = Fake::new(How::default()).await;
        fake.times = HASTY;
        let way = fake.way().await;
        ready(&way).await;
        let (node, _tasks) = echo().await;
        way.send(node, b"question").unwrap();
        lost(&way).await;
        assert_eq!(trouble(&way).await, Trouble::Silent);
    });
}

#[test]
fn only_whole_datagrams_from_the_relay_are_taken() {
    live(async {
        let fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        let (node, _tasks) = echo().await;
        way.send(node, b"question").unwrap();
        way.recv().await;
        let sift = fake.inside.relay.lock().unwrap().clone().unwrap().1;
        let from = "185.0.0.1:6881".parse().unwrap();
        let good = in_front(from, b"good");
        // In good form, and not from the relay
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(&good, sift).await.unwrap();
        stranger.send_to(b"good", sift).await.unwrap();
        for (at, byte) in [(0, 1), (2, 1), (2, 0x81), (3, 3), (3, 4)] {
            let mut bad = good.clone();
            bad[at] = byte;
            fake.says(&bad).await;
        }
        fake.says(&good[..9]).await;
        fake.says(b"").await;
        fake.says(&in_front("185.0.0.1:0".parse().unwrap(), b"bad"))
            .await;
        assert!(timeout(200 * MS, way.recv()).await.is_err());
        fake.says(&good).await;
        assert_eq!(way.recv().await, (from, b"good".to_vec()));
    });
}

/// The guard of `egress.forbid` looks into what the relay passes on, and its stop also ends the connection to the proxy.
#[test]
fn an_address_that_must_not_be_seen_ends_everything() {
    let forbid = |s| vec![Prefix4::parse(s).unwrap()];
    live(async {
        let node = far([192, 0, 2, 7]).await.node;
        let fake = Fake::new(How::default()).await;
        let fine = Guarded::new(fake.way().await, forbid("198.51.100.0/24"));
        ready(&fine).await;
        crawl(&fine, node).await;
        assert!(!*fine.hit().borrow());
        drop(fine);

        for by_name in [false, true] {
            let fake = Fake::new(How::default()).await;
            *fake.inside.host.lock().unwrap() = Some(node.addr());
            let way = Guarded::new(fake.way().await, forbid("192.0.2.0/24"));
            ready(&way).await;
            let (_listener, peer) = listener().await;
            let mut open = way.connect(peer).await.unwrap();
            let host = Name::new(HOST).unwrap();
            let sent = match by_name {
                true => way.send_name(&host, node.addr().port(), &question(3)),
                false => way.send(node, &question(3)),
            };
            sent.unwrap();
            assert!(timeout(500 * MS, way.recv()).await.is_err(), "handed on");
            assert!(*way.hit().borrow());
            assert!(open.write(b"x").await.is_err());
            // The proxy sees the connection end that the relay hangs on
            while fake
                .inside
                .controls
                .lock()
                .unwrap()
                .try_join_next()
                .is_none()
            {
                sleep(5 * MS).await;
            }
            // And hears nothing more
            let before = (fake.reached().len(), fake.connections());
            sleep(5 * QUICK.pause).await;
            assert_eq!((fake.reached().len(), fake.connections()), before);
            assert_eq!(way.send(node, &question(4)), Err(Lost));
            assert_eq!(*way.way().trouble().borrow(), None);
            // Nor does anything go on trying
            assert!(way.way().driver.is_finished());
        }
    });
}

/// It waits unread when the proxy hangs up.
#[test]
fn an_unread_answer_counts_when_the_way_out_is_lost() {
    live(async {
        let node = far([192, 0, 2, 7]).await.node;
        let fake = Fake::new(How::default()).await;
        let forbid = vec![Prefix4::parse("192.0.2.7").unwrap()];
        let way = Guarded::new(fake.way().await, forbid);
        ready(&way).await;
        way.send(node, &question(5)).unwrap();
        sleep(200 * MS).await;
        assert!(!*way.hit().borrow());
        fake.hang_up();
        way.hit().wait_for(|hit| *hit).await.unwrap();
        sleep(5 * QUICK.pause).await;
        assert_eq!(*way.state().borrow(), State::Lost);
    });
}

/// And when it comes in during the loss, before there is a new relay.
#[test]
fn an_answer_during_a_loss_counts_and_is_not_handed_on() {
    live(async {
        for (seen, hit) in [([192, 0, 2, 7], true), ([192, 0, 2, 8], false)] {
            let node = far(seen).await.node;
            let fake = Fake::new(How {
                mute: true,
                ..How::default()
            })
            .await;
            let forbid = vec![Prefix4::parse("192.0.2.7").unwrap()];
            let way = Guarded::new(fake.way().await, forbid);
            ready(&way).await;
            let asked = question(6);
            way.send(node, &asked).unwrap();
            while fake.datagrams() == 0 {
                sleep(MS).await;
            }
            fake.set(|how| how.silent = true);
            fake.hang_up();
            lost(&way).await;
            let at = asked.windows(5).position(|w| w == b"1:t4:").unwrap() + 5;
            let tx = &asked[at..at + 4];
            let answer = [&b"d2:ip6:"[..], &seen, b"\x1a\xe11:t4:", tx, b"1:y1:re"].concat();
            fake.says(&in_front(node.addr(), &answer)).await;
            fake.set(|how| how.silent = false);
            if hit {
                way.hit().wait_for(|hit| *hit).await.unwrap();
                assert_eq!(*way.state().borrow(), State::Lost);
            } else {
                ready(&way).await;
                assert!(timeout(200 * MS, way.recv()).await.is_err());
                assert!(!*way.hit().borrow());
            }
        }
    });
}

/// The new one stands before the guard has stopped believing the answer.
#[test]
fn an_answer_through_the_relay_before_is_shown_to_the_guard_only() {
    live(async {
        for (seen, hit) in [([192, 0, 2, 7], true), ([192, 0, 2, 8], false)] {
            let node = far(seen).await.node;
            let fake = Fake::new(How {
                mute: true,
                ..How::default()
            })
            .await;
            let forbid = vec![Prefix4::parse("192.0.2.7").unwrap()];
            let way = Guarded::new(fake.way().await, forbid);
            ready(&way).await;
            let asked = question(6);
            way.send(node, &asked).unwrap();
            while fake.datagrams() == 0 {
                sleep(MS).await;
            }
            // Its socket, which this keeps open
            let old = fake.inside.relay.lock().unwrap().clone();
            fake.hang_up();
            lost(&way).await;
            ready(&way).await;
            way.send(node, &question(7)).unwrap();
            let at = asked.windows(5).position(|w| w == b"1:t4:").unwrap() + 5;
            let tx = &asked[at..at + 4];
            let answer = [&b"d2:ip6:"[..], &seen, b"\x1a\xe11:t4:", tx, b"1:y1:re"].concat();
            let (relay, sift) = old.unwrap();
            let answer = in_front(node.addr(), &answer);
            relay.send_to(&answer, sift).await.unwrap();
            assert!(timeout(300 * MS, way.recv()).await.is_err(), "handed on");
            assert_eq!(*way.hit().borrow(), hit);
            assert_eq!(*way.state().borrow() == State::Lost, hit);
            let now = way.way().shared.relayed.now();
            assert!(now.waits.is_some() && !now.works, "no sign of the new one");
        }
    });
}

#[test]
fn relays_before_are_forgotten_in_time() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let relayed = Relayed::default();
        let seen = Arc::new(AtomicU64::new(0));
        let count = seen.clone();
        let look = move |_, _: &[u8]| {
            count.fetch_add(1, SeqCst);
            false
        };
        assert!(relayed.guard.set(Box::new(look)).is_ok());
        let at = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let proxy = Proxy::new(at(1)).unwrap();
        let packet = in_front("185.0.0.1:6881".parse().unwrap(), b"late");
        for port in [10, 11, 12] {
            relayed.now().replace(proxy.relay(at(port)).unwrap());
            sleep(KEPT / 2 - MS).await;
        }
        // Replaced a little less than 3 s ago, and half of that; and one that never was
        for (port, shown) in [(10, 1), (11, 2), (13, 2)] {
            relayed.sees(at(port), &packet);
            assert_eq!(seen.load(SeqCst), shown);
            assert!(!relayed.now().works);
        }
        sleep(2 * MS).await;
        relayed.sees(at(10), &packet);
        assert_eq!(seen.load(SeqCst), 2);
        relayed.now().replace(proxy.relay(at(14)).unwrap());
        assert_eq!(relayed.now().before.len(), 2);
    });
}

#[test]
fn names_go_to_the_proxy_as_names() {
    live(async {
        let (listener, peer) = listener().await;
        let (node, _tasks) = echo().await;
        let fake = Fake::new(How::default()).await;
        let way = Guarded::new(fake.way().await, vec![]);
        ready(&way).await;
        let host = Name::new(HOST).unwrap();

        *fake.inside.host.lock().unwrap() = Some(node.addr());
        way.send_name(&host, node.addr().port(), b"question")
            .unwrap();
        // Its answer says where it is
        assert_eq!(way.recv().await, (node.addr(), b"question".to_vec()));
        *fake.inside.host.lock().unwrap() = Some(peer.addr());
        let port = peer.addr().port();
        let mut stream = way.way().connect_name(&host, port).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let (mut end, _) = listener.accept().await.unwrap();
        let mut heard = [0; 5];
        end.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"hello");

        let agreed = Agreed {
            names: &[(HOST, node.addr()), (HOST, peer.addr())],
            ..Agreed::default()
        };
        let through = sum(&proxied::unwrap(&fake.reached(), &agreed).unwrap());
        let at = |c: Contact| named(c.addr().into());
        assert_eq!(through.datagrams, [(at(node), b"question".to_vec())]);
        assert_eq!(through.connections[&at(peer)], b"hello");
    });
}

#[test]
fn what_the_other_end_says_first_is_not_lost_and_a_refusal_has_its_reason() {
    use io::ErrorKind::*;
    live(async {
        let fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        let (_listener, peer) = listener().await;
        for answer in [
            bound([10, 0, 0, 1], 0),
            [&[5, 0, 0, 4][..], &[7; 18]].concat(),
            b"\x05\x00\x00\x03\x04plum\x01\x01".to_vec(),
            [&[5, 0, 0, 3, 255][..], &[7; 257]].concat(),
        ] {
            let all = [&answer[..], b"first"].concat();
            fake.set(|how| how.connect = Some(all));
            let mut stream = way.connect(peer).await.unwrap();
            let mut heard = [0; 5];
            stream.read_exact(&mut heard).await.unwrap();
            assert_eq!(&heard, b"first");
        }
        for (answer, want) in [
            (vec![5, 1, 0, 1], Other),
            (vec![5, 2, 0, 1], PermissionDenied),
            (vec![5, 3, 0, 1], NetworkUnreachable),
            (vec![5, 4, 0, 1], HostUnreachable),
            (vec![5, 5, 0, 1], ConnectionRefused),
            (vec![5, 6, 0, 1], TimedOut),
            (vec![5, 7, 0, 1], Unsupported),
            (vec![4, 0, 0, 1], InvalidData),
            (vec![5, 0, 0, 1, 1], UnexpectedEof),
            (vec![], UnexpectedEof),
        ] {
            fake.set(|how| how.connect = Some(answer.clone()));
            let e = way.connect(peer).await.err().unwrap();
            assert_eq!(e.kind(), want, "{answer:?}");
            assert!(!e.to_string().contains("127.0"));
        }
        // None of it is a reason to stop
        assert_eq!(*way.state().borrow(), State::Ready);
    });
}

/// A proxy that takes no more connections, while the relay goes on. It must not look as if the peer had refused.
#[test]
fn a_proxy_that_refuses_a_connection_is_not_the_peer() {
    live(async {
        let mut fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        // The listener goes with it, and what relays hang on does not
        fake.accepting.shutdown().await;
        let e = way.connect(contact(NOBODY)).await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
        assert_eq!(*way.state().borrow(), State::Ready);
    });
}

/// Also in the middle of a long pause: what is left would hold the login.
#[test]
fn dropping_it_during_a_pause_leaves_nothing_behind() {
    live(async {
        let mut fake = Fake::new(How {
            method: Some(&[5, 0xff]),
            ..How::default()
        })
        .await;
        fake.times.pause = 60_000 * MS;
        let way = fake.way().await;
        assert_eq!(trouble(&way).await, Trouble::Login);
        let shared = Arc::downgrade(&way.shared);
        drop(way);
        let gone = async {
            while shared.strong_count() > 0 {
                sleep(5 * MS).await;
            }
        };
        timeout(5_000 * MS, gone).await.unwrap();
    });
}

#[test]
fn dropping_it_ends_the_connection_to_the_proxy() {
    live(async {
        let fake = Fake::new(How::default()).await;
        let way = fake.way().await;
        ready(&way).await;
        let shared = Arc::downgrade(&way.shared);
        drop(way);
        while fake
            .inside
            .controls
            .lock()
            .unwrap()
            .try_join_next()
            .is_none()
        {
            sleep(5 * MS).await;
        }
        while shared.strong_count() > 0 {
            sleep(5 * MS).await;
        }
        assert_eq!(fake.connections(), 1);
    });
}

#[test]
fn pauses_grow_and_grow_longer_after_a_no() {
    let sec = Duration::from_secs;
    // SPEC 6.4
    assert_eq!(
        (TIMES.silence, TIMES.setup, TIMES.pause, TIMES.steady),
        (sec(20), sec(10), sec(1), sec(600))
    );
    let after = |failed, trouble| pause(TIMES.pause, failed, trouble);
    for trouble in [
        Trouble::Unreachable,
        Trouble::Silent,
        Trouble::Closed,
        Trouble::Refused,
    ] {
        let all = [0, 1, 2, 5, 6, 31, 32, u32::MAX].map(|n| after(n, trouble));
        assert_eq!(all, [1, 2, 4, 32, 60, 60, 60, 60].map(sec));
    }
    for trouble in [
        Trouble::Login,
        Trouble::NoDatagrams,
        Trouble::Relay,
        Trouble::Nonsense,
    ] {
        let all = [0, 1, 2, 9, 10, 32, u32::MAX].map(|n| after(n, trouble));
        assert_eq!(all, [1, 2, 4, 512, 600, 600, 600].map(sec));
    }
}

#[test]
fn after_a_no_a_relay_has_to_last_before_the_pauses_begin_anew() {
    use Trouble::{Closed, Login, Silent};
    let sec = Duration::from_secs;
    let (short, long) = (Some(sec(599)), Some(sec(600)));
    let all = |steps: &[(Option<Duration>, Trouble)]| -> Vec<u64> {
        let mut tries = Tries::default();
        let pauses = steps.iter().map(|(w, t)| tries.pause(&TIMES, *w, *t));
        pauses.map(|p| p.as_secs()).collect()
    };
    // Nothing was refused: whatever gave something back is enough
    let calm = [
        (None, Silent),
        (None, Silent),
        (Some(sec(1)), Closed),
        (None, Closed),
    ];
    assert_eq!(all(&calm), [1, 2, 1, 2]);
    // The relay works each time, and the login is refused each time
    let mut want: Vec<_> = (0..10).map(|n| 1 << n).collect();
    want.extend([600, 600]);
    assert_eq!(all(&[(short, Login); 12]), want);
    // Another end in between changes nothing, nor does a relay that gave nothing back
    let mixed = [
        (short, Login),
        (short, Closed),
        (None, Silent),
        (short, Login),
    ];
    assert_eq!(all(&mixed), [1, 2, 4, 8]);
    // One that lasted does, and then a short one is enough again
    let lasted = [
        (short, Login),
        (short, Login),
        (long, Closed),
        (None, Closed),
        (short, Closed),
    ];
    assert_eq!(all(&lasted), [1, 2, 1, 2, 1]);
    let again = [
        (short, Login),
        (short, Login),
        (long, Login),
        (short, Login),
    ];
    assert_eq!(all(&again), [1, 2, 1, 2]);
}

/// A proxy with a limit on sessions, that has no other word for it.
#[test]
fn a_login_refused_for_peers_only_is_tried_less_and_less_and_by_one() {
    live(async {
        let login = Some((USER, PASSWORD));
        let how = |full| How {
            login,
            full,
            ..How::default()
        };
        let fake = Fake::new(how(true)).await;
        let way = Arc::new(fake.way_with(Some("plum\npe ar")).await);
        let (node, _tasks) = echo().await;
        let begun = Instant::now();
        // The pauses are 100, 200, 400 and 800 ms
        for n in 1..=4 {
            ready(&*way).await;
            way.send(node, b"question").unwrap();
            way.recv().await;
            let mut all = JoinSet::new();
            for _ in 0..32 {
                let way = way.clone();
                all.spawn(async move { way.connect(node).await.is_ok() });
            }
            while let Some(made) = all.join_next().await {
                assert!(!made.unwrap());
            }
            assert_eq!(fake.inside.refusals.load(SeqCst), n);
        }
        assert!(begun.elapsed() >= 700 * MS);

        // Taken once, they go side by side
        let fake = Fake::new(how(false)).await;
        let way = Arc::new(fake.way_with(Some("plum\npe ar")).await);
        ready(&*way).await;
        let (_listener, peer) = listener().await;
        let mut all = JoinSet::new();
        for _ in 0..8 {
            let way = way.clone();
            all.spawn(async move { way.connect(peer).await.is_ok() });
        }
        while let Some(made) = all.join_next().await {
            assert!(made.unwrap());
        }
        let _one = way.shared.first.lock().await;
        let made = timeout(2_000 * MS, way.connect(peer)).await;
        assert!(made.unwrap().is_ok(), "it waits for nobody");
        assert_eq!(*way.state().borrow(), State::Ready);
    });
}

/// It was asked for before the loss, so it ends with it, even if there is a new relay when its turn comes.
#[test]
fn a_connection_that_waits_for_its_turn_ends_at_a_loss() {
    live(async {
        for loss in [false, true] {
            let login = Some((USER, PASSWORD));
            let fake = Fake::new(How {
                login,
                ..How::default()
            })
            .await;
            let way = fake.way_with(Some("plum\npe ar")).await;
            ready(&way).await;
            let (_listener, peer) = listener().await;
            let turn = way.shared.first.lock().await;
            let mut waits = std::pin::pin!(way.connect(peer));
            assert!(timeout(50 * MS, waits.as_mut()).await.is_err());
            if loss {
                fake.hang_up();
                lost(&way).await;
                ready(&way).await;
            }
            let before = fake.connections();
            drop(turn);
            let made = waits.await;
            assert_eq!(made.is_err(), loss);
            assert_eq!(fake.connections() - before, u64::from(!loss));
        }
    });
}

/// Seen from outside: a try that comes to nothing is followed by a longer pause, and a relay that worked by the shortest.
#[test]
fn the_proxy_is_not_asked_all_the_time() {
    live(async {
        let fake = Fake::new(How {
            relay: |_| vec![5, 1, 0, 1],
            ..How::default()
        })
        .await;
        let way = fake.way().await;
        // After 0, 100, 300, 700 and 1500 ms
        sleep(1100 * MS).await;
        assert!(
            (2..=4).contains(&fake.connections()),
            "{}",
            fake.connections()
        );
        fake.set(|how| how.relay = How::default().relay);
        ready(&way).await;
        let (node, _tasks) = echo().await;
        for _ in 0..3 {
            way.send(node, b"question").unwrap();
            way.recv().await;
            fake.hang_up();
            lost(&way).await;
            let begun = Instant::now();
            ready(&way).await;
            assert!(begun.elapsed() < 12 * QUICK.pause);
        }
    });
}

#[test]
fn it_shows_no_address() {
    let ip = Ipv4Addr::new(198, 51, 100, 7);
    let proxy = Proxy::new(SocketAddrV4::new(ip, 1080)).unwrap();
    assert!(!format!("{proxy:?} {:?}", Trouble::Relay).contains("198"));
}
