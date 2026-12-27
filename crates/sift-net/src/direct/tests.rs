use super::*;
use crate::{
    guard::Guarded,
    names::tests::{From, Script, Seen, Way, reply},
    sim::{
        Answer, Link, Reply, Rng, Sent, Sim, What, World,
        emission::{self, Event, Rule},
    },
    system::tests::NOBODY,
};
use sha1::{Digest, Sha1};
use sift_wire::{
    addr::Filter,
    egress::{self, Prefix4},
    id::{InfoHash, NodeId},
    krpc::{self, Message, Query, Tx},
    peer::{Fetch, PeerId, Step},
};
use std::{
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

const GONE: Look = Look::Nowhere(io::ErrorKind::NetworkUnreachable);
pub const MS: Duration = Duration::from_millis(1);
const ONE: Look = Look::From(Ipv4Addr::new(192, 168, 1, 2));
const OTHER: Look = Look::From(Ipv4Addr::new(10, 8, 0, 2));

/// With the system's clock and sockets, and an end.
pub fn live<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async { timeout(30_000 * MS, test).await.expect("it hangs") })
}

pub fn contact(at: SocketAddr) -> Contact {
    let SocketAddr::V4(at) = at else { panic!() };
    Filter::only_loopback().allow(at).unwrap()
}

/// A whole yes from now on.
fn yes() -> Option<tokio::time::Instant> {
    Some(tokio::time::Instant::now() + egress::YES_LASTS)
}

/// The keeper says yes over and over, for as long as anybody listens.
fn always() -> Leave {
    let (say, leave) = watch::channel(yes());
    tokio::spawn(async move {
        while say.send(yes()).is_ok() {
            sleep(100 * MS).await;
        }
    });
    leave
}

fn once() -> Leave {
    watch::channel(yes()).1
}

/// The way out of a machine that the test can change.
async fn on(first: Look) -> (Direct, Arc<Mutex<Look>>) {
    let look = Arc::new(Mutex::new(first));
    let seen = look.clone();
    let direct = Direct::over(move || *seen.lock().unwrap(), vec![], always());
    let direct = direct.await.unwrap();
    (direct, look)
}

#[test]
fn a_look_decides_where_packets_leave_from() {
    let (a, b) = (Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(10, 8, 0, 2));
    for (own, seen, want) in [
        (None, ONE, Some(a)),
        (None, GONE, None),
        (None, Look::Unknown, None),
        (Some(a), ONE, Some(a)),
        (Some(a), OTHER, Some(b)),
        (Some(a), GONE, None),
        (Some(a), Look::Unknown, Some(a)),
    ] {
        assert_eq!(after(own, seen), want);
    }
}

#[test]
fn it_is_ready_when_the_system_has_a_way_and_says_each_change() {
    live(async {
        let understood = Understood::read(Understood::WORDS).unwrap();
        let real = Direct::open(understood, None, once()).await.unwrap();
        assert_eq!(*real.state().borrow(), State::Ready);

        let (direct, look) = on(GONE).await;
        let mut state = direct.state();
        assert_eq!(*state.borrow_and_update(), State::Lost);
        let outage = direct.outage().unwrap();
        assert_eq!(
            (outage.socket, outage.fixed),
            (Some(io::ErrorKind::NetworkUnreachable), false)
        );
        for (now, want) in [
            (ONE, State::Ready),
            (GONE, State::Lost),
            (OTHER, State::Ready),
        ] {
            *look.lock().unwrap() = now;
            let begun = Instant::now();
            state.changed().await.unwrap();
            assert_eq!(*state.borrow_and_update(), want);
            assert_eq!(direct.outage().is_some(), want == State::Lost);
            // SPEC 6.4 says 2 s
            assert!(begun.elapsed() < 3000 * MS);
        }
        // A loss lasts from its first look on
        *look.lock().unwrap() = GONE;
        state.wait_for(|s| *s == State::Lost).await.unwrap();
        sleep(2500 * MS).await;
        assert!(direct.outage().unwrap().lasts >= 2500 * MS);
        *look.lock().unwrap() = OTHER;
        state.wait_for(|s| *s == State::Ready).await.unwrap();
        state.borrow_and_update();
        // No news
        for same in [Look::Unknown, OTHER] {
            *look.lock().unwrap() = same;
            assert!(timeout(2500 * MS, state.changed()).await.is_err());
        }
    });
}

/// The filter of addresses has to refuse it, whichever it is by now.
#[test]
fn it_says_its_own_address_before_it_is_ready() {
    live(async {
        let (direct, look) = on(GONE).await;
        let (own, mut state) = (direct.own(), direct.state());
        assert_eq!(*own.borrow(), None);
        for (now, want) in [(ONE, [192, 168, 1, 2]), (OTHER, [10, 8, 0, 2])] {
            *look.lock().unwrap() = now;
            state.changed().await.unwrap();
            state.wait_for(|s| *s == State::Ready).await.unwrap();
            assert_eq!(*own.borrow(), Some(want.into()));
        }
        *look.lock().unwrap() = GONE;
        direct.own().wait_for(Option::is_none).await.unwrap();
        assert_eq!(*direct.state().borrow(), State::Lost);
    });
}

/// Seen from another thread, many times: whoever sees `Ready` finds the address.
#[test]
fn its_own_address_is_never_late() {
    let system = live(System::open()).unwrap();
    let (tell, own) = watch::channel(None);
    for _ in 0..500 {
        std::thread::scope(|threads| {
            let state = system.state();
            let own = own.clone();
            let seen = threads.spawn(move || {
                while *state.borrow() == State::Lost {
                    std::hint::spin_loop();
                }
                *own.borrow()
            });
            std::thread::yield_now();
            follow(&system, &tell, ONE);
            assert!(seen.join().unwrap().is_some());
        });
        follow(&system, &tell, GONE);
    }
}

#[test]
fn another_address_breaks_what_was_open() {
    live(async {
        let (direct, look) = on(ONE).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = contact(listener.local_addr().unwrap());
        let mut stream = direct.connect(to).await.unwrap();
        *look.lock().unwrap() = OTHER;
        let e = stream.read(&mut [0]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        // It goes on from the new one
        let mut state = direct.state();
        state.wait_for(|s| *s == State::Ready).await.unwrap();
        assert!(direct.connect(to).await.is_ok());
    });
}

#[test]
fn trouble_is_looked_at_sooner_and_not_without_end() {
    live(async {
        let looks = Arc::new(AtomicU32::new(0));
        let count = looks.clone();
        let look = move || {
            count.fetch_add(1, SeqCst);
            ONE
        };
        let direct = Direct::over(look, vec![], once());
        let direct = direct.await.unwrap();
        assert_eq!(looks.load(SeqCst), 1);
        let nobody = contact(NOBODY.into());
        assert!(direct.connect(nobody).await.is_err());
        let (begun, before) = (Instant::now(), looks.load(SeqCst));
        while looks.load(SeqCst) == before {
            sleep(MS).await;
        }
        assert!(begun.elapsed() < 1000 * MS);
        // All at once, as when the network is gone
        let (begun, before) = (Instant::now(), looks.load(SeqCst));
        while begun.elapsed() < 500 * MS {
            let _ = timeout(5 * MS, direct.connect(nobody)).await;
            sleep(MS).await;
        }
        let most = begun.elapsed().as_millis() as u32 / 100 + 2;
        assert!(looks.load(SeqCst) - before <= most);
    });
}

#[test]
fn dropping_it_ends_everything() {
    live(async {
        let (direct, look) = on(ONE).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = contact(listener.local_addr().unwrap());
        let mut stream = direct.connect(to).await.unwrap();
        assert_eq!(Arc::strong_count(&look), 2);
        drop(direct);
        assert!(stream.write(b"x").await.is_err());
        // Nobody looks any more
        while Arc::strong_count(&look) > 1 {
            sleep(MS).await;
        }
    });
}

/// What the far end of the sockets sees, in the order it happened, for the emission check. The senders here are the
/// system's own sockets: nothing of this passes a simulator.
#[derive(Clone)]
pub struct Recording(pub Arc<Mutex<Vec<Event>>>, Instant);

impl Recording {
    fn sent(&self, to: SocketAddr, what: What) {
        let (to, at) = (named(to), self.1.elapsed());
        self.add(Event::Sent(Sent { at, to, what }));
    }

    fn add(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub fn check(&self) -> Result<(), emission::Broken> {
        emission::check(&self.0.lock().unwrap(), &[])
    }
}

/// The check wants public addresses, and a test has this machine only. So the recording has another name for it, wherever
/// the address stands, and no rule has to be left out.
const NAMED: Ipv4Addr = Ipv4Addr::new(185, 0, 0, 1);

pub fn named(at: SocketAddr) -> SocketAddrV4 {
    SocketAddrV4::new(NAMED, contact(at).addr().port())
}

const DICT: &[u8] =
    b"d6:lengthi1e4:name13:glass-harbour12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaae";

fn hash() -> [u8; 20] {
    Sha1::digest(DICT).into()
}

/// A node that samples one hash and names one peer for it. Its answers say that they went to `seen`.
async fn node(socket: UdpSocket, peer: SocketAddr, seen: [u8; 4], recording: Recording) {
    let own = socket.local_addr().unwrap();
    let mut buffer = [0; 2048];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        let asked = buffer[..n].to_vec();
        recording.sent(own, What::Datagram(asked.clone()));
        let at = asked.windows(5).position(|w| w == b"1:t4:").unwrap() + 5;
        let answer = |peer: Ipv4Addr, port: u16| {
            [
                &b"d2:ip6:"[..],
                &seen,
                b"\x1a\xe11:rd2:id20:bbbbbbbbbbbbbbbbbbbb5:nodes0:7:samples20:",
                &hash(),
                b"6:valuesl6:",
                &peer.octets(),
                &port.to_be_bytes(),
                b"ee1:t4:",
                &asked[at..at + 4],
                b"1:y1:re",
            ]
            .concat()
        };
        let heard = answer(NAMED, peer.port());
        recording.add(Event::Heard(named(own), heard));
        let answer = answer(Ipv4Addr::LOCALHOST, peer.port());
        socket.send_to(&answer, from).await.unwrap();
    }
}

/// A peer that has the info dict and gives it out.
async fn peer(listener: TcpListener, recording: Recording) {
    let own = listener.local_addr().unwrap();
    let mut id = 0;
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        id += 1;
        recording.sent(own, What::Connect(id));
        let mut heard = Vec::new();
        let mut buffer = [0; 2048];
        let mut said = 0;
        while let Ok(n @ 1..) = stream.read(&mut buffer).await {
            recording.sent(own, What::Bytes(id, buffer[..n].to_vec()));
            heard.extend_from_slice(&buffer[..n]);
            let message = |id: u8, body: &[u8]| {
                let length = (body.len() as u32 + 2).to_be_bytes();
                [&length[..], &[20, id], body].concat()
            };
            if said == 0 && heard.len() > 68 {
                said = 1;
                let hello = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{}ee", DICT.len());
                let start = b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0";
                let own = b"cccccccccccccccccccc";
                let all = [&start[..], &hash(), own, &message(0, hello.as_bytes())];
                stream.write_all(&all.concat()).await.unwrap();
            }
            if said == 1 && heard.windows(8).any(|w| w == b"msg_type") {
                said = 2;
                let piece = [&b"d8:msg_typei1e5:piecei0ee"[..], DICT].concat();
                // Under the number that Sift gave it
                let piece = message(heard_number(&heard), &piece);
                stream.write_all(&piece).await.unwrap();
            }
        }
    }
}

fn heard_number(hello: &[u8]) -> u8 {
    let name = b"11:ut_metadatai";
    let at = hello.windows(name.len()).position(|w| w == name).unwrap() + name.len();
    hello[at] - b'0'
}

pub struct Far {
    pub node: Contact,
    pub recording: Recording,
}

pub async fn far(seen: [u8; 4]) -> Far {
    let recording = Recording(Arc::default(), Instant::now());
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (at, there) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    tokio::spawn(node(udp, there, seen, recording.clone()));
    tokio::spawn(peer(tcp, recording.clone()));
    Far {
        node: contact(at),
        recording,
    }
}

pub fn random<const N: usize>(rng: &mut Rng) -> [u8; N] {
    std::array::from_fn(|_| rng.below(256) as u8)
}

/// Asks the node everything Sift ever asks, and gets the info dict from the peer it names.
pub async fn crawl(way: &impl Transport, node: Contact) {
    let mut rng = Rng::new(7);
    let own = NodeId(random(&mut rng));
    let filter = Filter::only_loopback();
    let mut peers = Vec::new();
    let mut found = None;
    for step in 0..20 {
        let query = match (step, found) {
            (0, _) => Query::FindNode {
                target: NodeId(random(&mut rng)),
            },
            (19, Some(info_hash)) => Query::GetPeers { info_hash },
            _ => Query::SampleInfohashes {
                target: NodeId(random(&mut rng)),
            },
        };
        let tx = Tx(random(&mut rng));
        way.send(node, &query.encode(&own, tx)).unwrap();
        let (from, data) = way.recv().await;
        assert_eq!(from, node.addr());
        let Ok(Message::Response(answered, r)) = krpc::parse(&data, &filter).message else {
            panic!("no answer");
        };
        assert_eq!(answered, tx);
        found = r.samples.map(|s| s.hashes[0]);
        peers = r.peers;
    }
    let want = InfoHash(hash());
    let mut stream = way.connect(peers[0]).await.unwrap();
    let (mut fetch, hello) = Fetch::new(want, &PeerId(random(&mut rng)), 1 << 20);
    stream.write_all(&hello).await.unwrap();
    let mut buffer = [0; 1000];
    loop {
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0);
        match fetch.receive(&buffer[..n]).unwrap() {
            Step::Ask(requests) => stream.write_all(&requests).await.unwrap(),
            Step::Done(dict) => return assert_eq!(dict.bytes(), DICT),
            _ => {}
        }
    }
}

/// SPEC 15: the same check as in the simulator, over what really left the system's sockets.
#[test]
fn what_leaves_the_systems_sockets_is_in_the_table() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let (direct, _look) = on(ONE).await;
        crawl(&direct, far.node).await;
        drop(direct);
        sleep(200 * MS).await;
        far.recording.check().unwrap();
        let events = far.recording.0.lock().unwrap().clone();
        let count = |f: fn(&What) -> bool| {
            let sent = events.iter();
            sent.filter(|e| matches!(e, Event::Sent(s) if f(&s.what)))
                .count()
        };
        assert_eq!(count(|w| matches!(w, What::Datagram(_))), 20);
        assert_eq!(count(|w| matches!(w, What::Connect(_))), 1);
        assert!(count(|w| matches!(w, What::Bytes(..))) >= 2);
    });
}

/// Else a recording that misses things would pass.
#[test]
fn what_is_not_in_the_table_is_found_in_the_recording() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let (direct, _look) = on(ONE).await;
        let ping = b"d1:ad2:id20:aaaaaaaaaaaaaaaaaaaae1:q4:ping1:t4:aaaa1:y1:qe";
        direct.send(far.node, ping).unwrap();
        direct.recv().await;
        let broken = far.recording.check().unwrap_err();
        assert_eq!(broken.faults[0].rule, Rule::Ping);
    });
}

/// The answer that says so waits unread when the address changes.
#[test]
fn an_unread_answer_counts_when_the_address_changes() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let (direct, look) = on(ONE).await;
        let way = Guarded::new(direct, vec![Prefix4::parse("192.0.2.7").unwrap()]);
        let mut rng = Rng::new(9);
        let target = NodeId(random(&mut rng));
        let query = Query::FindNode { target };
        let query = query.encode(&NodeId(random(&mut rng)), Tx(random(&mut rng)));
        way.send(far.node, &query).unwrap();
        *look.lock().unwrap() = OTHER;
        let mut hit = way.hit();
        hit.wait_for(|hit| *hit).await.unwrap();
        assert_eq!(*way.state().borrow(), State::Lost);
    });
}

/// The guard of `egress.forbid`, with real sockets.
#[test]
fn an_address_that_must_not_be_seen_ends_all_sending() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let forbid = |s| vec![Prefix4::parse(s).unwrap()];
        let (direct, _look) = on(ONE).await;
        let fine = Guarded::new(direct, forbid("198.51.100.0/24"));
        crawl(&fine, far.node).await;
        assert!(!*fine.hit().borrow());

        let (direct, look) = on(ONE).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let there = contact(listener.local_addr().unwrap());
        let mut open = direct.connect(there).await.unwrap();
        let (mut other_end, _) = listener.accept().await.unwrap();
        let way = Guarded::new(direct, forbid("192.0.2.0/24"));
        let mut rng = Rng::new(8);
        let query = Query::FindNode {
            target: NodeId(random(&mut rng)),
        };
        let query = query.encode(&NodeId(random(&mut rng)), Tx(random(&mut rng)));
        way.send(far.node, &query).unwrap();
        assert!(timeout(500 * MS, way.recv()).await.is_err(), "handed on");
        assert!(*way.hit().borrow());
        // At once: nobody touched `open`
        let mut end = Vec::new();
        let _ = timeout(1000 * MS, other_end.read_to_end(&mut end))
            .await
            .unwrap();
        assert!(end.is_empty());
        assert!(open.write(b"x").await.is_err());

        // Another network does not bring it back
        let before = far.recording.len();
        *look.lock().unwrap() = OTHER;
        sleep(2500 * MS).await;
        assert_eq!(way.send(far.node, &query), Err(Lost));
        assert!(way.connect(there).await.is_err());
        sleep(200 * MS).await;
        assert_eq!(far.recording.len(), before);
    });
}

/// A way out with name servers that the test plays, each a socket on this machine.
pub(crate) struct Named {
    pub direct: Direct,
    look: Arc<Mutex<Look>>,
    script: Arc<Mutex<Script>>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

pub(crate) async fn with_names(servers: bool) -> impl Way {
    self::servers(if servers { 2 } else { 0 }).await
}

pub(crate) async fn servers(servers: usize) -> Named {
    servers_with(servers, always()).await
}

pub(crate) async fn servers_with(servers: usize, leave: Leave) -> Named {
    let script: Arc<Mutex<Script>> = Arc::new(Mutex::new(Box::new(|_, _| vec![])));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut dns = Vec::new();
    for server in 0..servers {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = contact(socket.local_addr().unwrap()).addr();
        dns.push(Resolver::only_here(at));
        tokio::spawn(name_server(server, socket, script.clone(), seen.clone()));
    }
    let look = Arc::new(Mutex::new(ONE));
    let now = look.clone();
    let direct = Direct::over(move || *now.lock().unwrap(), dns, leave);
    Named {
        direct: direct.await.unwrap(),
        look,
        script,
        seen,
    }
}

async fn name_server(
    server: usize,
    socket: UdpSocket,
    script: Arc<Mutex<Script>>,
    seen: Arc<Mutex<Vec<Seen>>>,
) {
    let elsewhere = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buffer = [0; 2048];
    loop {
        // Windows says here that somebody no longer waits for an answer
        let Ok((n, from)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        let packet = buffer[..n].to_vec();
        let answers = script.lock().unwrap()(server, &packet);
        seen.lock().unwrap().push(Seen {
            server,
            port: from.port(),
            packet,
        });
        for (by, answer) in answers {
            let socket = match by {
                From::Asked => &socket,
                From::Elsewhere => &elsewhere,
            };
            let _ = socket.send_to(&answer, from).await;
        }
    }
}

impl Way for Named {
    fn script(&self, script: Script) {
        *self.script.lock().unwrap() = script;
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn node_port(&self) -> u16 {
        self.direct.system.port()
    }

    fn blink(&self) {
        self.direct.system.lose(None);
        self.direct.system.ready();
    }

    async fn lose(&self) {
        *self.look.lock().unwrap() = GONE;
        let mut state = self.direct.state();
        state.wait_for(|s| *s == State::Lost).await.unwrap();
    }

    async fn resolve(&self, name: &Name, filter: &Filter) -> io::Result<Vec<Contact>> {
        self.direct.resolve(name, 6881, filter).await
    }
}

const START: &str = "start.example";

/// What reached the name server, as the check wants it, and what the check says.
fn judge_names(seen: &[Seen], events: &[Event]) -> Result<(), emission::Broken> {
    let server = SocketAddrV4::new(NAMED, 53);
    let names = vec![START.to_owned()];
    let asked = seen.iter().map(|s| {
        Event::Sent(Sent {
            at: Duration::ZERO,
            to: server,
            what: What::Datagram(s.packet.clone()),
        })
    });
    let all = [Event::Names(server, names)].into_iter().chain(asked);
    let all: Vec<_> = all.chain(events.iter().cloned()).collect();
    emission::check(&all, &[])
}

/// SPEC 6.2, row 1, beside all the others.
#[test]
fn what_the_name_server_gets_is_in_the_table() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let way = servers(1).await;
        let name = Name::new(START).unwrap();
        let filter = Filter::new(vec![]);
        // Every byte that reached it, of a failed lookup and of ones that worked
        let e = way.resolve(&name, &filter).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        way.script(Box::new(|_, q| {
            vec![(From::Asked, reply(q, &[[185, 0, 0, 1]]))]
        }));
        for _ in 0..3 {
            way.resolve(&name, &filter).await.unwrap();
        }
        crawl(&way.direct, far.node).await;
        sleep(200 * MS).await;
        let seen = way.seen();
        assert_eq!(seen.len(), 5);
        let events = far.recording.0.lock().unwrap().clone();
        judge_names(&seen, &events).unwrap();

        // Whatever else would reach it is found
        let other = Name::new("other.example").unwrap();
        way.resolve(&other, &filter).await.unwrap();
        let seen = way.seen();
        assert_eq!(seen.len(), 6);
        let broken = judge_names(&seen, &events).unwrap_err();
        assert_eq!((broken.all, broken.faults[0].rule), (1, Rule::NameQuestion));
    });
}

/// The guard takes only what nodes are asked, so a question about a name goes past it, and never after a hit.
#[test]
fn names_are_looked_up_behind_the_guard_until_it_stops_all() {
    live(async {
        let far = far([192, 0, 2, 7]).await;
        let named = servers(1).await;
        named.script(Box::new(|_, q| {
            vec![(From::Asked, reply(q, &[[185, 0, 0, 1]]))]
        }));
        let way = Guarded::new(named.direct, vec![Prefix4::parse("192.0.2.7").unwrap()]);
        let (name, filter) = (Name::new(START).unwrap(), Filter::new(vec![]));
        way.way().resolve(&name, 1, &filter).await.unwrap();
        *named.script.lock().unwrap() = Box::new(|_, _| vec![]);
        let mut rng = Rng::new(5);
        let target = NodeId(random(&mut rng));
        let query = Query::FindNode { target };
        let query = query.encode(&NodeId(random(&mut rng)), Tx(random(&mut rng)));
        let begun = Instant::now();
        let mut open = Box::pin(way.way().resolve(&name, 1, &filter));
        assert!(timeout(200 * MS, &mut open).await.is_err());
        way.send(far.node, &query).unwrap();
        timeout(500 * MS, way.recv()).await.unwrap_err();
        assert_eq!(open.await.unwrap_err().kind(), io::ErrorKind::NetworkDown);
        assert!(begun.elapsed() < 1500 * MS);
        let after = way.way().resolve(&name, 1, &filter).await;
        assert_eq!(after.unwrap_err().kind(), io::ErrorKind::NetworkDown);
        assert_eq!(named.seen.lock().unwrap().len(), 2);
    });
}

#[test]
fn a_permit_ends_and_does_not_follow_to_another_address() {
    let at = tokio::time::Instant::now();
    let until = at + 1000 * MS;
    let mut permit = Permit::default();
    assert!(!permit.holds(at));
    permit.hear(Some(until));
    assert!(permit.holds(at) && permit.holds(until - MS));
    assert!(!permit.holds(until));
    permit.hear(None);
    assert!(!permit.holds(at));

    permit.hear(Some(until));
    permit.moved();
    assert!(!permit.holds(at));
    // This one can be about the time before
    permit.hear(Some(until));
    assert!(!permit.holds(at));
    permit.hear(Some(until));
    assert!(permit.holds(at));
    // A no in between is the late word
    permit.moved();
    permit.hear(None);
    permit.hear(Some(until));
    assert!(permit.holds(at));
}

/// Trouble once, at this time.
struct Once(Sim, tokio::time::Instant);

impl Door for Once {
    fn ready(&self) {
        self.0.set(State::Ready);
    }

    fn lose(&self, _: Option<io::ErrorKind>) {
        self.0.set(State::Lost);
    }

    async fn trouble(&self) {
        if tokio::time::Instant::now() >= self.1 {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep_until(self.1).await;
    }
}

/// Trouble just before the end is looked at, and the pause after that ends with the permit.
#[test]
fn a_permit_ends_on_time_whatever_happens_before() {
    crate::sim::run(async {
        let begun = tokio::time::Instant::now();
        let sim = Sim::new(5, Link::default(), Mute);
        let (_say, leave) = watch::channel(Some(begun + 1000 * MS));
        let door = Arc::new(Once(sim.clone(), begun + 950 * MS));
        let mut watch = Watch::new(door, leave);
        watch.see(ONE, true, begun);
        tokio::spawn(watch.run(|| ONE));
        let mut state = sim.state();
        assert_eq!(*state.borrow(), State::Ready);
        state.wait_for(|s| *s == State::Lost).await.unwrap();
        assert!((1000 * MS..1010 * MS).contains(&begun.elapsed()));
    });
}

impl Door for Sim {
    fn ready(&self) {
        self.set(State::Ready);
    }

    fn lose(&self, _: Option<io::ErrorKind>) {
        self.set(State::Lost);
    }

    fn trouble(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
}

/// The yes from before the loss still counts for the address from before, and for no other.
#[test]
fn a_yes_does_not_outlast_a_loss_that_ends_at_another_address() {
    crate::sim::run(async {
        let ends_at = |after: Look| {
            let sim = Sim::new(5, Link::default(), Mute);
            let now = tokio::time::Instant::now();
            let (say, leave) = watch::channel(yes());
            let mut watch = Watch::new(Arc::new(sim.clone()), leave);
            watch.see(ONE, true, now);
            assert_eq!(*sim.state().borrow(), State::Ready);
            watch.see(GONE, false, now);
            assert_eq!(*sim.state().borrow(), State::Lost);
            watch.see(after, false, now);
            let mut states = vec![*sim.state().borrow()];
            for _ in 0..2 {
                say.send_replace(yes());
                watch.see(after, true, now);
                states.push(*sim.state().borrow());
            }
            states
        };
        assert_eq!(ends_at(ONE), [State::Ready; 3]);
        assert_eq!(ends_at(OTHER), [State::Lost, State::Lost, State::Ready]);
    });
}

/// Is asked twice before it says that there is trouble.
struct Hesitant;

impl Door for Hesitant {
    fn ready(&self) {}

    fn lose(&self, _: Option<io::ErrorKind>) {}

    fn trouble(&self) -> impl Future<Output = ()> + Send {
        tokio::task::yield_now()
    }
}

#[test]
fn a_keeper_that_is_gone_is_not_waited_for_again() {
    crate::sim::run(async {
        let begun = tokio::time::Instant::now();
        let mut watch = Watch::new(Arc::new(Hesitant), once());
        assert!(!watch.wait().await);
        assert_eq!(begun.elapsed(), Duration::ZERO);
    });
}

struct Mute;

impl World for Mute {
    fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        vec![]
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        Answer::Silent
    }
}

/// What the machine is like from this second on: where packets leave from, and what the keeper says each second, if
/// anything.
type Machine = (u64, Look, Option<bool>);

/// The real loop over the simulator, with somebody who sends without end. In which tenths of a second something left.
fn sending(machine: &'static [Machine], secs: u64) -> Vec<u64> {
    crate::sim::run(async move {
        let sim = Sim::new(5, Link::default(), Mute);
        sim.set(State::Lost);
        let begun = tokio::time::Instant::now();
        let now = move || {
            let secs = begun.elapsed().as_secs();
            *machine.iter().rfind(|(from, ..)| *from <= secs).unwrap()
        };
        let (say, leave) = watch::channel(None);
        tokio::spawn(async move {
            // Its looks are not in step with the changes
            sleep(700 * MS).await;
            loop {
                if let Some(yes) = now().2 {
                    say.send_replace(if yes { self::yes() } else { None });
                }
                sleep(egress::LOOKED).await;
            }
        });
        let watch = Watch::new(Arc::new(sim.clone()), leave);
        tokio::spawn(watch.run(move || now().1));
        let mut rng = Rng::new(8);
        let own = NodeId(random(&mut rng));
        for n in 0..secs * 10 {
            sleep(100 * MS).await;
            let at = SocketAddrV4::new([185, 0, (n / 200) as u8, (n % 200) as u8].into(), 6881);
            let node = Filter::new(vec![]).allow(at).unwrap();
            let target = NodeId(random(&mut rng));
            let query = Query::FindNode { target };
            let query = query.encode(&own, Tx(random(&mut rng)));
            let _ = sim.send(node, &query);
        }
        let sent = sim.sent();
        sent.iter().map(|s| s.at.as_millis() as u64 / 100).collect()
    })
}

/// The first and the last tenth of each stretch in which something left.
fn stretches(sent: &[u64]) -> Vec<(u64, u64)> {
    let mut all: Vec<(u64, u64)> = Vec::new();
    for &at in sent {
        match all.last_mut() {
            Some((_, last)) if at <= *last + 1 => *last = at,
            _ => all.push((at, at)),
        }
    }
    all
}

/// SPEC 6.4: a VPN goes at 10 s, and is back or done without at 20 s.
#[test]
fn a_vpn_that_is_gone_stops_all_sending_until_the_keeper_lets_it() {
    let close = |at: u64, from: u64, most: u64| assert!((from..=from + most).contains(&at), "{at}");
    // Nothing before the keeper's first word. The address says nothing, as with routes that leave out 192.0.2.1
    let same: &[Machine] = &[
        (0, ONE, Some(true)),
        (10, ONE, Some(false)),
        (20, ONE, Some(true)),
    ];
    let sent = sending(same, 30);
    let [first, second] = stretches(&sent)[..] else {
        panic!("{sent:?}");
    };
    close(first.0, 7, 2);
    close(first.1, 100, 11);
    close(second.0, 200, 11);
    close(second.1, 298, 2);

    // The address changes with it, and the keeper sees it later than the crawler
    let other: &[Machine] = &[
        (0, OTHER, Some(true)),
        (10, ONE, Some(true)),
        (11, ONE, Some(false)),
        (20, OTHER, Some(true)),
    ];
    let sent = sending(other, 30);
    let [first, second] = stretches(&sent)[..] else {
        panic!("{sent:?}");
    };
    // The yes of 10.7 s comes with the look that finds the new address, and is not taken for it
    close(first.1, 100, 8);
    // At another address the second yes counts
    close(second.0, 200, 40);

    // The keeper says nothing any more
    let silent: &[Machine] = &[(0, ONE, Some(true)), (10, ONE, None)];
    let sent = sending(silent, 30);
    let [only] = stretches(&sent)[..] else {
        panic!("{sent:?}");
    };
    close(only.1, 100, 50);
    // Never a word, and never a yes
    for word in [&[(0, ONE, None)][..], &[(0, ONE, Some(false))]] {
        let word: &'static [Machine] = Box::leak(word.to_vec().into_boxed_slice());
        assert!(sending(word, 30).is_empty());
    }
    // It goes on as long as the keeper says yes
    let sent = sending(&[(0, ONE, Some(true))], 60);
    assert_eq!(stretches(&sent).len(), 1);
}
