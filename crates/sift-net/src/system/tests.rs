use super::*;
use std::{panic::AssertUnwindSafe, pin::pin, time::Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const MS: Duration = Duration::from_millis(1);
/// Refuses a connection: no system gives this port to a test that asks for any, and nothing listens on it.
pub const NOBODY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);

impl System {
    /// Of the socket that nodes know.
    pub fn port(&self) -> u16 {
        self.udp.local_addr().unwrap().port()
    }
}

/// With the system's clock and sockets, and an end.
fn live<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async { timeout(30_000 * MS, test).await.expect("it hangs") })
}

fn v4(a: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(a) = a else { panic!() };
    a
}

async fn system() -> Arc<System> {
    let system = System::open().await.unwrap();
    system.ready();
    Arc::new(system)
}

async fn node() -> (UdpSocket, SocketAddrV4) {
    let node = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = v4(node.local_addr().unwrap());
    (node, at)
}

async fn listener() -> (TcpListener, SocketAddrV4) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = v4(listener.local_addr().unwrap());
    (listener, at)
}

/// Both ends of a connection.
async fn pair(system: &Arc<System>) -> (Stream, TcpStream) {
    let (listener, at) = listener().await;
    // The system accepts by itself
    let near = system.connect(at).await.unwrap();
    (near, listener.accept().await.unwrap().0)
}

/// Whether the other end is over: closed or reset, not only silent.
async fn is_over(far: &mut TcpStream) -> bool {
    let mut rest = Vec::new();
    let read = timeout(5000 * MS, far.read_to_end(&mut rest)).await;
    read.is_ok()
}

async fn arrives(at: &UdpSocket) -> Option<Vec<u8>> {
    let mut buffer = [0; 100];
    let got = timeout(200 * MS, at.recv_from(&mut buffer)).await.ok()?;
    Some(buffer[..got.unwrap().0].to_vec())
}

#[test]
fn datagrams_go_and_come_and_one_that_is_too_long_is_dropped() {
    live(async {
        let system = system().await;
        let (node, at) = node().await;
        // The first one too: tokio would drop it if nobody had waited for room
        system.send(at, b"question").unwrap();
        let mut buffer = [0; 100];
        let (n, from) = node.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], b"question");
        assert!(from.ip().is_loopback());
        node.send_to(&[1; MAX_DATAGRAM + 1], from).await.unwrap();
        node.send_to(&[2; 5000], from).await.unwrap();
        node.send_to(&[3; MAX_DATAGRAM], from).await.unwrap();
        assert_eq!(system.recv().await, (at, vec![3; MAX_DATAGRAM]));
    });
}

#[test]
fn nothing_leaves_before_it_is_ready_and_after_it_is_lost() {
    live(async {
        let system = Arc::new(System::open().await.unwrap());
        let ((node, at), (listener, there)) = (node().await, listener().await);
        let refused = async || {
            assert_eq!(system.send(at, b"x"), Err(Lost));
            let e = system.connect(there).await.err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
            assert_eq!(arrives(&node).await, None);
            assert!(timeout(100 * MS, listener.accept()).await.is_err());
        };
        refused().await;
        system.ready();
        system.send(at, b"y").unwrap();
        assert_eq!(arrives(&node).await.unwrap(), b"y");
        system.lose(None);
        refused().await;
        system.ready();
        system.send(at, b"z").unwrap();
        assert_eq!(arrives(&node).await.unwrap(), b"z");
        system.stop();
        system.ready();
        assert_eq!(*system.state().borrow(), State::Lost);
        refused().await;
    });
}

#[test]
fn what_comes_in_during_a_loss_is_not_handed_on() {
    live(async {
        let system = system().await;
        let (node, _) = node().await;
        let own = system.udp.local_addr().unwrap();
        system.lose(None);
        node.send_to(b"old", own).await.unwrap();
        assert!(timeout(200 * MS, system.recv()).await.is_err());
        system.ready();
        // Also when nobody reads until it is over
        for n in 0..100 {
            node.send_to(&[n; 500], own).await.unwrap();
        }
        tokio::time::sleep(50 * MS).await;
        system.lose(None);
        system.ready();
        node.send_to(b"new", own).await.unwrap();
        assert_eq!(system.recv().await.1, b"new");
    });
}

/// Windows says at the next call that a node was not there. That call must not count as lost for another node.
#[test]
fn nodes_that_are_not_there_do_not_hide_the_others() {
    live(async {
        let system = system().await;
        let (node, at) = node().await;
        // Not a port that was let go: the system could give it to another test, which would hear from this one
        let nobody = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), at.port());
        for n in 0..100u8 {
            system.send(nobody, b"x").unwrap();
            if n % 10 == 0 {
                tokio::time::sleep(MS).await;
            }
        }
        for n in 0..10 {
            system.send(nobody, b"x").unwrap();
            system.send(at, &[n]).unwrap();
            let mut buffer = [0; 10];
            let (_, from) = node.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[0], n);
            node.send_to(&[n], from).await.unwrap();
            assert_eq!(system.recv().await, (at, vec![n]));
        }
    });
}

/// What is thrown away at a loss, and what comes in during one, is inspected all the same.
#[test]
fn every_datagram_is_inspected_and_one_can_end_all_sending() {
    live(async {
        let bad = |system: &System| {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let all = seen.clone();
            system.inspect(Box::new(move |from, packet| {
                all.lock().unwrap().push((from, packet.to_vec()));
                packet == b"bad"
            }));
            seen
        };
        for unread in [true, false] {
            let system = system().await;
            let seen = bad(&system);
            let (node, at) = node().await;
            let own = system.udp.local_addr().unwrap();
            node.send_to(b"fine", own).await.unwrap();
            assert_eq!(system.recv().await.1, b"fine");
            if !unread {
                system.lose(None);
            }
            node.send_to(b"bad", own).await.unwrap();
            node.send_to(b"later", own).await.unwrap();
            tokio::time::sleep(50 * MS).await;
            if unread {
                system.lose(None);
            }
            // Handed on is none of them
            assert!(timeout(100 * MS, system.recv()).await.is_err());
            let want = [&b"fine"[..], b"bad", b"later"].map(|p| (at, p.to_vec()));
            assert_eq!(*seen.lock().unwrap(), want);
            system.ready();
            assert_eq!(*system.state().borrow(), State::Lost);
        }
    });
}

/// Whoever crawls for a week opens millions.
#[test]
fn connections_that_are_over_are_forgotten() {
    live(async {
        let system = system().await;
        for _ in 0..20 {
            drop(pair(&system).await);
        }
        assert!(system.core().connections.len() <= 1);
    });
}

/// Requests are small, and each would wait for the one before it.
#[test]
fn a_connection_does_not_hold_small_writes_back() {
    live(async {
        let (near, _far) = pair(&system().await).await;
        let inside = near.connection.inside();
        let Slot::Open(tcp) = &inside.slot else {
            panic!("not open");
        };
        assert!(tcp.nodelay().unwrap());
    });
}

/// Linux refuses a datagram to port 0; Windows and macOS take it.
#[cfg(target_os = "linux")]
#[test]
fn a_datagram_that_cannot_be_sent_calls_for_a_look() {
    live(async {
        let system = system().await;
        let (_node, at) = node().await;
        system.send(at, b"x").unwrap();
        assert!(timeout(50 * MS, system.trouble()).await.is_err());
        let nowhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        assert_eq!(system.send(nowhere, b"x"), Ok(()));
        timeout(100 * MS, system.trouble()).await.unwrap();
    });
}

#[test]
fn a_connection_carries_bytes_both_ways_and_ends() {
    live(async {
        let system = system().await;
        let (mut near, mut far) = pair(&system).await;
        near.write_all(b"question").await.unwrap();
        let mut buffer = [0; 8];
        far.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"question");
        far.write_all(b"answer").await.unwrap();
        let mut buffer = [0; 6];
        near.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"answer");
        near.shutdown().await.unwrap();
        assert_eq!(far.read(&mut buffer).await.unwrap(), 0);

        let (near, mut far) = pair(&system).await;
        drop(near);
        assert!(is_over(&mut far).await);
    });
}

/// Nothing is left for the system to send, however much was written.
#[test]
fn a_connection_that_is_dropped_leaves_nothing_to_send() {
    live(async {
        let system = system().await;
        let (mut near, mut far) = pair(&system).await;
        let written = fill(&mut near).await;
        drop(near);
        tokio::time::sleep(100 * MS).await;
        assert!(rest(&mut far).await < written);
    });
}

/// Writes until there is no more room, and says how much went in.
async fn fill(near: &mut Stream) -> usize {
    let mut written = 0;
    while let Ok(n) = timeout(300 * MS, near.write(&[0; 64 << 10])).await {
        written += n.unwrap();
    }
    written
}

/// How much still arrives until it is over.
async fn rest(far: &mut TcpStream) -> usize {
    let (mut got, mut buffer) = (0, vec![0; 64 << 10]);
    loop {
        match timeout(5000 * MS, far.read(&mut buffer)).await {
            Ok(Ok(0) | Err(_)) => return got,
            Ok(Ok(n)) => got += n,
            Err(_) => panic!("still open"),
        }
    }
}

#[test]
fn a_loss_closes_what_is_open_and_wakes_who_waits() {
    live(async {
        let system = system().await;
        let (mut near, mut far) = pair(&system).await;
        let (full, mut full_far) = pair(&system).await;
        let (mut reads, mut writes) = tokio::io::split(full);
        let written = tokio::spawn(async move {
            let mut written = 0;
            loop {
                match writes.write(&[0; 64 << 10]).await {
                    Ok(n) => written += n,
                    Err(e) => return (e.kind(), written),
                }
            }
        });
        let waits = tokio::spawn(async move { reads.read(&mut [0; 9]).await.unwrap_err().kind() });
        tokio::time::sleep(500 * MS).await;
        system.lose(None);
        let begun = Instant::now();
        // Though its owner still has it and did not look
        assert!(is_over(&mut far).await);
        let took = begun.elapsed();
        let ((how, written), read) = (written.await.unwrap(), waits.await.unwrap());
        assert_eq!((how, read), (io::ErrorKind::NetworkDown, how));
        assert!(took < 2000 * MS, "{took:?}");
        assert!(rest(&mut full_far).await < written);

        // For good
        system.ready();
        let e = near.write(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        assert_eq!(e.to_string(), "the way out is lost");
        let e = near.read(&mut [0]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        assert!(near.shutdown().await.is_err() && near.flush().await.is_err());
        let (mut near, mut far) = pair(&system).await;
        near.write_all(b"x").await.unwrap();
        assert_eq!(far.read(&mut [0; 9]).await.unwrap(), 1);
    });
}

/// However short the loss.
#[test]
fn an_attempt_does_not_outlive_a_loss() {
    live(async {
        let system = system().await;
        let (_listener, at) = listener().await;
        let mut attempt = pin!(system.connect(at));
        let first = poll_fn(|cx| Poll::Ready(attempt.as_mut().poll(cx).is_pending())).await;
        assert!(first);
        system.lose(None);
        system.ready();
        let e = attempt.await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
    });
}

#[test]
fn a_refused_connection_says_so_without_the_address_and_calls_for_a_look() {
    live(async {
        let system = system().await;
        let at = NOBODY;
        let e = system.connect(at).await.err().unwrap();
        assert!(!format!("{e} {e:?}").contains("127."), "{e:?}");
        timeout(100 * MS, system.trouble()).await.unwrap();
    });
}

/// The way out stays lost here, so that nothing leaves even when the fence is broken.
/// The connection to a proxy, without which there would be no way out ever.
#[test]
fn a_control_connection_outlives_a_loss_and_not_the_end() {
    live(async {
        let system = Arc::new(System::open().await.unwrap());
        let (listener, at) = listener().await;
        assert!(system.connect(at).await.is_err());
        let mut near = system.control(at).await.unwrap();
        let mut far = listener.accept().await.unwrap().0;
        system.ready();
        let mut other = system.connect(at).await.unwrap();
        system.lose(None);
        assert!(other.write(b"x").await.is_err());
        near.write_all(b"x").await.unwrap();
        assert_eq!(far.read_u8().await.unwrap(), b'x');
        assert!(!system.stopped());

        system.stop();
        assert!(system.stopped());
        // Closed already, though nobody touched it
        assert!(is_over(&mut far).await);
        assert!(near.write(b"x").await.is_err());
        let e = system.control(at).await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        system.ready();
        assert_eq!(*system.state().borrow(), State::Lost);
    });
}

/// The answer that ends all sending comes in during a loss and waits unread.
#[test]
fn what_is_forgotten_is_inspected() {
    live(async {
        let system = System::open().await.unwrap();
        system.inspect(Box::new(|_, packet| packet == b"end"));
        let (node, at) = node().await;
        let from = system.udp.local_addr().unwrap();
        for (said, stopped) in [(b"yes", false), (b"end", true)] {
            node.send_to(said, from).await.unwrap();
            sleep(100 * MS).await;
            system.forget();
            assert_eq!(system.stopped(), stopped);
            system.ready();
            assert_eq!(system.send(at, b"question").is_err(), stopped);
            system.lose(None);
        }
    });
}

/// Else `forget` could come between the reading and the look, and find nothing.
#[test]
fn nothing_else_is_read_until_a_datagram_was_inspected() {
    live(async {
        let system = Arc::new(System::open().await.unwrap());
        let (own, seen) = (Arc::downgrade(&system), Arc::new(Mutex::new(Vec::new())));
        let tell = seen.clone();
        system.inspect(Box::new(move |_, _| {
            let system = own.upgrade().unwrap();
            let held = system.reading.try_lock().is_err();
            tell.lock().unwrap().push(held);
            false
        }));
        system.ready();
        let (node, _) = node().await;
        let from = system.udp.local_addr().unwrap();
        node.send_to(b"yes", from).await.unwrap();
        assert_eq!(system.recv().await.1, b"yes");
        assert_eq!(*seen.lock().unwrap(), [true]);
    });
}

#[test]
fn a_build_for_tests_reaches_this_machine_only() {
    let outside = SocketAddrV4::new([192, 0, 2, 1].into(), 9);
    live(async {
        let system = Arc::new(System::open().await.unwrap());
        assert!(system.udp.local_addr().unwrap().ip().is_loopback());
        let send = AssertUnwindSafe(|| system.send(outside, b"x"));
        assert!(std::panic::catch_unwind(send).is_err());
        let other = system.clone();
        let connect = tokio::spawn(async move { other.connect(outside).await.map(drop) });
        assert!(connect.await.unwrap_err().is_panic());
        let ask = tokio::spawn(async move { system.ask(outside, b"x", |_, _| Some(())).await });
        assert!(ask.await.unwrap_err().is_panic());
    });
}

#[test]
fn the_system_says_where_packets_would_leave_from() {
    assert!(look() == Look::From(Ipv4Addr::LOCALHOST));
    // A shortage of sockets says nothing about the way
    assert!(ask(Err(io::ErrorKind::QuotaExceeded.into())) == Look::Unknown);
    let (inside, home) = (Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 168, 1, 2));
    let there = Ipv4Addr::new(192, 0, 2, 1);
    assert!(leaves_from(home, there) == Look::From(home));
    for own in [inside, Ipv4Addr::UNSPECIFIED] {
        assert!(leaves_from(own, there) == Look::Nowhere(io::ErrorKind::NetworkUnreachable));
    }
}

fn unbound() -> std::net::UdpSocket {
    std::net::UdpSocket::bind((HERE, 0)).unwrap()
}

/// The port of the only question that is open.
fn port_of(system: &System) -> u16 {
    let connection = system.core().connections[0].upgrade().unwrap();
    let inside = connection.inside();
    let Slot::Asking(udp) = &inside.slot else {
        panic!("no question");
    };
    udp.local_addr().unwrap().port()
}

fn is_free(port: u16) -> bool {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

/// Though whoever asked did not look, and when it was given up.
#[test]
fn a_loss_closes_the_socket_of_a_question() {
    live(async {
        let system = system().await;
        let (server, at) = node().await;
        for lost in [true, false] {
            let mut asking = Box::pin(system.ask(at, b"question", |_, _| Some(())));
            assert!(timeout(50 * MS, &mut asking).await.is_err());
            assert_eq!(arrives(&server).await.unwrap(), b"question");
            let port = port_of(&system);
            assert!(!is_free(port));
            if lost {
                system.lose(None);
                assert!(is_free(port));
                system.ready();
                let e = asking.await.unwrap_err();
                assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
            } else {
                drop(asking);
                assert!(is_free(port));
            }
        }
    });
}

#[test]
fn no_question_leaves_while_the_way_out_is_lost() {
    live(async {
        let system = Arc::new(System::open().await.unwrap());
        let (server, at) = node().await;
        let e = system.ask(at, b"x", |_, _| Some(())).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        assert_eq!(arrives(&server).await, None);
        // Lost before it could leave: nobody has polled since it was opened
        system.ready();
        let held = system.hold(false, || asking(unbound(), at, false).map(Slot::Asking));
        let held = held.unwrap();
        system.lose(None);
        system.ready();
        let sent = poll_fn(|cx| held.asking(WRITER, cx, |udp, cx| udp.poll_send(cx, b"x")));
        assert_eq!(sent.await.unwrap_err().kind(), io::ErrorKind::NetworkDown);
        assert_eq!(arrives(&server).await, None);
    });
}

/// The answer, however much nonsense comes first, and only what `read` takes for it. A question is no connection.
#[test]
fn a_question_waits_for_its_answer() {
    live(async {
        let system = system().await;
        let (server, at) = node().await;
        let answer = tokio::spawn(async move {
            let mut buffer = [0; 100];
            let (_, from) = server.recv_from(&mut buffer).await.unwrap();
            for wrong in [&[1; 5000][..], &[2; MAX_DATAGRAM + 1], b"", b"wrong"] {
                server.send_to(wrong, from).await.unwrap();
            }
            server.send_to(b"right", from).await.unwrap();
            server
        });
        let read = |from, data: &[u8]| (from == at && data == b"right").then_some(data.len());
        assert_eq!(system.ask(at, b"question", read).await.unwrap(), 5);
        let server = answer.await.unwrap();

        let mut held = system
            .hold(false, || asking(unbound(), at, false).map(Slot::Asking))
            .unwrap();
        assert!(held.write(b"x").await.is_err());
        assert!(poll_fn(|cx| held.poll_open(cx)).await.is_err());
        assert_eq!(arrives(&server).await, None);
    });
}

/// Some systems say so, and it changes nothing: whoever asks has a time limit.
#[test]
fn a_server_that_is_not_there_is_a_silent_one() {
    live(async {
        let system = system().await;
        let asking = system.ask(NOBODY, b"x", |_, _| Some(()));
        assert!(timeout(300 * MS, asking).await.is_err());
    });
}

/// The program refuses one, and a build for tests has no other.
#[test]
fn a_server_on_this_machine_is_known_before_anything_is_sent() {
    live(async {
        let (server, at) = node().await;
        let e = asking(unbound(), at, true).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(!e.to_string().contains("127."));
        assert!(asking(unbound(), at, false).is_ok());
        assert_eq!(arrives(&server).await, None);
    });
}

/// Nothing is sent to any of these.
#[test]
fn only_a_server_that_nobody_here_has_the_address_of_is_asked() {
    use io::ErrorKind::{AddrNotAvailable, InvalidInput, PermissionDenied, QuotaExceeded};
    let ip = |last| Ipv4Addr::new(192, 168, 77, last);
    let no = Err(AddrNotAvailable);
    for (bound, own, server, want) in [
        (no, ip(5), ip(1), Ok(())),
        // Two addresses on one card: Linux asks the second from the first
        (Ok(()), ip(5), ip(6), Err(InvalidInput)),
        (Ok(()), ip(5), ip(5), Err(InvalidInput)),
        (no, ip(5), ip(5), Err(InvalidInput)),
        (no, Ipv4Addr::LOCALHOST, ip(5), Err(InvalidInput)),
        // Nothing is known
        (Err(PermissionDenied), ip(5), ip(1), Err(PermissionDenied)),
        (Err(QuotaExceeded), ip(5), ip(1), Err(QuotaExceeded)),
    ] {
        let said = not_here(bound.map_err(io::Error::from), own.into(), server.into());
        assert_eq!(said.map_err(|e| e.kind()), want);
    }
    // What each system says of an address that it has, and of one that nobody has
    let bind = |ip| std::net::UdpSocket::bind((ip, 0)).map(drop);
    assert!(bind(Ipv4Addr::LOCALHOST).is_ok());
    let nobodys = bind(Ipv4Addr::new(192, 0, 2, 1)).unwrap_err();
    assert_eq!(nobodys.kind(), AddrNotAvailable);
}
