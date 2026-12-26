//! With real sockets and real time, on 127.0.0.1 only.

use super::*;
use crate::{
    gate::State,
    transport::Transport,
    wireguard::{
        Wireguard,
        tests::far::{ECHO, Far, config},
    },
};
use sift_wire::addr::Filter;
use std::{
    future::poll_fn,
    net::{SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{interval, timeout},
};

fn real(test: impl Future<Output = ()>) {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().unwrap();
    let limited = async { timeout(Duration::from_secs(20), test).await };
    runtime.block_on(limited).expect("in time");
}

async fn local() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

fn port(socket: &UdpSocket) -> u16 {
    socket.local_addr().unwrap().port()
}

async fn recv(socket: &Socket) -> Vec<u8> {
    let mut buf = vec![0; 65_536];
    let n = poll_fn(|cx| socket.poll_recv(cx, &mut buf)).await.unwrap();
    buf.truncate(n);
    buf
}

/// The endpoint of a config never moves: what comes from elsewhere, even from the same machine, is not let in.
#[test]
fn it_hears_and_speaks_to_the_endpoint_alone() {
    real(async {
        let (endpoint, stranger) = (local().await, local().await);
        let text = format!("127.0.0.1:{}", port(&endpoint));
        let socket = Socket::open(config(2, &text, "", false).endpoint);
        let socket = socket.await.unwrap();
        poll_fn(|cx| socket.poll_room(cx)).await;
        socket.send(b"marble").unwrap();
        let mut buf = [0; 99];
        let (n, sift) = endpoint.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"marble");

        for _ in 0..3 {
            stranger.send_to(b"from elsewhere", sift).await.unwrap();
        }
        // Longer than any packet of the tunnel, and still whole. macOS sends at most 9,216 bytes
        endpoint.send_to(&[7; 9000], sift).await.unwrap();
        endpoint.send_to(b"last", sift).await.unwrap();
        assert!(recv(&socket).await == [7; 9000]);
        assert_eq!(recv(&socket).await, b"last");
    });
}

/// As after a change of this machine's address, which a test cannot bring about.
#[test]
fn connected_anew_it_is_as_before() {
    real(async {
        let (endpoint, stranger) = (local().await, local().await);
        let text = format!("127.0.0.1:{}", port(&endpoint));
        let socket = Socket::open(config(2, &text, "", false).endpoint);
        let socket = socket.await.unwrap();
        let mut buf = [0; 99];
        for _ in 0..50 {
            socket.renew().unwrap();
            poll_fn(|cx| socket.poll_room(cx)).await;
            socket.send(b"marble").unwrap();
            let (n, sift) = endpoint.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"marble");
            stranger.send_to(b"from elsewhere", sift).await.unwrap();
            endpoint.send_to(b"back", sift).await.unwrap();
            assert_eq!(recv(&socket).await, b"back");
        }
    });
}

#[test]
fn a_tunnel_works_over_it() {
    real(async {
        let endpoint = local().await;
        let text = format!("127.0.0.1:{}", port(&endpoint));
        let mut far = Far::new(2, false, 1420);
        let sift = Wireguard::open(config(2, &text, "", false)).await.unwrap();
        tokio::spawn(async move {
            let mut clock = interval(Duration::from_millis(5));
            let (mut buf, mut sift) = (vec![0; 65_536], None::<SocketAddr>);
            loop {
                clock.tick().await;
                let mut came = Vec::new();
                while let Ok((n, from)) = endpoint.try_recv_from(&mut buf) {
                    came.push(buf[..n].to_vec());
                    // One source port for the whole run
                    assert_eq!(*sift.get_or_insert(from), from);
                }
                for datagram in far.step(came) {
                    endpoint.send_to(&datagram, sift.unwrap()).await.unwrap();
                }
            }
        });
        let mut state = sift.state();
        state.wait_for(|s| *s == State::Ready).await.unwrap();
        let to: SocketAddrV4 = format!("9.9.9.9:{ECHO}").parse().unwrap();
        let to = Filter::new(Vec::new()).allow(to).unwrap();
        sift.send(to, b"marble").unwrap();
        assert_eq!(sift.recv().await, (to.addr(), b"marble".to_vec()));
        let mut stream = sift.connect(to).await.unwrap();
        stream.write_all(&[7; 50_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut back = Vec::new();
        stream.read_to_end(&mut back).await.unwrap();
        assert!(back == [7; 50_000]);
    });
}
