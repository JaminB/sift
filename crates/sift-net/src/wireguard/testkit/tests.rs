use super::*;
use crate::{
    sim::run,
    wireguard::tests::far::{ECHO, Far, OWN, config},
};
use sift_wire::{addr::Filter, tunnel::Tunnel};
use std::task::Waker;

fn tunnel() -> Tunnel {
    config(2, "192.0.2.7:51820", "DNS = 10.64.0.1", false)
}

/// Everything back and forth until neither end has more to say.
fn settle(bench: &Bench, far: &mut Far) {
    loop {
        bench.turn();
        let back = far.step(bench.left());
        if back.is_empty() {
            return;
        }
        back.iter().for_each(|d| bench.deliver(d));
    }
}

#[test]
fn the_bench_is_a_tunnel() {
    run(async {
        let bench = Bench::new(&tunnel());
        let mut far = Far::new(2, false, 1420);
        assert_eq!(bench.state(), State::Lost);
        settle(&bench, &mut far);
        assert_eq!(bench.state(), State::Ready);

        let node = "9.9.9.9:6881".parse().unwrap();
        let to = SocketAddrV4::new(OWN, PORT);
        far.inject.push(udp(node, to, b"marble"));
        settle(&bench, &mut far);
        assert_eq!(bench.recv(), Some((node, b"marble".to_vec())));
        assert_eq!(bench.recv(), None);

        let to = Filter::new(Vec::new()).allow(node).unwrap();
        assert_eq!(node.port(), ECHO);
        let mut stream = bench.connect(to, 0xc001).unwrap();
        settle(&bench, &mut far);
        let mut cx = Context::from_waker(Waker::noop());
        let wrote = Pin::new(&mut stream).poll_write(&mut cx, b"marble");
        assert!(matches!(wrote, Poll::Ready(Ok(6))));
        settle(&bench, &mut far);
        let mut bytes = [0; 9];
        let mut buf = ReadBuf::new(&mut bytes);
        let read = Pin::new(&mut stream).poll_read(&mut cx, &mut buf);
        assert!(matches!(read, Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"marble");
        assert_eq!(bench.connections(), 1);
        drop(stream);
        settle(&bench, &mut far);
        assert_eq!(bench.connections(), 0);
    });
}

#[test]
fn the_bench_hands_on_the_answer_to_a_name() {
    run(async {
        let bench = Bench::new(&tunnel());
        let mut far = Far::new(2, false, 1420);
        settle(&bench, &mut far);
        let name = Name::new("moss.example").unwrap();
        let server = tunnel().dns[0];
        let mut told = bench.ask(server, &name, 9, 0xc001);
        let mut packet = sift_wire::dns::question(9, &name);
        // It is an answer, and there is no such name
        (packet[2], packet[3]) = (0x81, 3);
        let to = SocketAddrV4::new(OWN, 0xc001);
        far.inject.push(udp(server.addr(), to, &packet));
        settle(&bench, &mut far);
        assert_eq!(told.try_recv(), Ok(Answer::Nothing));
    });
}

#[test]
fn packets_are_read_as_the_tunnel_does() {
    let (node, to) = ("9.9.9.9:6881".parse().unwrap(), SocketAddrV4::new(OWN, 5));
    let mut packet = udp(node, to, b"marble");
    assert_eq!(read(&packet, OWN), Some((node, 5, Some(&b"marble"[..]))));
    assert_eq!(read(&packet, *node.ip()), None);
    packet[25] ^= 1;
    assert_eq!(read(&packet, OWN), None);
}
