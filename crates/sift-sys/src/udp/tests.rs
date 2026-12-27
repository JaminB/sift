use super::*;
use std::{
    net::{Ipv4Addr, UdpSocket},
    os::fd::AsFd,
};

#[test]
fn it_forgets_its_address_and_its_peer() {
    let open = |ip| UdpSocket::bind((ip, 0)).unwrap();
    let there = open(Ipv4Addr::LOCALHOST).local_addr().unwrap();
    let socket = open(Ipv4Addr::UNSPECIFIED);
    socket.connect(there).unwrap();
    assert!(socket.local_addr().unwrap().ip().is_loopback());
    disconnect(socket.as_fd()).unwrap();
    assert!(socket.local_addr().unwrap().ip().is_unspecified());
    assert!(socket.peer_addr().is_err());
    assert!(socket.send(b"x").is_err());
    socket.connect(there).unwrap();
    assert!(socket.local_addr().unwrap().ip().is_loopback());
}
