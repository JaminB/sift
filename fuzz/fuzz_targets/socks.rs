//! What a proxy answers, and the file with the login for it. The first byte says which: a datagram from the relay, the
//! answer to a request, a login as a file, a login as a message, the short answers before it, or a datagram to a node.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::{Input, ordinary};
use sift_wire::{
    addr::Filter,
    socks::{
        Bad, Follows, Login, MAX_LOGIN, MAX_LOGIN_FILE, Proxy, To, answer, bound, front, logged_in,
        open, wants_login,
    },
};
use std::net::{Ipv4Addr, SocketAddrV4};

const PROXY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 1080);

fn address(at: SocketAddrV4) -> [u8; 6] {
    let ([a, b, c, d], [hi, lo]) = (at.ip().octets(), at.port().to_be_bytes());
    [a, b, c, d, hi, lo]
}

/// What is taken has one written form.
fn datagram(packet: &[u8]) {
    if let Some((from, data)) = open(packet) {
        assert!(!from.ip().is_unspecified() && from.port() != 0);
        let again = [&[0, 0, 0, 1][..], &address(from), data].concat();
        assert!(again == packet);
    }
}

/// Whatever the proxy says, datagrams go to its own address.
fn request(said: &[u8]) {
    let Some((head, rest)) = said.split_first_chunk::<4>() else {
        return;
    };
    match answer(*head) {
        Ok(follows) => {
            assert!(head[0] == 5 && head[1] == 0);
            match follows {
                Follows::Address => assert_eq!(head[3], 1),
                Follows::Name => assert_eq!(head[3], 3),
                Follows::Other(n) => assert!(head[3] == 4 && n == 18),
            }
        }
        Err(Bad::Refused(_)) => assert!(head[0] == 5 && head[1] != 0),
        Err(Bad::Nonsense) => assert!(head[0] != 5 || !matches!(head[3], 1 | 3 | 4)),
        Err(Bad::Login) => panic!("nobody asked for a login"),
    }
    let Some(at) = rest.first_chunk::<6>() else {
        return;
    };
    let named = bound(*at);
    assert_eq!(address(named), *at);
    let proxy = Proxy::new(PROXY).expect("a proxy");
    let own = matches!(at[..4], [0, 0, 0, 0] | [192, 0, 2, 7]);
    match proxy.relay(named) {
        Some(relay) => {
            assert!(own && named.port() != 0);
            assert_eq!(relay.addr(), SocketAddrV4::new(*PROXY.ip(), named.port()));
        }
        None => assert!(!own || named.port() == 0),
    }
}

/// It goes over the pipe and to the proxy as one message. Nothing of it is printed.
fn login(login: &Login) {
    let message = login.message();
    assert!((5..=MAX_LOGIN).contains(&message.len()) && message[0] == 1);
    assert!(Login::from_message(message).is_some_and(|l| l == *login));
    let user = usize::from(message[1]);
    let file = [&message[2..2 + user], b"\n", &message[3 + user..]].concat();
    // A mark in front of a file is not part of the name
    if !file.starts_with(b"\xef\xbb\xbf") {
        assert!(Login::read(&file).is_ok_and(|l| l == *login));
    }
}

/// A node gets what was sent, and the proxy its address.
fn sent(mut input: Input) {
    let Some(at) = input.0.first_chunk::<6>() else {
        return;
    };
    let to = bound(*at);
    let data = &input.take(usize::MAX)[6..];
    let Some(contact) = Filter::new(Vec::new()).allow(to) else {
        return;
    };
    assert!(ordinary(*to.ip()));
    let packet = [&front(To::Address { of: contact })[..], data].concat();
    assert!(open(&packet) == Some((to, data)));
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 6 {
        0 => datagram(rest),
        1 => request(rest),
        2 => {
            if let Ok(read) = Login::read(rest) {
                assert!(rest.len() <= MAX_LOGIN_FILE);
                login(&read);
            }
        }
        3 => {
            if let Some(read) = Login::from_message(rest) {
                assert!(read.message() == rest);
                login(&read);
            }
        }
        4 => {
            if let Some(two) = rest.first_chunk::<2>() {
                assert_eq!(wants_login(*two, true) == Ok(true), *two == [5, 2]);
                assert_eq!(wants_login(*two, true) == Ok(false), *two == [5, 0]);
                assert!(wants_login(*two, false) != Ok(true));
                assert_eq!(logged_in(*two).is_ok(), *two == [1, 0]);
            }
        }
        _ => sent(Input(rest)),
    }
});
