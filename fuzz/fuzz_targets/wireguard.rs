//! The WireGuard config: within its bounds or refused, and the same in every encoding and with the line ends of every
//! system.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_wire::tunnel::{MAX_DNS, MTU, parse};

fuzz_target!(|data: &[u8]| {
    let read = parse(data);
    match &read {
        Ok((tunnel, notes)) => {
            assert!((576..=MTU).contains(&tunnel.mtu));
            assert!(tunnel.dns.len() <= MAX_DNS);
            assert!(tunnel.keepalive != Some(0));
            let usable = |a: std::net::Ipv4Addr| (1..224).contains(&a.octets()[0]);
            let to = tunnel.endpoint.addr();
            assert!(usable(*to.ip()) && to.port() != 0);
            assert!(usable(tunnel.address) && !tunnel.address.is_loopback());
            for server in tunnel.dns.iter().map(|d| *d.addr().ip()) {
                assert!(usable(server) && !server.is_loopback());
            }
            let keys = [Some(&tunnel.private_key), Some(&tunnel.public_key)];
            for key in keys
                .into_iter()
                .chain([tunnel.preshared_key.as_ref()])
                .flatten()
            {
                assert!(key.bytes() != &[0; 32]);
            }
            for (n, note) in notes.iter().enumerate() {
                assert!(!notes[..n].contains(note));
            }
        }
        Err(e) => {
            let lines = data.iter().filter(|b| **b == b'\n').count() + 1;
            assert!(e.line.is_none_or(|n| (1..=lines).contains(&n)));
        }
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let units = || std::iter::once(0xfeff).chain(text.encode_utf16());
    let little: Vec<u8> = units().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = units().flat_map(u16::to_be_bytes).collect();
    let windows = text.replace('\n', "\r\n");
    for other in [&little, &big, windows.as_bytes()] {
        // Not compared with `assert_eq`, which would print it
        assert!(parse(other) == read, "another reading");
    }
});
