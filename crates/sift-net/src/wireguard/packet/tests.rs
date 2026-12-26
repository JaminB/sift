use super::*;

const OWN: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 2);

fn here() -> SocketAddrV4 {
    SocketAddrV4::new(OWN, 50_000)
}

fn there() -> SocketAddrV4 {
    "192.0.2.9:6881".parse().unwrap()
}

/// Puts the header's checksum right again after a change.
fn mended(mut packet: Vec<u8>) -> Vec<u8> {
    Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
    packet
}

#[test]
fn a_datagram_is_read_as_it_was_written() {
    let packet = udp(there(), here(), b"marble");
    assert_eq!(packet.len(), HEADERS + 6);
    let want = Inner::Udp {
        from: there(),
        port: 50_000,
        data: b"marble",
    };
    assert_eq!(read(&packet, OWN), want);
    // Zeros that fill it up are not part of it
    assert_eq!(read(&[packet, vec![0; 9]].concat(), OWN), want);
    let empty = udp(there(), here(), b"");
    assert!(matches!(read(&empty, OWN), Inner::Udp { data: b"", .. }));
}

/// Byte for byte, against RFC 791 and RFC 768.
#[test]
fn the_headers_say_little() {
    let p = udp(here(), there(), b"ab");
    // Version and length, no service class, 30 bytes, no number, not to be cut, 64 hops, UDP
    assert_eq!(p[..10], [0x45, 0, 0, 30, 0, 0, 0x40, 0, 64, 17]);
    assert_eq!(p[12..20], [10, 64, 1, 2, 192, 0, 2, 9]);
    assert_eq!(p[20..26], [0xc3, 0x50, 0x1a, 0xe1, 0, 10]);
}

#[test]
fn what_is_not_for_us_is_nothing() {
    let good = udp(there(), here(), b"marble");
    assert_eq!(read(&good, Ipv4Addr::new(10, 64, 1, 3)), Inner::Other);
    for n in 0..good.len() {
        assert_eq!(read(&good[..n], OWN), Inner::Other, "{n}");
    }
    // Any one byte wrong: a checksum or a length says so
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 0x10;
        assert_eq!(read(&bad, OWN), Inner::Other, "{at}");
    }
    // A ping, and a protocol nobody uses
    for protocol in [1, 99] {
        let mut other = good.clone();
        other[9] = protocol;
        assert_eq!(read(&mended(other), OWN), Inner::Other);
    }
    assert_eq!(read(&[0x60; 60], OWN), Inner::Other);
}

#[test]
fn pieces_are_not_put_together() {
    // More to come, and the last one
    for (hi, lo) in [(0x20, 0), (0, 5), (0x20, 5)] {
        let mut piece = udp(there(), here(), b"marble");
        (piece[6], piece[7]) = (hi, lo);
        assert_eq!(read(&mended(piece), OWN), Inner::Fragment);
    }
}

#[test]
fn a_segment_gives_its_ports() {
    let mut p = udp(there(), here(), &[0; 12]);
    p[9] = 6;
    // Twenty bytes of header
    p[32] = 0x50;
    let want = Inner::Tcp {
        from: there(),
        port: 50_000,
    };
    assert_eq!(read(&mended(p.clone()), OWN), want);
    // A header longer than the packet
    p[32] = 0xf0;
    assert_eq!(read(&mended(p), OWN), Inner::Other);
}
