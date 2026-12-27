//! An IP packet inside the tunnel, before the stack sees it: only a whole one for this end is read, and what is read of
//! a datagram makes the same one again.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::{bounds, far::OWN, mend, sums_fit};
use sift_net::wireguard::testkit::{read, udp};
use std::net::SocketAddrV4;

fuzz_target!(|data: &[u8]| {
    let Some((kind, packet)) = data.split_first() else {
        return;
    };
    let mut packet = packet.to_vec();
    if kind & 1 != 0 && packet.len() >= 20 {
        if kind & 2 == 0 {
            packet[16..20].copy_from_slice(&OWN.octets());
        }
        mend(&mut packet);
    }
    let Some((from, port, data)) = read(&packet, OWN) else {
        return;
    };
    let (header, end) = bounds(&packet).expect("read, so it can be one");
    assert!(packet[16..20] == OWN.octets() && packet[12..16] == from.ip().octets());
    // Neither a first piece nor a later one
    assert!(packet[6] & 0x3f == 0 && packet[7] == 0);
    assert!(packet[header..header + 4] == [from.port().to_be_bytes(), port.to_be_bytes()].concat());
    let Some(data) = data else {
        // The stack looks at the sum of a TCP segment
        assert!(packet[9] == 6);
        return;
    };
    assert!(packet[9] == 17 && sums_fit(&packet));
    let len = usize::from(u16::from_be_bytes([packet[header + 4], packet[header + 5]]));
    assert!(header + len <= end && data == &packet[header + 8..header + len]);
    let again = udp(from, SocketAddrV4::new(OWN, port), data);
    assert!(sums_fit(&again));
    assert!(read(&again, OWN) == Some((from, port, Some(data))));
});
