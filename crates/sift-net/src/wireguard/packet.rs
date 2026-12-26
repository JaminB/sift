//! What an IP packet inside the tunnel is, and the making of a UDP one. Pure.

use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{
        IPV4_HEADER_LEN, IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, UDP_HEADER_LEN,
        UdpPacket, UdpRepr,
    },
};
use std::net::{Ipv4Addr, SocketAddrV4};

/// Both headers of a UDP packet.
pub(super) const HEADERS: usize = IPV4_HEADER_LEN + UDP_HEADER_LEN;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Inner<'a> {
    Udp {
        from: SocketAddrV4,
        port: u16,
        data: &'a [u8],
    },
    Tcp {
        from: SocketAddrV4,
        port: u16,
    },
    /// Never put together: that needs memory a stranger can fill, for answers that few nodes would send.
    Fragment,
    /// Not for us, damaged, or of a protocol Sift does not use, such as a ping.
    Other,
}

/// `own` is this end's address. What is not for it is dropped before anything could answer.
pub(super) fn read(packet: &[u8], own: Ipv4Addr) -> Inner<'_> {
    try_read(packet, own).unwrap_or(Inner::Other)
}

fn try_read(packet: &[u8], own: Ipv4Addr) -> Option<Inner<'_>> {
    let check = ChecksumCapabilities::default();
    let packet = Ipv4Packet::new_checked(packet).ok()?;
    if packet.version() != 4 || packet.dst_addr() != own || !packet.verify_checksum() {
        return None;
    }
    // Before the next line, which would call one damaged
    if packet.more_frags() || packet.frag_offset() != 0 {
        return Some(Inner::Fragment);
    }
    let ip = Ipv4Repr::parse(&packet, &check).ok()?;
    match ip.next_header {
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(packet.payload()).ok()?;
            let (src, dst) = (IpAddress::Ipv4(ip.src_addr), IpAddress::Ipv4(ip.dst_addr));
            let repr = UdpRepr::parse(&udp, &src, &dst, &check).ok()?;
            Some(Inner::Udp {
                from: SocketAddrV4::new(ip.src_addr, repr.src_port),
                port: repr.dst_port,
                data: udp.payload(),
            })
        }
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(packet.payload()).ok()?;
            Some(Inner::Tcp {
                from: SocketAddrV4::new(ip.src_addr, tcp.src_port()),
                port: tcp.dst_port(),
            })
        }
        _ => None,
    }
}

/// A UDP packet, marked not to be cut into fragments.
pub(super) fn udp(from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let check = ChecksumCapabilities::default();
    let ip = Ipv4Repr {
        src_addr: *from.ip(),
        dst_addr: *to.ip(),
        next_header: IpProtocol::Udp,
        payload_len: UDP_HEADER_LEN + data.len(),
        hop_limit: 64,
    };
    let udp = UdpRepr {
        src_port: from.port(),
        dst_port: to.port(),
    };
    let mut out = vec![0; HEADERS + data.len()];
    let mut packet = Ipv4Packet::new_unchecked(&mut out[..]);
    ip.emit(&mut packet, &check);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        data.len(),
        |payload| payload.copy_from_slice(data),
        &check,
    );
    out
}

#[cfg(test)]
mod tests;
