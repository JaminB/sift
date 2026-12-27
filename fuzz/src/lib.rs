//! What more than one fuzz target needs.

#![forbid(unsafe_code)]

pub mod far;

#[cfg(fuzzing)]
compile_error!(
    "smoltcp takes any checksum with this; cargo fuzz leaves it out with --no-cfg-fuzzing"
);

use std::net::Ipv4Addr;

/// The input, taken apart from the front.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    /// Two bytes, the higher first.
    pub fn number(&mut self) -> Option<u16> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(u16::from_be_bytes(*first))
    }

    /// As many bytes as there are, up to `n`.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (first, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        first
    }
}

/// Whether `part` lies somewhere in `whole`.
pub fn holds(whole: &[u8], part: &[u8]) -> bool {
    whole.windows(part.len()).any(|w| w == part)
}

/// The rule of SPEC 12, written down a second time: an ordinary address on the public internet.
pub fn ordinary(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224.., ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 31, 196, _]
            | [192, 52, 193, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [192, 175, 48, _]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

/// The sum all headers of the internet carry (RFC 1071), over these parts, of which only the last may be odd. Zero for a
/// part that holds its own right one.
pub fn sum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for pair in parts.iter().flat_map(|p| p.chunks(2)) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Where the header of this IPv4 packet ends and where the packet does, if both can be.
pub fn bounds(packet: &[u8]) -> Option<(usize, usize)> {
    let header = usize::from(packet.first()? & 15) * 4;
    let end = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
    (packet[0] >> 4 == 4 && header >= 20 && header <= end && end <= packet.len())
        .then_some((header, end))
}

/// The sum over a segment or datagram with what it also covers of the IP header.
fn inner_sum(packet: &[u8], header: usize, end: usize) -> u16 {
    // A datagram says itself how long it is, and may be shorter than the packet
    let own = match packet[header..end] {
        [_, _, _, _, a, b, ..] if packet[9] == 17 => {
            header + usize::from(u16::from_be_bytes([a, b]))
        }
        _ => end,
    };
    let end = if (header + 8..end).contains(&own) {
        own
    } else {
        end
    };
    let len = ((end - header) as u16).to_be_bytes();
    let kind = [0, packet[9]];
    sum(&[&packet[12..20], &kind, &len, &packet[header..end]])
}

/// Whether both sums of a UDP or TCP packet are right.
pub fn sums_fit(packet: &[u8]) -> bool {
    bounds(packet).is_some_and(|(header, end)| {
        let unsummed = packet[9] == 17 && packet.get(header + 6..header + 8) == Some(&[0, 0]);
        sum(&[&packet[..header]]) == 0 && (unsummed || inner_sum(packet, header, end) == 0)
    })
}

/// Puts the right sums into an IPv4 packet, as far as it has room for them: hardly any input would have them.
pub fn mend(packet: &mut [u8]) {
    let Some((header, end)) = bounds(packet) else {
        return;
    };
    packet[10..12].fill(0);
    let own = sum(&[&packet[..header]]).to_be_bytes();
    packet[10..12].copy_from_slice(&own);
    let at = header
        + match packet[9] {
            6 => 16,
            17 => 6,
            _ => return,
        };
    if at + 2 <= end {
        packet[at..at + 2].fill(0);
        let inner = inner_sum(packet, header, end).to_be_bytes();
        packet[at..at + 2].copy_from_slice(&inner);
    }
}
