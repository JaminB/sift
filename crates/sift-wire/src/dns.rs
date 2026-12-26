//! The one question Sift asks a name server, for the IPv4 addresses of a name (SPEC 6.2, row 1), and what it takes from
//! the answer. The answer is hostile bytes: anyone between here and the server may have written it.

use std::{fmt, net::Ipv4Addr};

/// The longest answer read. No server sends more than 512 bytes to a question without EDNS (RFC 1035, 4.2.1), and a
/// long one with many names in it takes long to read: 95 ms for 64 KB.
pub const MAX_ANSWER: usize = 2048;
/// The most addresses taken from one answer.
pub const MAX_ADDRESSES: usize = 16;
/// Of a name on the wire, lengths and the final zero included (RFC 1035, 2.3.4).
const MAX_NAME: usize = 255;
const HEADER: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;

/// A host name as it is asked for: labels in small letters, each behind its length, and a zero at the end.
#[derive(Clone, PartialEq, Eq)]
pub struct Name(Vec<u8>);

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Name")
    }
}

impl Name {
    /// Letters, digits, `-` and `_`. What looks like an IPv4 address is none: its last label is a number.
    pub fn new(text: &str) -> Option<Name> {
        let text = text.strip_suffix('.').unwrap_or(text);
        let mut wire = Vec::with_capacity(text.len() + 2);
        for label in text.split('.') {
            let fine = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
            if label.is_empty() || label.len() > 63 || !label.bytes().all(fine) {
                return None;
            }
            wire.push(label.len() as u8);
            wire.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        }
        wire.push(0);
        let last = text.rsplit('.').next()?;
        let number = last.bytes().all(|b| b.is_ascii_digit());
        (wire.len() <= MAX_NAME && !number).then_some(Name(wire))
    }
}

/// The question, asking the server to do the rest (`RD`).
pub fn question(id: u16, name: &Name) -> Vec<u8> {
    let [hi, lo] = id.to_be_bytes();
    let mut out = vec![hi, lo, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    out.extend(&name.0);
    out.extend([0, 1, 0, 1]);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Strangers' addresses like any other: each still has to pass the address filter. Never empty.
    Addresses(Vec<Ipv4Addr>),
    /// There is no such name, or it has no IPv4 address.
    Nothing,
    /// The server could not or would not say, or the answer did not fit. Another may do better.
    Failed,
}

/// Reads the answer to [`question`]. `None` when it is not one, or is damaged: the real one may still come.
pub fn answer(packet: &[u8], id: u16, name: &Name) -> Option<Answer> {
    if packet.len() > MAX_ANSWER {
        return None;
    }
    let mut at = Reader { packet, at: 0 };
    let (got, flags) = (at.u16()?, at.u16()?);
    let (questions, answers) = (at.u16()?, at.u16()?);
    at.at = HEADER;
    let response = flags & 0x8000 != 0;
    let opcode = flags >> 11 & 15;
    if got != id || !response || opcode != 0 || questions != 1 {
        return None;
    }
    let asked = at.name()? == name.0 && at.u16()? == TYPE_A && at.u16()? == CLASS_IN;
    if !asked {
        return None;
    }
    let (cut_short, code) = (flags & 0x0200 != 0, flags & 15);
    match code {
        0 if !cut_short => {}
        3 => return Some(Answer::Nothing),
        _ => return Some(Answer::Failed),
    }
    // An alias comes before what it stands for. Each record has 11 bytes at least, so the packet's length ends this
    let mut wanted = name.0.clone();
    let mut found = Vec::new();
    for _ in 0..answers {
        let owner = at.name()?;
        let (kind, class) = (at.u16()?, at.u16()?);
        at.take(4)?;
        let len = usize::from(at.u16()?);
        let start = at.at;
        let data = at.take(len)?;
        if owner != wanted || class != CLASS_IN {
            continue;
        }
        if kind == TYPE_CNAME {
            let mut alias = Reader { packet, at: start };
            wanted = alias.name()?;
            if alias.at != start + len {
                return None;
            }
        } else if kind == TYPE_A {
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?);
            if found.len() < MAX_ADDRESSES && !found.contains(&ip) {
                found.push(ip);
            }
        }
    }
    Some(match found.is_empty() {
        true => Answer::Nothing,
        false => Answer::Addresses(found),
    })
}

struct Reader<'a> {
    packet: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let bytes = self.packet.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)?.try_into().ok().map(u16::from_be_bytes)
    }

    /// A name in small letters, as in [`Name`]. It may go on elsewhere in the packet, but each time only further to the
    /// front, so it ends.
    fn name(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut part = Reader { ..*self };
        let mut before = self.at;
        let mut jumped = false;
        loop {
            let len = part.take(1)?[0];
            match len >> 6 {
                0 => {
                    out.push(len);
                    out.extend(part.take(len.into())?.iter().map(u8::to_ascii_lowercase));
                    if out.len() > MAX_NAME {
                        return None;
                    }
                }
                3 => {
                    let to = usize::from(len & 63) << 8 | usize::from(part.take(1)?[0]);
                    if !jumped {
                        self.at = part.at;
                    }
                    jumped = true;
                    if to >= before {
                        return None;
                    }
                    (before, part.at) = (to, to);
                    continue;
                }
                _ => return None,
            }
            if len == 0 {
                if !jumped {
                    self.at = part.at;
                }
                return Some(out);
            }
        }
    }
}

#[cfg(test)]
mod tests;
