//! The one question Sift asks a name server, for the IPv4 addresses of a name (SPEC 6.2, row 1), and what it takes from
//! the answer. The answer is hostile bytes: anyone between here and the server may have written it.

use std::{fmt, net::Ipv4Addr, ops::Range};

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
/// The code of an answer that says the name does not exist (RFC 1035, 4.1.1).
const NO_SUCH_NAME: u16 = 3;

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

    /// As people write it, for who looks it up without a question to a name server.
    pub fn text(&self) -> String {
        let mut out = String::with_capacity(self.0.len());
        let mut rest = &self.0[..];
        while let Some((&n @ 1.., after)) = rest.split_first() {
            let (label, next) = after.split_at(n.into());
            if !out.is_empty() {
                out.push('.');
            }
            // Letters, digits, `-` and `_`, by `new`
            out.extend(label.iter().map(|b| char::from(*b)));
            rest = next;
        }
        out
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
    // Of the two parts behind the answers, which are not used
    let others = u32::from(at.u16()?) + u32::from(at.u16()?);
    debug_assert_eq!(at.at, HEADER);
    let response = flags & 0x8000 != 0;
    let opcode = flags >> 11 & 15;
    if got != id || !response || opcode != 0 || questions != 1 {
        return None;
    }
    let asked = at.name()? == name.0 && at.u16()? == TYPE_A && at.u16()? == CLASS_IN;
    if !asked {
        return None;
    }
    // One that is cut short may end in the middle of a record, and says nothing for sure, whatever its code
    let (cut_short, code) = (flags & 0x0200 != 0, flags & 15);
    if cut_short || !matches!(code, 0 | NO_SUCH_NAME) {
        return Some(Answer::Failed);
    }
    // Each record has 11 bytes at least, so the packet's length ends this
    let (mut aliases, mut addresses) = (Vec::new(), Vec::new());
    for _ in 0..answers {
        let Entry { owner, kind, data } = at.entry()?;
        if kind == (TYPE_CNAME, CLASS_IN) {
            let mut alias = Reader {
                packet,
                at: data.start,
            };
            aliases.push((owner, alias.name()?));
            if alias.at != data.end {
                return None;
            }
        } else if kind == (TYPE_A, CLASS_IN) {
            let ip = <[u8; 4]>::try_from(&packet[data]).ok()?;
            addresses.push((owner, Ipv4Addr::from(ip)));
        }
    }
    // A record that was promised and is not there is damage like any other
    for _ in 0..others {
        at.entry()?;
    }
    if code == NO_SUCH_NAME {
        return Some(Answer::Nothing);
    }
    // What the name stands for, step by step: records have no order (RFC 1034, 3.6 and 5.2.1)
    let mut chain = vec![&name.0];
    while let Some((_, next)) = aliases.iter().find(|(o, _)| Some(&o) == chain.last())
        && !chain.contains(&next)
    {
        chain.push(next);
    }
    let mut found = Vec::new();
    for (owner, ip) in &addresses {
        if chain.contains(&owner) && !found.contains(ip) && found.len() < MAX_ADDRESSES {
            found.push(*ip);
        }
    }
    Some(match found.is_empty() {
        true => Answer::Nothing,
        false => Answer::Addresses(found),
    })
}

/// A resource record.
struct Entry {
    owner: Vec<u8>,
    /// Its type and class.
    kind: (u16, u16),
    /// Where that lies in the packet.
    data: Range<usize>,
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

    fn entry(&mut self) -> Option<Entry> {
        let owner = self.name()?;
        let kind = (self.u16()?, self.u16()?);
        self.take(4)?;
        let len = usize::from(self.u16()?);
        let start = self.at;
        self.take(len)?;
        let data = start..self.at;
        Some(Entry { owner, kind, data })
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
