//! The bytes themselves: what each message Sift may send looks like, and what is wrong with any other.
//!
//! Every message has one form, so it is compared with that form and not parsed. The small bencode reader here names what
//! is wrong with the rest, and reads what Sift was told.

use super::Rule;
use std::net::{Ipv4Addr, SocketAddrV4};

/// SPEC 13 has nothing longer than 1,200 bytes leave in one datagram.
const DATAGRAM: usize = 1200;
/// A message to a peer is waited for up to this length, to name what is wrong with it.
const MESSAGE: usize = 4096;
/// Pieces of 16 KiB in the largest info dict, 16 MiB.
const PIECES: usize = 1024;
/// Dictionaries inside each other. Sift's own parser gives up earlier.
const DEPTH: usize = 32;

pub(super) enum Said<'a> {
    Target(&'a [u8; 20]),
    Hash(&'a [u8; 20]),
}

pub(super) struct Question<'a> {
    pub id: &'a [u8; 20],
    pub tx: &'a [u8; 4],
    pub said: Said<'a>,
}

/// One of the three questions, or the rule that a datagram breaks.
pub(super) fn question(data: &[u8]) -> Result<Question<'_>, Rule> {
    let find = (&b"6:target20:"[..], &b"e1:q9:find_node2:roi1e1:t4:"[..]);
    let sample = (
        &b"6:target20:"[..],
        &b"e1:q17:sample_infohashes2:roi1e1:t4:"[..],
    );
    let peers = (&b"9:info_hash20:"[..], &b"e1:q9:get_peers2:roi1e1:t4:"[..]);
    for (n, (name, rest)) in [find, sample, peers].into_iter().enumerate() {
        if let Some((id, subject, tx)) = filled(data, name, rest) {
            let said = match n {
                2 => Said::Hash(subject),
                _ => Said::Target(subject),
            };
            return Ok(Question { id, tx, said });
        }
    }
    Err(wrong_datagram(data))
}

type Filled<'a> = (&'a [u8; 20], &'a [u8; 20], &'a [u8; 4]);

fn filled<'a>(data: &'a [u8], name: &[u8], rest: &[u8]) -> Option<Filled<'a>> {
    let data = data.strip_prefix(b"d1:ad2:id20:")?;
    let (id, data) = data.split_first_chunk()?;
    let (subject, data) = data.strip_prefix(name)?.split_first_chunk()?;
    let (tx, data) = data.strip_prefix(rest)?.split_first_chunk()?;
    (data == b"1:y1:qe").then_some((id, subject, tx))
}

fn wrong_datagram(data: &[u8]) -> Rule {
    let starts = |s: &[u8]| data.starts_with(s);
    if data.len() > DATAGRAM {
        return Rule::TooLong;
    }
    if starts(b"BT-SEARCH") || starts(b"M-SEARCH") {
        return Rule::LocalDiscovery;
    }
    // The fixed first bytes of a UDP tracker's connect request (BEP 15)
    if starts(&[0, 0, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80]) || starts(b"GET ") {
        return Rule::Tracker;
    }
    // NAT-PMP asks in 2 or 12 bytes, version 0 first; PCP in 24 or more, version 2 first
    if matches!(data, [0, 0] | [0, 1 | 2, ..]) && matches!(data.len(), 2 | 12)
        || data.len() >= 24 && matches!(data, [2, 0 | 1, 0, 0, ..])
    {
        return Rule::PortMapping;
    }
    // Version 1 in the low half of the first byte, one of five types in the other (BEP 29)
    if data.len() >= 20 && data[0] & 0x0f == 1 && data[0] >> 4 <= 4 && data[1] <= 3 {
        return Rule::Utp;
    }
    let root = match whole(data) {
        Ok(root) => root,
        Err(rule) => return rule,
    };
    if !sorted(root) {
        return Rule::KeyOrder;
    }
    match string(root, b"y") {
        Some(b"q") => {}
        Some(b"r") => return Rule::Response,
        Some(b"e") => return Rule::KrpcError,
        _ => return Rule::Field,
    }
    match string(root, b"q") {
        Some(b"find_node" | b"sample_infohashes" | b"get_peers") => {}
        Some(b"announce_peer") => return Rule::AnnouncePeer,
        Some(b"ping") => return Rule::Ping,
        Some(_) => return Rule::OtherQuery,
        None => return Rule::Field,
    }
    if get(root, b"v").is_some() {
        return Rule::Version;
    }
    if get(root, b"ro") != Some(b"i1e") {
        return Rule::NotReadOnly;
    }
    let args = get(root, b"a").unwrap_or_default();
    if get(args, b"scrape").is_some() {
        return Rule::Scrape;
    }
    if get(args, b"token").is_some() {
        return Rule::Token;
    }
    let subject = match string(root, b"q") {
        Some(b"get_peers") => &b"info_hash"[..],
        _ => b"target",
    };
    let only = |dict, keys: &[&[u8]]| pairs(dict).all(|(k, _)| keys.contains(&k));
    if !only(root, &[b"a", b"q", b"ro", b"t", b"y"]) || !only(args, &[b"id", subject]) {
        return Rule::ExtraKey;
    }
    Rule::Field
}

/// The id of a question for the IPv4 address of one of these names (RFC 1035, 4.1), if that is all it is.
pub(super) fn name_question(data: &[u8], names: &[String]) -> Option<u16> {
    let (id, rest) = data.split_first_chunk()?;
    let asked = names.iter().any(|name| {
        // One question, the server is to do the rest, and nothing more
        let mut form = b"\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        for label in name.split('.') {
            form.push(label.len() as u8);
            form.extend(label.bytes());
        }
        form.extend(b"\0\0\x01\0\x01");
        form == rest
    });
    asked.then(|| u16::from_be_bytes(*id))
}

/// What Sift says first on a connection.
pub(super) struct Hello {
    pub hash: [u8; 20],
    pub peer_id: [u8; 20],
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Stage {
    #[default]
    Handshake,
    Extended,
    Requests,
    /// Something was wrong, so nobody knows where the next message starts.
    Lost,
}

/// Reads one connection, however it was cut into writes. Holds no more than one message.
#[derive(Default)]
pub(super) struct Stream {
    stage: Stage,
    /// The start of a message.
    part: Vec<u8>,
    started: bool,
    /// What the peer calls `ut_metadata`. 0 until something was asked.
    name: u8,
    asked: Option<Box<[bool; PIECES]>>,
}

const PROTOCOL: &[u8] = b"\x13BitTorrent protocol";
const HANDSHAKE: usize = 68;
const HELLO: &[u8] = b"\0\0\0\x1a\x14\0d1:md11:ut_metadatai1eee";
const ASK: &[u8] = b"d8:msg_typei0e5:piecei";

impl Stream {
    /// The hello, if it is whole with these bytes, and the first rule they break.
    pub fn read(&mut self, data: &[u8]) -> Result<Option<Hello>, (Option<Hello>, Rule)> {
        if self.stage == Stage::Lost {
            return Ok(None);
        }
        self.started |= !data.is_empty();
        self.part.extend_from_slice(data);
        let part = std::mem::take(&mut self.part);
        let mut rest = &part[..];
        let mut hello = None;
        while !rest.is_empty() {
            match self.message(rest, &mut hello) {
                Ok(0) => break,
                Ok(n) => rest = &rest[n..],
                Err(rule) => {
                    self.stage = Stage::Lost;
                    return Err((hello, rule));
                }
            }
        }
        self.part = rest.to_vec();
        Ok(hello)
    }

    /// The connection is over. A message that is not whole is a [`Rule::Cut`] only if it could have become an allowed one.
    pub fn end(&self) -> Result<(), Rule> {
        let whole = match self.stage {
            Stage::Lost => true,
            Stage::Requests => self.part.is_empty(),
            // Both handshakes go out in one flight (SPEC 8.1). None at all: it closed at once
            Stage::Handshake | Stage::Extended => !self.started,
        };
        if whole {
            return Ok(());
        }
        let fits = match self.stage {
            Stage::Extended => HELLO.starts_with(&self.part),
            Stage::Requests => self.could_be_a_request(),
            // Looked at byte by byte as it came
            _ => true,
        };
        match fits {
            true => Err(Rule::Cut),
            false => Err(self.wrong_message(&self.part)),
        }
    }

    /// The length of the message that `data` starts with, or 0 if more of it is needed.
    fn message(&mut self, data: &[u8], hello: &mut Option<Hello>) -> Result<usize, Rule> {
        if self.stage == Stage::Handshake {
            return self.handshake(data, hello);
        }
        if self.stage == Stage::Extended && data.starts_with(HELLO) {
            self.stage = Stage::Requests;
            return Ok(HELLO.len());
        }
        let Some((len, body)) = data.split_first_chunk::<4>() else {
            return Ok(0);
        };
        let len = u32::from_be_bytes(*len) as usize;
        if len > MESSAGE {
            // Its kind says more than its size, once that is there
            return match body.len() < 2 {
                true => Ok(0),
                false => Err(match self.wrong_message(data) {
                    Rule::NotBencode => Rule::TooLong,
                    rule => rule,
                }),
            };
        }
        let Some(body) = body.get(..len) else {
            return Ok(0);
        };
        if self.stage == Stage::Requests
            && let Some((name, piece)) = request(body)
        {
            self.ask(name, piece)?;
            return Ok(4 + len);
        }
        Err(self.wrong_message(&data[..4 + len]))
    }

    fn handshake(&mut self, data: &[u8], hello: &mut Option<Hello>) -> Result<usize, Rule> {
        let n = data.len().min(PROTOCOL.len());
        if data[..n] != PROTOCOL[..n] {
            return Err(match data.starts_with(b"GET ") {
                true => Rule::Tracker,
                false => Rule::NotBitTorrent,
            });
        }
        let reserved = [0, 0, 0, 0, 0, 0x10, 0, 0];
        let bits = &data[n..data.len().clamp(n, 28)];
        if bits != &reserved[..bits.len()] {
            return Err(Rule::Reserved);
        }
        if data.len() < HANDSHAKE {
            return Ok(0);
        }
        *hello = Some(Hello {
            hash: std::array::from_fn(|n| data[28 + n]),
            peer_id: std::array::from_fn(|n| data[48 + n]),
        });
        self.stage = Stage::Extended;
        Ok(HANDSHAKE)
    }

    fn ask(&mut self, name: u8, piece: usize) -> Result<(), Rule> {
        if self.name != 0 && self.name != name {
            return Err(Rule::OtherExtension);
        }
        self.name = name;
        let asked = self.asked.get_or_insert_with(|| Box::new([false; PIECES]));
        let asked = asked.get_mut(piece).ok_or(Rule::PieceNumber)?;
        match std::mem::replace(asked, true) {
            true => Err(Rule::PieceTwice),
            false => Ok(()),
        }
    }

    /// Whether more bytes can still make a request of the part that is there.
    fn could_be_a_request(&self) -> bool {
        // The length follows from the digits of the number
        (1..=4).any(|digits| {
            let len = (2 + ASK.len() + digits + 2) as u8;
            let form = [&[0, 0, 0, len, 20, 0], ASK, &[0; 4][..digits], b"ee"].concat();
            self.part.len() <= form.len()
                && self
                    .part
                    .iter()
                    .zip(&form)
                    .enumerate()
                    .all(|(n, (is, must))| match n {
                        5 => *is != 0,
                        _ if (6 + ASK.len()..6 + ASK.len() + digits).contains(&n) => {
                            is.is_ascii_digit()
                        }
                        _ => is == must,
                    })
        })
    }

    /// What is wrong with a message, given whole or as far as it came.
    fn wrong_message(&self, message: &[u8]) -> Rule {
        let Some((len, body)) = message.split_first_chunk::<4>() else {
            return Rule::OtherMessage;
        };
        if *len == [0; 4] {
            return Rule::KeepAlive;
        }
        let (kind, body) = match body {
            [20, kind, body @ ..] => (*kind, body),
            [2, ..] => return Rule::Interested,
            [4, ..] => return Rule::Have,
            [5, ..] => return Rule::Bitfield,
            [6, ..] => return Rule::Request,
            [7, ..] => return Rule::Piece,
            _ => return Rule::OtherMessage,
        };
        if kind == 0 {
            return match self.stage {
                Stage::Requests => Rule::HelloTwice,
                _ => wrong_hello(body),
            };
        }
        if self.stage != Stage::Requests {
            return Rule::HelloMissing;
        }
        // Behind an answer the piece itself follows
        let Some((dict, rest)) = value(body, 0).map(|n| body.split_at(n)) else {
            return Rule::NotBencode;
        };
        if get(dict, b"added").is_some() || get(dict, b"added.f").is_some() {
            return Rule::PeerExchange;
        }
        match get(dict, b"msg_type") {
            Some(b"i0e") => {}
            Some(b"i1e" | b"i2e") => return Rule::MetadataAnswer,
            _ => return Rule::OtherExtension,
        }
        if !rest.is_empty() {
            return Rule::Trailing;
        }
        if !sorted(dict) {
            return Rule::KeyOrder;
        }
        if pairs(dict).any(|(k, _)| k != b"msg_type" && k != b"piece") {
            return Rule::ExtraKey;
        }
        match get(dict, b"piece") {
            Some([b'i', ..]) => Rule::PieceNumber,
            _ => Rule::Field,
        }
    }
}

/// The name it goes under and the piece of a request, which has only one form.
fn request(body: &[u8]) -> Option<(u8, usize)> {
    let [20, name, rest @ ..] = body else {
        return None;
    };
    let digits = rest.strip_prefix(ASK)?.strip_suffix(b"ee")?;
    let piece = number(digits).filter(|_| digits.len() <= 4)?;
    (*name != 0).then_some((*name, piece))
}

fn wrong_hello(body: &[u8]) -> Rule {
    let dict = match whole(body) {
        Ok(dict) => dict,
        Err(rule) => return rule,
    };
    if !sorted(dict) {
        return Rule::KeyOrder;
    }
    if pairs(dict).any(|(k, _)| k != b"m") {
        return Rule::HelloKey;
    }
    let names = get(dict, b"m").unwrap_or_default();
    if pairs(names).any(|(k, _)| k != b"ut_metadata") {
        return Rule::HelloName;
    }
    Rule::Field
}

/// What a datagram from a stranger tells Sift.
pub(super) struct Heard<'a> {
    /// Sift's address as the sender claims to see it (BEP 42).
    pub own_address: Option<Ipv4Addr>,
    /// The hash in a stranger's own question.
    pub asked_about: Option<&'a [u8; 20]>,
    /// The transaction, if this is an answer.
    pub answers: Option<&'a [u8; 4]>,
    answer: &'a [u8],
}

pub(super) fn heard(data: &[u8]) -> Option<Heard<'_>> {
    let root = whole(data).ok()?;
    let own = string(root, b"ip").and_then(|ip| ip.first_chunk::<4>());
    let mut heard = Heard {
        own_address: own.map(|a| Ipv4Addr::from(*a)),
        asked_about: None,
        answers: None,
        answer: b"",
    };
    match string(root, b"y") {
        Some(b"r") => {
            heard.answers = string(root, b"t").and_then(|t| t.try_into().ok());
            heard.answer = get(root, b"r").unwrap_or_default();
        }
        Some(b"q") => {
            let args = get(root, b"a").unwrap_or_default();
            if let Some(b"get_peers" | b"announce_peer") = string(root, b"q") {
                heard.asked_about = string(args, b"info_hash").and_then(|h| h.try_into().ok());
            }
        }
        _ => {}
    }
    Some(heard)
}

impl<'a> Heard<'a> {
    pub fn samples(&self) -> impl Iterator<Item = &'a [u8; 20]> + use<'a> {
        let samples = string(self.answer, b"samples").unwrap_or_default();
        samples.as_chunks::<20>().0.iter()
    }

    /// As strings of 6 bytes each, or all in one.
    pub fn peers(&self) -> impl Iterator<Item = SocketAddrV4> + use<'a> {
        let list = get(self.answer, b"values").unwrap_or_default();
        items(list).flat_map(|item| {
            let all = text(item).unwrap_or_default().as_chunks::<6>().0;
            all.iter().map(|&[a, b, c, d, hi, lo]| {
                SocketAddrV4::new([a, b, c, d].into(), u16::from_be_bytes([hi, lo]))
            })
        })
    }
}

/// One dictionary and nothing after it.
fn whole(data: &[u8]) -> Result<&[u8], Rule> {
    match value(data, 0) {
        Some(n) if data[0] == b'd' && n == data.len() => Ok(data),
        Some(_) if data[0] == b'd' => Err(Rule::Trailing),
        _ => Err(Rule::NotBencode),
    }
}

/// A plain decimal number: no sign, no zero in front.
fn number(digits: &[u8]) -> Option<usize> {
    let plain = !digits.is_empty() && digits.len() <= 9 && (digits[0] != b'0' || digits.len() == 1);
    digits
        .iter()
        .filter(|_| plain)
        .try_fold(0, |n, d| {
            d.is_ascii_digit().then(|| n * 10 + usize::from(d - b'0'))
        })
        .filter(|_| plain)
}

/// The length of the bencoded value that `data` starts with, if everything in it is well formed.
fn value(data: &[u8], depth: usize) -> Option<usize> {
    match data.first()? {
        b'i' => {
            // The longest number has 19 digits and a sign
            let end = data.iter().take(22).position(|b| *b == b'e')?;
            let digits = &data[1..end];
            let (sign, digits) = match digits.strip_prefix(b"-") {
                Some(rest) => (true, rest),
                None => (false, digits),
            };
            let plain = !digits.is_empty()
                && digits.iter().all(u8::is_ascii_digit)
                && (digits[0] != b'0' || (digits.len() == 1 && !sign));
            plain.then_some(end + 1)
        }
        b'0'..=b'9' => {
            let colon = data.iter().take(10).position(|b| *b == b':')?;
            let end = colon + 1 + number(&data[..colon])?;
            (end <= data.len()).then_some(end)
        }
        kind @ (b'l' | b'd') if depth < DEPTH => {
            let mut at = 1;
            while *data.get(at)? != b'e' {
                if *kind == b'd' {
                    data[at].is_ascii_digit().then_some(())?;
                    at += value(&data[at..], depth)?;
                }
                at += value(&data[at..], depth + 1)?;
            }
            Some(at + 1)
        }
        _ => None,
    }
}

/// The values one after the other in a checked list or dictionary; none in anything else.
fn items(of: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = match of {
        [b'l' | b'd', rest @ ..] => rest,
        _ => &[],
    };
    std::iter::from_fn(move || {
        let (item, after) = rest.split_at(value(rest, 0)?);
        rest = after;
        Some(item)
    })
}

/// Key and value of each entry of a checked dictionary.
fn pairs(dict: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let dict = match dict {
        [b'd', ..] => dict,
        _ => &[],
    };
    let mut all = items(dict);
    std::iter::from_fn(move || Some((text(all.next()?)?, all.next()?)))
}

fn text(string: &[u8]) -> Option<&[u8]> {
    let colon = string.iter().take(10).position(|b| *b == b':')?;
    string[0].is_ascii_digit().then(|| &string[colon + 1..])
}

fn get<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    pairs(dict).find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn string<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    get(dict, key).and_then(text)
}

/// Whether the keys rise, in this dictionary and in those directly inside it.
fn sorted(dict: &[u8]) -> bool {
    let rising = |d| pairs(d).map(|p| p.0).is_sorted_by(|a, b| a < b);
    rising(dict) && pairs(dict).all(|(_, v)| rising(v))
}
