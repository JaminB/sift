//! Rows 8 and 9 of SPEC 6.2: what a host of the program and everybody on the way to it get to see. Of TLS that is the
//! first message, which is not encrypted, and the length of what follows. The request inside is for [`request`], which
//! whoever plays the host asks, since only it can read it.
//!
//! Written from RFC 8446, 5246 and 9112, and not from `rustls` or `sift_wire::http`. Each field of the first message has one
//! form, or is a value drawn for this connection.

use super::Rule;

/// Records after the first message hold nothing but the rest of the handshake and one request. The longest: a path of 4,096
/// bytes, less than 400 around it, and what TLS adds.
const SEALED: usize = 5000;
/// The longest record of RFC 5246 (6.2.3).
const RECORD: usize = (16 << 10) + 2048;

const CHANGE: u8 = 20;
const HANDSHAKE: u8 = 22;
const DATA: u8 = 23;
const CLIENT_HELLO: u8 = 1;
const CLIENT_KEY: u8 = 16;

/// What was drawn for this connection and stands in the clear, 32 bytes or more each. None may ever be seen again.
pub(super) type Drawn = Vec<Vec<u8>>;

/// What was drawn for a first message.
#[derive(Default)]
struct Hello {
    random: Vec<u8>,
    session: Vec<u8>,
    key: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Stage {
    #[default]
    Hello,
    /// The host has not agreed to a key yet, as far as can be seen.
    Open,
    /// TLS 1.3: everything from here on is encrypted, but for the first message once more.
    Changed,
    /// TLS 1.2: the key has been sent in the clear.
    Agreed,
    /// The one message of the handshake that is encrypted there.
    Finish,
    Sealed,
    /// Something was wrong.
    Lost,
}

#[derive(Default)]
pub(super) struct Stream {
    held: Vec<u8>,
    stage: Stage,
    random: Vec<u8>,
    session: Vec<u8>,
    again: bool,
    sealed: usize,
}

impl Stream {
    /// Reads on, on a connection to the host of one of these names. Gives each value that was drawn once, or the rule
    /// that is broken.
    pub fn read(&mut self, data: &[u8], names: &[&str]) -> Result<Drawn, Rule> {
        let read = self.records(data, names);
        if read.is_err() {
            self.stage = Stage::Lost;
        }
        read
    }

    fn records(&mut self, data: &[u8], names: &[&str]) -> Result<Drawn, Rule> {
        if self.stage == Stage::Lost {
            return Ok(Drawn::new());
        }
        self.held.extend(data);
        let mut drawn = Drawn::new();
        loop {
            // Judged by the first bytes there are, not only when a record is whole
            let kind = match self.held.first() {
                None => return Ok(drawn),
                Some(kind) => *kind,
            };
            let first = self.stage == Stage::Hello;
            let wrong = match first {
                true => Rule::NotTls,
                false => Rule::TlsRecord,
            };
            if first && kind != HANDSHAKE || !(20..=23).contains(&kind) {
                return Err(wrong);
            }
            let [_, major, minor, hi, lo, ..] = self.held[..] else {
                return Ok(drawn);
            };
            // The first may say 1.0, for the sake of what stands in between (RFC 8446, 5.1)
            if major != 3 || minor != 3 && !(first && minor == 1) {
                return Err(wrong);
            }
            let length = usize::from(u16::from_be_bytes([hi, lo]));
            if length == 0 || length > RECORD {
                return Err(wrong);
            }
            if self.held.len() < 5 + length {
                return Ok(drawn);
            }
            let record: Vec<u8> = self.held.drain(..5 + length).collect();
            drawn.extend(self.record(kind, &record[5..], names)?);
        }
    }

    fn record(&mut self, kind: u8, body: &[u8], names: &[&str]) -> Result<Drawn, Rule> {
        use Stage::*;
        let mut drawn = Drawn::new();
        self.stage = match (self.stage, kind) {
            (Hello, HANDSHAKE) => {
                let hello = client_hello(body, names, false)?;
                (self.random, self.session) = (hello.random.clone(), hello.session.clone());
                drawn.extend([hello.random, hello.session, hello.key]);
                Open
            }
            // The host asked for a key of another kind: the same again but for that key
            (Changed, HANDSHAKE) if body[0] == CLIENT_HELLO && !self.again => {
                let hello = client_hello(body, names, true)?;
                if hello.random != self.random || hello.session != self.session {
                    return Err(Rule::HelloField);
                }
                drawn.push(hello.key);
                self.again = true;
                Changed
            }
            (Open, HANDSHAKE) => {
                drawn.push(client_key(body).ok_or(Rule::TlsRecord)?);
                Agreed
            }
            (Open, CHANGE) if body == [1] => Changed,
            (Agreed, CHANGE) if body == [1] => Finish,
            (Changed | Sealed, DATA) | (Finish, HANDSHAKE) => {
                self.sealed += body.len();
                if self.sealed > SEALED {
                    return Err(Rule::TooMuchSealed);
                }
                Sealed
            }
            _ => return Err(Rule::TlsRecord),
        };
        Ok(drawn)
    }

    pub fn end(&self) -> Result<(), Rule> {
        match self.held.is_empty() || self.stage == Stage::Lost {
            true => Ok(()),
            false => Err(Rule::Cut),
        }
    }
}

/// TLS 1.2: one key behind its length. The host has named the group, which cannot be seen here.
fn client_key(body: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader(body);
    let head = r.take(4)?;
    let whole = head == [CLIENT_KEY, 0, 0, r.0.len() as u8] && r.0.len() < 256;
    let key = r.short()?;
    let group = GROUPS.into_iter().find(|g| point(*g, key).is_some())?;
    (whole && r.0.is_empty()).then(|| point(group, key))?
}

/// What was drawn of a key of this group. A point of P-256 or P-384 begins with a 4, which says that it is whole.
fn point(group: u16, key: &[u8]) -> Option<Vec<u8>> {
    let drawn = match group {
        0x001d if key.len() == 32 => key,
        0x0017 if key.len() == 65 => key.strip_prefix(&[4])?,
        0x0018 if key.len() == 97 => key.strip_prefix(&[4])?,
        _ => return None,
    };
    Some(drawn.to_vec())
}

/// The suites of `ring` for TLS 1.3 and 1.2, and the word that Sift renews nothing (RFC 5746).
const SUITES: [u16; 10] = [
    0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x00ff,
];
/// X25519, P-256 and P-384.
const GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];
const SIGNATURES: [u16; 9] = [
    0x0503, 0x0403, 0x0807, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401,
];

/// So many bytes behind their length in two.
fn behind_length(numbers: &[u16]) -> Vec<u8> {
    let length = (2 * numbers.len() as u16).to_be_bytes();
    let numbers = numbers.iter().flat_map(|n| n.to_be_bytes());
    length.into_iter().chain(numbers).collect()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (first, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(first)
    }

    fn short(&mut self) -> Option<&'a [u8]> {
        let n = self.take(1)?[0];
        self.take(n.into())
    }

    fn number(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn long(&mut self) -> Option<&'a [u8]> {
        let n = self.number()?;
        self.take(n.into())
    }
}

type Fields<'a> = (Vec<u8>, Vec<u8>, &'a [u8], (u16, &'a [u8], usize), &'a [u8]);

/// Random, session, suites, then what always is the same, then the extensions.
fn fields<'a>(r: &mut Reader<'a>) -> Option<Fields<'a>> {
    let version = r.number()?;
    let random = r.take(32)?.to_vec();
    let session = r.short()?.to_vec();
    let suites = r.long()?;
    let compression = r.short()?;
    let extensions = r.long()?;
    let rest = (version, compression, r.0.len());
    Some((random, session, suites, rest, extensions))
}

fn client_hello(body: &[u8], names: &[&str], again: bool) -> Result<Hello, Rule> {
    let mut r = Reader(body);
    let head = r.take(4).ok_or(Rule::NotTls)?;
    let length = u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
    if head[0] != CLIENT_HELLO || length != r.0.len() {
        return Err(Rule::NotTls);
    }
    let (random, session, suites, rest, extensions) = fields(&mut r).ok_or(Rule::NotTls)?;
    let known = suites == &behind_length(&SUITES)[2..] && session.len() == 32;
    if rest != (0x0303, &[0], 0) || !known {
        return Err(Rule::HelloField);
    }
    let mut hello = Hello {
        random,
        session,
        ..Hello::default()
    };
    let (mut r, mut seen, mut named) = (Reader(extensions), Vec::new(), false);
    while !r.0.is_empty() {
        let (Some(kind), Some(value)) = (r.number(), r.long()) else {
            return Err(Rule::NotTls);
        };
        if seen.contains(&kind) {
            return Err(Rule::HelloField);
        }
        seen.push(kind);
        let fine = match kind {
            // The name of the host
            0 => {
                named = names.iter().any(|name| value == server_name(name));
                if !named {
                    return Err(Rule::OtherHost);
                }
                true
            }
            // Asks for the proof that the certificate was not taken back, without naming anybody
            5 => value == [1, 0, 0, 0, 0],
            10 => value == behind_length(&GROUPS),
            11 => value == [1, 0],
            13 => value == behind_length(&SIGNATURES),
            // Binds the key to the whole handshake (RFC 7627)
            23 => value.is_empty(),
            43 => value == [4, 3, 4, 3, 3] || value == [4, 3, 3, 3, 4],
            // How a ticket could be used, if there were one
            45 => value == [1, 1],
            51 => {
                hello.key = key_share(value, again).ok_or(Rule::HelloField)?;
                true
            }
            // Tickets (35, 41, 58), early data (42), protocols (16) and everything else. Also what a host wants back in
            // the second message (44): no host of a test asks for that, so whatever stands there is not from it
            _ => false,
        };
        if !fine {
            return Err(Rule::HelloField);
        }
    }
    match named {
        false => Err(Rule::OtherHost),
        // Without these the rest would not be what it looks like
        true if [10, 13, 43, 51].iter().any(|kind| !seen.contains(kind)) => Err(Rule::HelloField),
        true => Ok(hello),
    }
}

fn server_name(name: &str) -> Vec<u8> {
    let length = name.len() as u16;
    let (list, name_length) = ((length + 3).to_be_bytes(), length.to_be_bytes());
    [&list[..], &[0], &name_length, name.as_bytes()].concat()
}

/// One key: X25519 at first, and what the host asked for when it is said again.
fn key_share(value: &[u8], again: bool) -> Option<Vec<u8>> {
    let mut r = Reader(value);
    let mut one = Reader(r.long()?);
    let (group, key) = (one.number()?, one.long()?);
    let fits = group == GROUPS[0] || again;
    let drawn = point(group, key)?;
    (fits && one.0.is_empty() && r.0.is_empty()).then_some(drawn)
}

/// The request itself, for whoever plays the host: a GET of this path at this host, as it stands in the address, and
/// nothing about who asks. False when it is only the beginning of one.
pub fn request(said: &[u8], host: &str, path: &str) -> Result<bool, Rule> {
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: client\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
    );
    let n = head.len().min(said.len());
    if said[..n] != head.as_bytes()[..n] {
        return Err(Rule::HostRequest);
    }
    let rest = &said[n..];
    if n < head.len() || rest.is_empty() {
        return Ok(false);
    }
    // `X` is a capital letter, `y` a small one and `9` a digit. The time is midnight, so that it says a day and no more
    let day = b"If-Modified-Since: Xyy, 99 Xyy 9999 00:00:00 GMT\r\n\r\n";
    let fits = |form: &[u8]| {
        let mut both = rest.iter().zip(form).enumerate();
        rest.len() <= form.len()
            && both.all(|(at, (is, form))| match (at, form) {
                (19.., b'X') => is.is_ascii_uppercase(),
                (19.., b'y') => is.is_ascii_lowercase(),
                (19.., b'9') => is.is_ascii_digit(),
                _ => is == form,
            })
    };
    match (rest, fits(day)) {
        (b"\r\n", _) => Ok(true),
        (b"\r", _) => Ok(false),
        (_, true) => Ok(rest.len() == day.len()),
        _ => Err(Rule::HostRequest),
    }
}

#[cfg(test)]
pub(crate) mod tests;
