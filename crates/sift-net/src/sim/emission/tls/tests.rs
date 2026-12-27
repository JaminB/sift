//! The first message by hand, whole and with one thing wrong at a time.

use super::*;
use crate::sim::Rng;

pub const HOST: &str = "files.example";

#[derive(Clone)]
pub struct Hello {
    pub random: [u8; 32],
    pub session: Vec<u8>,
    pub key: [u8; 32],
    pub version: u16,
    pub suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

/// A key of so many bytes, as it is sent.
fn curve(length: usize) -> Vec<u8> {
    let first = if length == 32 { 9 } else { 4 };
    [&[first][..], &vec![9; length - 1]].concat()
}

/// One key of this group, as an extension.
pub fn share(group: u16, key: &[u8]) -> Vec<u8> {
    let length = key.len() as u16;
    let parts = [length + 4, group, length].map(u16::to_be_bytes);
    [&parts.concat()[..], key].concat()
}

impl Hello {
    pub fn new(rng: &mut Rng) -> Self {
        let extensions = [
            (0, b"\x00\x10\x00\x00\x0dfiles.example".to_vec()),
            (5, vec![1, 0, 0, 0, 0]),
            (10, b"\x00\x06\x00\x1d\x00\x17\x00\x18".to_vec()),
            (11, vec![1, 0]),
            (
                13,
                b"\x00\x12\x05\x03\x04\x03\x08\x07\x08\x06\x08\x05\x08\x04\x06\x01\x05\x01\x04\x01"
                    .to_vec(),
            ),
            (23, vec![]),
            (43, vec![4, 3, 4, 3, 3]),
            (45, vec![1, 1]),
        ];
        let suites = [
            0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xff,
        ];
        Self {
            random: rng.bytes(),
            session: rng.bytes::<32>().to_vec(),
            key: rng.bytes(),
            version: 0x0303,
            suites: suites.into(),
            compression: vec![0],
            extensions: extensions.into(),
        }
    }

    pub fn put(&mut self, kind: u16, value: &[u8]) {
        self.extensions.retain(|e| e.0 != kind);
        self.extensions.push((kind, value.to_vec()));
    }

    /// As it goes over the wire.
    pub fn record(&self) -> Vec<u8> {
        let mut extensions = self.extensions.clone();
        if !extensions.iter().any(|e| e.0 == 51) {
            extensions.push((51, share(29, &self.key)));
        }
        let extensions = extensions.iter().flat_map(|(kind, value)| {
            let head = [*kind, value.len() as u16].map(u16::to_be_bytes);
            [&head.concat()[..], value].concat()
        });
        let extensions: Vec<_> = extensions.collect();
        let suites: Vec<_> = self.suites.iter().flat_map(|s| s.to_be_bytes()).collect();
        let body = [
            &self.version.to_be_bytes()[..],
            &self.random,
            &[self.session.len() as u8],
            &self.session,
            &(suites.len() as u16).to_be_bytes(),
            &suites,
            &[self.compression.len() as u8],
            &self.compression,
            &(extensions.len() as u16).to_be_bytes(),
            &extensions,
        ]
        .concat();
        let length = (body.len() as u32).to_be_bytes();
        record(HANDSHAKE, &[&[1], &length[1..], &body].concat())
    }
}

pub fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u16).to_be_bytes();
    [&[kind, 3, 3], &length[..], body].concat()
}

/// What a fetch over TLS 1.3 says after the first message.
pub fn rest() -> Vec<u8> {
    let sealed = |n| record(DATA, &vec![9; n]);
    [record(CHANGE, &[1]), sealed(53), sealed(200)].concat()
}

/// What is wrong with this on a connection to `files.example`, however it is cut.
fn read(bytes: &[u8]) -> Result<(), Rule> {
    let whole = |cut: usize| {
        let mut stream = Stream::default();
        for part in bytes.chunks(cut) {
            stream.read(part, &["other.example", HOST])?;
        }
        stream.end()
    };
    let at_once = whole(bytes.len().max(1));
    assert_eq!(whole(1), at_once);
    assert_eq!(whole(7), at_once);
    at_once
}

fn hello(seed: u64) -> Hello {
    Hello::new(&mut Rng::new(seed))
}

#[test]
fn a_fetch_is_allowed_with_each_kind_of_tls() {
    let first = hello(1).record();
    assert_eq!(read(&first), Ok(()));
    assert_eq!(read(&[&first[..], &rest()].concat()), Ok(()));
    // The first may name the version of long ago
    let mut old = first.clone();
    old[2] = 1;
    assert_eq!(read(&old), Ok(()));
    // The host wanted a key of another kind
    for (group, length) in [(23, 65), (24, 97)] {
        let mut again = hello(1);
        again.put(51, &share(group, &curve(length)));
        let change = record(CHANGE, &[1]);
        let all = [&first[..], &change, &again.record(), &rest()[6..]].concat();
        assert_eq!(read(&all), Ok(()));
        // Once
        let all = [&first[..], &change, &again.record(), &again.record()].concat();
        assert_eq!(read(&all), Err(Rule::TlsRecord));
        // And not of its own accord with another name on it
        for spoil in [
            |h: &mut Hello| h.random[0] ^= 1,
            |h: &mut Hello| h.session[0] ^= 1,
            |h: &mut Hello| h.put(42, &[]),
            // No host here has asked for this
            |h: &mut Hello| h.put(44, b"\x00\x02hi"),
            // Half a point
            |h: &mut Hello| h.put(51, &share(23, &[2; 65])),
        ] {
            let mut other = again.clone();
            spoil(&mut other);
            let all = [&first[..], &change, &other.record()].concat();
            assert_eq!(read(&all), Err(Rule::HelloField));
        }
        let first = again.record();
        assert_eq!(read(&first), Err(Rule::HelloField), "said first");
    }
    // TLS 1.2
    for point in [32, 65, 97] {
        let key = [
            &[CLIENT_KEY, 0, 0, point + 1, point][..],
            &curve(point.into()),
        ]
        .concat();
        let key = record(HANDSHAKE, &key);
        let change = record(CHANGE, &[1]);
        let end = [record(HANDSHAKE, &[7; 40]), record(DATA, &[7; 200])].concat();
        let all = [&first[..], &key, &change, &end].concat();
        assert_eq!(read(&all), Ok(()));
        let without = [&first[..], &change, &end].concat();
        assert_eq!(read(&without), Err(Rule::TlsRecord));
    }
}

#[test]
fn everything_else_in_the_first_message_is_found() {
    use Rule::{HelloField, NotTls, OtherHost};
    type Spoil = Box<dyn Fn(&mut Hello)>;
    let put = |kind: u16, value: &'static [u8]| -> Spoil { Box::new(move |h| h.put(kind, value)) };
    let without = |kind: u16| -> Spoil { Box::new(move |h| h.extensions.retain(|e| e.0 != kind)) };
    let all: Vec<(Rule, Spoil)> = vec![
        // Another host, one more, none, and a name of no host at all
        (OtherHost, put(0, b"\x00\x10\x00\x00\x0dfiles.exbmple")),
        (OtherHost, put(0, b"\x00\x10\x00\x00\x0dFiles.example")),
        (
            OtherHost,
            put(0, b"\x00\x14\x00\x00\x0dfiles.example\x00\x00\x01a"),
        ),
        (OtherHost, put(0, b"")),
        (OtherHost, without(0)),
        // What lets a host know Sift again, or says more than it needs
        (HelloField, put(35, b"")),
        (HelloField, put(35, b"a ticket")),
        (HelloField, put(41, b"a ticket")),
        (HelloField, put(42, b"")),
        (HelloField, put(58, b"\x01\x01")),
        (HelloField, put(44, b"\x00\x02hi")),
        (HelloField, put(16, b"\x00\x09\x08http/1.1")),
        (HelloField, put(21, &[0; 9])),
        (HelloField, put(0x3374, b"")),
        // Other values than Sift has
        (HelloField, put(5, b"\x01\x00\x01a\x00\x00")),
        (HelloField, put(10, b"\x00\x02\x00\x1d")),
        (HelloField, put(11, b"\x02\x00\x01")),
        (HelloField, put(13, b"\x00\x02\x02\x01")),
        (HelloField, put(23, b"\x00")),
        // TLS 1.1
        (HelloField, put(43, b"\x06\x03\x04\x03\x03\x03\x02")),
        (HelloField, put(43, b"\x02\x03\x02")),
        (HelloField, put(45, b"\x01\x00")),
        (HelloField, put(51, b"\x00\x00")),
        (HelloField, without(10)),
        (HelloField, without(13)),
        (HelloField, without(43)),
        (HelloField, Box::new(|h| h.put(51, &share(23, &[4; 65])))),
        (HelloField, Box::new(|h| h.put(51, &share(29, &[4; 31])))),
        (
            HelloField,
            Box::new(|h| h.extensions.push((45, vec![1, 1]))),
        ),
        (HelloField, Box::new(|h| h.version = 0x0302)),
        (HelloField, Box::new(|h| h.session.clear())),
        (HelloField, Box::new(|h| h.suites.swap(0, 1))),
        (HelloField, Box::new(|h| h.suites.push(0x002f))),
        (HelloField, Box::new(|h| h.compression.insert(0, 1))),
        (NotTls, Box::new(|h| h.session = vec![7; 255])),
    ];
    for (n, (rule, spoil)) in all.iter().enumerate() {
        let mut one = hello(3);
        spoil(&mut one);
        let mut bytes = one.record();
        if *rule == NotTls {
            // It says that the session is longer than all there is
            bytes.truncate(60);
            bytes[3..5].copy_from_slice(&55_u16.to_be_bytes());
            bytes[6..9].copy_from_slice(&[0, 0, 51]);
        }
        assert_eq!(read(&bytes), Err(*rule), "case {n}");
    }
}

#[test]
fn records_have_their_places_and_lengths() {
    let first = hello(4).record();
    let after = |bytes: &[u8]| read(&[&first[..], bytes].concat());
    for bytes in [
        &b"GET / HTTP/1.1\r\n"[..],
        b"\x13BitTorrent protocol",
        // An alert, data and a change of keys before anything
        b"\x15\x03\x03\x00\x02\x02\x28",
        &record(DATA, b"plum"),
        &record(CHANGE, &[1]),
        b"\x16\x02\x00\x00\x01\x01",
        b"\x16\x03\x03\x00\x00",
        b"\x16\x03\x03\xff\xff",
        &record(HANDSHAKE, &[2, 0, 0, 1, 7]),
    ] {
        assert_eq!(read(bytes), Err(Rule::NotTls), "{bytes:?}");
    }
    for bytes in [
        // It says why it leaves, in the clear
        &record(21, &[1, 0])[..],
        &record(24, b"plum"),
        &record(DATA, b"plum"),
        &record(CHANGE, &[2]),
        &record(HANDSHAKE, &[11, 0, 0, 0]),
        // Keys that are none: too short, half a point, and one with more behind it
        &record(HANDSHAKE, &[&[16, 0, 0, 32, 31][..], &[7; 31]].concat()),
        &record(HANDSHAKE, &[&[16, 0, 0, 66, 65][..], &[7; 65]].concat()),
        &record(HANDSHAKE, &[&[16, 0, 0, 34, 32][..], &[7; 33]].concat()),
        b"\x17\x03\x01\x00\x01a",
        b"GET / HTTP/1.1\r\n",
    ] {
        assert_eq!(after(bytes), Err(Rule::TlsRecord), "{bytes:?}");
    }
    let change = record(CHANGE, &[1]);
    let sealed = |n| [&change[..], &record(DATA, &vec![7; n])].concat();
    assert_eq!(after(&sealed(SEALED)), Ok(()));
    assert_eq!(after(&sealed(SEALED + 1)), Err(Rule::TooMuchSealed));
    let twice = [&sealed(SEALED)[..], &record(DATA, b"x")].concat();
    assert_eq!(after(&twice), Err(Rule::TooMuchSealed));
    assert_eq!(after(&sealed(9)[..12]), Err(Rule::Cut));
    assert_eq!(read(&first[..90]), Err(Rule::Cut));
}

#[test]
fn a_request_has_one_form() {
    let day = "If-Modified-Since: Sun, 27 Dec 2026 00:00:00 GMT\r\n";
    let form = |more: &str| {
        format!(
            "GET /plum HTTP/1.1\r\nHost: files.example\r\nUser-Agent: client\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n{more}\r\n"
        )
    };
    let said = |text: &str| request(text.as_bytes(), HOST, "/plum");
    for whole in [form(""), form(day)] {
        assert_eq!(said(&whole), Ok(true));
        for n in 0..whole.len() {
            assert_eq!(said(&whole[..n]), Ok(false), "{n}");
        }
        assert_eq!(said(&format!("{whole}G")), Err(Rule::HostRequest));
        // Each byte counts, but for the letters and digits of the day
        let differs = (0..whole.len()).filter(|&n| {
            let mut other = whole.clone().into_bytes();
            other[n] = b'~';
            request(&other, HOST, "/plum").is_err()
        });
        assert_eq!(differs.count(), whole.len());
    }
    for (from, to) in [
        ("GET", "HEAD"),
        ("/plum", "/pear"),
        ("files.example", "other.example"),
        ("client", "Sift/1.0"),
        ("Connection: close", "Connection: keep-alive"),
        (
            "Connection: close\r\n",
            "Connection: close\r\nCookie: a=b\r\n",
        ),
        (
            "Connection: close\r\n",
            "Connection: close\r\nReferer: https://a/\r\n",
        ),
        (
            "Connection: close\r\n",
            "Connection: close\r\nIf-None-Match: \"a\"\r\n",
        ),
        // The second is more than a day, and could be one that the host made up
        ("00:00:00", "00:00:01"),
    ] {
        let other = form(day).replacen(from, to, 1);
        assert_eq!(said(&other), Err(Rule::HostRequest), "{to}");
    }
}
