//! The WireGuard config the owner got from a provider or their own server (SPEC 6.4), read into closed types.
//!
//! The file holds a private key, so an error says the line and never repeats what the file holds, as in `sift.toml`.
//! Nothing in it is run or looked up. What would change how the tunnel works and is not understood is refused; what
//! Sift merely has no use for is passed over with a [`Note`].

use crate::wiped::Wiped;
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
};

/// What Sift uses at most (SPEC 6.4), and when the file does not say.
pub const MTU: u16 = 1420;
/// The most resolvers a file may name.
pub const MAX_DNS: usize = 8;

/// All of the file that Sift uses.
#[derive(Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub private_key: Key,
    /// Of the other end.
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    /// This end's address inside the tunnel.
    pub address: Ipv4Addr,
    /// The only address the machine's own network sees. On this machine when a relay here carries the tunnel on.
    pub endpoint: Endpoint,
    /// Resolvers asked inside the tunnel, in the order of the file, at most [`MAX_DNS`]. Without one no name can be looked up.
    pub dns: Vec<Resolver>,
    /// From 576 to [`MTU`].
    pub mtu: u16,
    /// Seconds between keepalive packets, never 0.
    pub keepalive: Option<u16>,
}

/// Where the tunnel goes. The owner's word, not the network's, so it may be any address, and is no `Contact`. Only
/// [`parse`] makes one: nothing learnt from the network can become the place all of Sift's packets go to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Endpoint(SocketAddrV4);

impl Endpoint {
    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Endpoint")
    }
}

/// Who may be asked for the address of a name, inside the tunnel. Often a private address. Only [`parse`] makes one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Resolver(Ipv4Addr);

impl Resolver {
    pub fn addr(self) -> SocketAddrV4 {
        SocketAddrV4::new(self.0, 53)
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Resolver")
    }
}

/// A key of 32 bytes, wiped when dropped. It lives on the heap, so moving it leaves no copy behind.
#[derive(Debug, PartialEq, Eq)]
pub struct Key(Wiped);

impl Key {
    /// Whoever copies these has to wipe the copy.
    pub fn bytes(&self) -> &[u8; 32] {
        (&*self.0).try_into().expect("a key has 32 bytes")
    }

    /// Exactly 32 bytes in the one base64 form WireGuard writes: 43 characters, whose last holds two bits that must be
    /// zero, and a `=`. All zeros is what a template holds and no key.
    fn parse(text: &str) -> Option<Key> {
        let text = text.strip_suffix('=').filter(|t| t.len() == 43)?;
        let mut key = Wiped::with_capacity(32);
        let (mut held, mut bits) = (0u32, 0);
        for c in text.bytes() {
            let six = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            held = held << 6 | u32::from(six);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                key.push(&[(held >> bits) as u8]);
                held &= (1 << bits) - 1;
            }
        }
        (held == 0 && key.iter().any(|b| *b != 0)).then_some(Key(key))
    }
}

/// Something in the file that Sift does not use, and that the owner should know of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    Ipv6,
    MoreAddresses,
    SearchDomain,
    NoDns,
    LargeMtu,
    /// `ListenPort`, `FwMark`, `Table` and `SaveConfig`.
    SystemKey,
    /// `ExcludedApplications` and `IncludedApplications`.
    Apps,
    /// The endpoint is a program on this machine.
    LocalEndpoint,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Note::Ipv6 => "The IPv6 addresses in it are not used: Sift sends over IPv4 only.",
            Note::MoreAddresses => "It has more than one IPv4 Address. Sift uses the first.",
            Note::SearchDomain => "The names under DNS are not used, only the addresses.",
            Note::NoDns => {
                "It has no IPv4 address under DNS, so Sift cannot look up names through this tunnel."
            }
            Note::LargeMtu => "Its MTU is over 1420. Sift uses 1420.",
            Note::SystemKey => {
                "ListenPort, FwMark, Table and SaveConfig are for the system's own WireGuard. Sift does not use them."
            }
            Note::Apps => {
                "ExcludedApplications and IncludedApplications are for Android. Sift does not use them."
            }
            Note::LocalEndpoint => {
                "Its Endpoint is a program on this machine, which carries the tunnel on. What that program sends, and \
                 where to, is outside Sift's control."
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    /// Counted from 1.
    pub line: Option<usize>,
    pub why: Why,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Why {
    NotText,
    /// Neither a section, nor a key with a value, nor a comment.
    NotALine,
    UnknownSection,
    UnknownKey,
    /// The key belongs in this section.
    Misplaced(&'static str),
    /// `PreUp` and its like, which hold commands.
    Hook,
    Twice(&'static str),
    SecondPeer,
    Wrong {
        key: &'static str,
        want: &'static str,
    },
    EndpointName,
    EndpointIpv6,
    TooManyDns,
    EmptyPresharedKey,
    /// Of these keys there must be one.
    Missing(&'static str),
    OnlyIpv6,
    NotEverything,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        match self.why {
            Why::NotText => f.write_str(
                "the file is not in a text encoding Sift reads. Open it in Notepad or another editor and save it with \
                 the encoding UTF-8",
            ),
            Why::NotALine => f.write_str("neither a [section] nor a key with a value"),
            Why::UnknownSection => {
                f.write_str("unknown section. A WireGuard config has [Interface] and [Peer]")
            }
            Why::UnknownKey => {
                f.write_str("unknown key. The tunnel may need it, so Sift does not pass it over")
            }
            Why::Misplaced(section) => write!(f, "this key belongs under [{section}]"),
            Why::Hook => f.write_str(
                "PreUp, PostUp, PreDown and PostDown hold commands. Sift never runs them, and refuses a file that \
                 has them. If the tunnel works without them, take them out of a copy and import that",
            ),
            Why::Twice(what) => write!(f, "{what} is there twice"),
            Why::SecondPeer => {
                f.write_str("a second [Peer]. Sift sends everything to one, so keep only that one")
            }
            Why::Wrong { key, want } => write!(f, "{key} must be {want}"),
            Why::EndpointName => f.write_str(
                "Endpoint is a host name. Sift does not look it up, since that question would go out beside the \
                 tunnel. Look up its IPv4 address yourself and write that in place of the name",
            ),
            Why::EndpointIpv6 => {
                f.write_str("Endpoint is an IPv6 address. Sift sends over IPv4 only")
            }
            Why::TooManyDns => write!(f, "more than {MAX_DNS} addresses under DNS"),
            Why::EmptyPresharedKey => f.write_str(
                "PresharedKey is empty. If your tunnel has none, delete this line",
            ),
            Why::Missing(key) => write!(f, "{key} is missing"),
            Why::OnlyIpv6 => {
                f.write_str("Address has no IPv4 address, and Sift sends over IPv4 only")
            }
            Why::NotEverything => f.write_str(
                "AllowedIPs leaves out some IPv4 addresses, often those of a home network. Sift sends everything \
                 through the tunnel, so make a copy of the file and write AllowedIPs = 0.0.0.0/0 there. Only Sift \
                 uses this tunnel: for other programs nothing changes",
            ),
        }
    }
}

impl std::error::Error for Error {}

fn error(why: Why) -> Error {
    Error { line: None, why }
}

const HOOKS: [&str; 4] = ["PreUp", "PostUp", "PreDown", "PostDown"];
/// What may stand under `[Interface]`. The last two are of WireGuard for Android.
const INTERFACE: [&str; 10] = [
    "PrivateKey",
    "Address",
    "DNS",
    "MTU",
    "ListenPort",
    "FwMark",
    "Table",
    "SaveConfig",
    "ExcludedApplications",
    "IncludedApplications",
];
const PEER: [&str; 5] = [
    "PublicKey",
    "PresharedKey",
    "Endpoint",
    "PersistentKeepalive",
    "AllowedIPs",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Interface,
    Peer,
}

/// What was found so far. A list may be spread over several lines; of anything else there is one.
#[derive(Default)]
struct Found {
    interface: bool,
    peer: bool,
    private_key: Option<Key>,
    public_key: Option<Key>,
    /// `Some(None)` is a key of zeros.
    preshared_key: Option<Option<Key>>,
    /// The first.
    address: Option<Ipv4Addr>,
    any_address: bool,
    endpoint: Option<SocketAddrV4>,
    dns: Vec<Ipv4Addr>,
    mtu: Option<u16>,
    /// `Some(0)` is "off".
    keepalive: Option<u16>,
    /// First and last address of each prefix.
    allowed: Vec<(u32, u32)>,
    notes: Vec<Note>,
}

/// Reads the file, in UTF-8 or, with a mark in front, UTF-16. Keys and sections may be written in any case, and `#`
/// starts a comment, as for WireGuard's own tools.
pub fn parse(bytes: &[u8]) -> Result<(Tunnel, Vec<Note>), Error> {
    let decoded = utf16(bytes).map_err(error)?;
    let bytes = decoded.as_deref().unwrap_or(bytes);
    let text = str::from_utf8(bytes).map_err(|_| error(Why::NotText))?;
    // Windows editors put a mark in front
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut found = Found::default();
    let mut section = None;
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if !line.is_empty() {
            found.line(line, &mut section).map_err(|why| Error {
                line: Some(n + 1),
                why,
            })?;
        }
    }
    found.finish().map_err(error)
}

/// UTF-16 as Notepad and the older PowerShell write it, made UTF-8. `None` without its mark in front.
fn utf16(bytes: &[u8]) -> Result<Option<Wiped>, Why> {
    let unit: fn([u8; 2]) -> u16 = match bytes {
        [0xff, 0xfe, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] => u16::from_be_bytes,
        _ => return Ok(None),
    };
    let (pairs, rest) = bytes[2..].as_chunks();
    // Two bytes become three at most, so it never moves
    let mut out = Wiped::with_capacity(pairs.len() * 3);
    for c in char::decode_utf16(pairs.iter().map(|p| unit(*p))) {
        let c = c.map_err(|_| Why::NotText)?;
        out.push(c.encode_utf8(&mut [0; 4]).as_bytes());
    }
    if !rest.is_empty() {
        return Err(Why::NotText);
    }
    Ok(Some(out))
}

impl Found {
    fn line(&mut self, line: &str, section: &mut Option<Section>) -> Result<(), Why> {
        if line.starts_with('[') {
            *section = Some(self.section(line)?);
            return Ok(());
        }
        let (key, value) = line.split_once('=').ok_or(Why::NotALine)?;
        let (key, value) = (key.trim_end(), value.trim_start());
        // Compared where it is: a line written wrong can have the private key in front of the `=`, and a copy in small
        // letters would not be wiped
        let is = |k: &&str| key.eq_ignore_ascii_case(k);
        if HOOKS.iter().any(is) {
            return Err(Why::Hook);
        }
        let (belongs, name, key) = if let Some(k) = INTERFACE.iter().copied().find(|k| is(k)) {
            (Section::Interface, "Interface", k)
        } else if let Some(k) = PEER.iter().copied().find(|k| is(k)) {
            (Section::Peer, "Peer", k)
        } else {
            return Err(Why::UnknownKey);
        };
        if *section != Some(belongs) {
            return Err(Why::Misplaced(name));
        }
        match key {
            "PrivateKey" => once(&mut self.private_key, key, KEY, Key::parse(value)),
            "PublicKey" => once(&mut self.public_key, key, KEY, Key::parse(value)),
            "PresharedKey" => {
                if value.is_empty() {
                    return Err(Why::EmptyPresharedKey);
                }
                // To WireGuard all zeros is no preshared key
                let preshared = match value == ZEROS {
                    true => Some(None),
                    false => Key::parse(value).map(Some),
                };
                once(&mut self.preshared_key, key, KEY, preshared)
            }
            "Address" => self.address(value),
            "DNS" => self.dns(value),
            "MTU" => {
                let mtu = number(value).filter(|n| *n >= 576);
                once(&mut self.mtu, key, "a number from 576 to 65535", mtu)
            }
            "Endpoint" => {
                let endpoint = endpoint(value)?;
                if endpoint.ip().is_loopback() {
                    self.note(Note::LocalEndpoint);
                }
                once(&mut self.endpoint, key, "", Some(endpoint))
            }
            "PersistentKeepalive" => {
                let off = value.eq_ignore_ascii_case("off").then_some(0);
                let want = "a number from 0 to 65535, or off";
                once(
                    &mut self.keepalive,
                    key,
                    want,
                    off.or_else(|| number(value)),
                )
            }
            "AllowedIPs" => self.allowed(value),
            "ExcludedApplications" | "IncludedApplications" => {
                self.note(Note::Apps);
                Ok(())
            }
            _ => {
                self.note(Note::SystemKey);
                Ok(())
            }
        }
    }

    fn section(&mut self, line: &str) -> Result<Section, Why> {
        if line.eq_ignore_ascii_case("[interface]") {
            if self.interface {
                return Err(Why::Twice("[Interface]"));
            }
            self.interface = true;
            Ok(Section::Interface)
        } else if line.eq_ignore_ascii_case("[peer]") {
            if self.peer {
                return Err(Why::SecondPeer);
            }
            self.peer = true;
            Ok(Section::Peer)
        } else {
            Err(Why::UnknownSection)
        }
    }

    fn address(&mut self, value: &str) -> Result<(), Why> {
        let wrong = Why::Wrong {
            key: "Address",
            want: "one or more addresses, such as 10.0.0.2/32",
        };
        for one in words(value) {
            match prefix(one) {
                Some(Prefix::V4(a, _)) if usable(a) && !a.is_loopback() => {
                    if self.address.is_some() {
                        self.note(Note::MoreAddresses);
                    }
                    self.address.get_or_insert(a);
                }
                Some(Prefix::V6) => self.note(Note::Ipv6),
                _ => return Err(wrong),
            }
            self.any_address = true;
        }
        Ok(())
    }

    fn dns(&mut self, value: &str) -> Result<(), Why> {
        for one in words(value) {
            if let Ok(a) = one.parse::<Ipv4Addr>()
                && usable(a)
                && !a.is_loopback()
            {
                if self.dns.len() == MAX_DNS {
                    return Err(Why::TooManyDns);
                }
                self.dns.push(a);
            } else if one.parse::<Ipv6Addr>().is_ok() {
                self.note(Note::Ipv6);
            } else if name(one) {
                self.note(Note::SearchDomain);
            } else {
                return Err(Why::Wrong {
                    key: "DNS",
                    want: "one or more addresses of resolvers that are not on this machine",
                });
            }
        }
        Ok(())
    }

    fn allowed(&mut self, value: &str) -> Result<(), Why> {
        // Android passes over a comma at the end
        let value = value.strip_suffix(',').unwrap_or(value);
        let all = value.split(',').map(str::trim);
        for one in all.filter(|_| !value.is_empty()) {
            match prefix(one) {
                Some(Prefix::V4(a, bits)) => {
                    let host = u32::MAX.checked_shr(bits).unwrap_or(0);
                    let first = u32::from(a) & !host;
                    self.allowed.push((first, first | host));
                }
                Some(Prefix::V6) => self.note(Note::Ipv6),
                None => {
                    return Err(Why::Wrong {
                        key: "AllowedIPs",
                        want: "one or more addresses with a prefix length, such as 0.0.0.0/0",
                    });
                }
            }
        }
        Ok(())
    }

    /// Each is said once.
    fn note(&mut self, note: Note) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    fn finish(mut self) -> Result<(Tunnel, Vec<Note>), Why> {
        let private_key = self.private_key.take().ok_or(Why::Missing("PrivateKey"))?;
        let address = self.address.ok_or(match self.any_address {
            true => Why::OnlyIpv6,
            false => Why::Missing("Address"),
        })?;
        if !self.peer {
            return Err(Why::Missing("[Peer]"));
        }
        let public_key = self.public_key.take().ok_or(Why::Missing("PublicKey"))?;
        let endpoint = self.endpoint.ok_or(Why::Missing("Endpoint"))?;
        if !everything(&mut self.allowed) {
            return Err(Why::NotEverything);
        }
        if self.dns.is_empty() {
            self.note(Note::NoDns);
        }
        let mtu = self.mtu.unwrap_or(MTU);
        if mtu > MTU {
            self.note(Note::LargeMtu);
        }
        let tunnel = Tunnel {
            private_key,
            public_key,
            preshared_key: self.preshared_key.flatten(),
            address,
            endpoint: Endpoint(endpoint),
            dns: self.dns.into_iter().map(Resolver).collect(),
            mtu: mtu.min(MTU),
            keepalive: self.keepalive.filter(|s| *s != 0),
        };
        Ok((tunnel, self.notes))
    }
}

const KEY: &str = "a WireGuard key: 44 characters of base64";
/// 32 zeros, as a key is written.
const ZEROS: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Fills a place that may be filled once. WireGuard's tools would let the last one win.
fn once<T>(
    place: &mut Option<T>,
    key: &'static str,
    want: &'static str,
    value: Option<T>,
) -> Result<(), Why> {
    if place.is_some() {
        return Err(Why::Twice(key));
    }
    *place = Some(value.ok_or(Why::Wrong { key, want })?);
    Ok(())
}

/// The parts of an `Address` or `DNS`. `wg-quick` takes blanks for commas there and passes over empty parts.
fn words(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|w| !w.is_empty())
}

enum Prefix {
    V4(Ipv4Addr, u32),
    V6,
}

/// An address with a prefix length, or without one, which means that address alone.
fn prefix(s: &str) -> Option<Prefix> {
    let (address, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(number(b)?)),
        None => (s, None),
    };
    if let Ok(a) = address.parse() {
        let bits = bits.unwrap_or(32);
        return (bits <= 32).then_some(Prefix::V4(a, bits.into()));
    }
    let v6 = address.parse::<Ipv6Addr>().is_ok() && bits.is_none_or(|b| b <= 128);
    v6.then_some(Prefix::V6)
}

/// Whether these ranges together hold every address. `0.0.0.0/1, 128.0.0.0/1` does, and is common.
fn everything(ranges: &mut [(u32, u32)]) -> bool {
    ranges.sort_unstable();
    // The first address not held yet
    let mut next = 0u64;
    for &(first, last) in &*ranges {
        if u64::from(first) > next {
            return false;
        }
        next = next.max(u64::from(last) + 1);
    }
    next > u64::from(u32::MAX)
}

fn endpoint(s: &str) -> Result<SocketAddrV4, Why> {
    let wrong = Why::Wrong {
        key: "Endpoint",
        want: "an IPv4 address and a port, such as 192.0.2.1:51820",
    };
    if let Ok(a) = s.parse::<SocketAddrV4>() {
        // One on this machine is allowed: some tunnels need a relay there
        return (usable(*a.ip()) && a.port() != 0).then_some(a).ok_or(wrong);
    }
    if s.parse::<SocketAddrV6>().is_ok() {
        return Err(Why::EndpointIpv6);
    }
    match s.rsplit_once(':') {
        Some((host, port)) if name(host) && number(port).is_some() => Err(Why::EndpointName),
        _ => Err(wrong),
    }
}

/// Whether this can be a host name. `192.0.2.256` is a mistake, not a name.
fn name(s: &str) -> bool {
    let letter = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let s = s.strip_suffix('.').unwrap_or(s);
    let last = s.rsplit('.').next().unwrap_or(s);
    s.split('.').all(|l| !l.is_empty() && l.bytes().all(letter))
        && !last.bytes().all(|b| b.is_ascii_digit())
}

/// Digits only: `parse` alone would take a `+`.
fn number(s: &str) -> Option<u16> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())?
}

/// An address something can be sent to. Private ones are fine: the owner's file says it, not a stranger.
fn usable(a: Ipv4Addr) -> bool {
    a.octets()[0] != 0 && a.octets()[0] < 224
}

#[cfg(test)]
mod tests;
