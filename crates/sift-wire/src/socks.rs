//! SOCKS5 (RFC 1928) and its user name and password (RFC 1929), as the client: what Sift says to the owner's proxy, and
//! what it takes from the answers (SPEC 6.4). Nothing here is encrypted, the password included.
//!
//! The proxy is the owner's choice, its answers are hostile bytes all the same. What it could do with them is aim Sift at
//! somebody: see [`Proxy::relay`].

use crate::{addr::Contact, dns::Name, wiped::Wiped};
use std::{
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
};

const VERSION: u8 = 5;
const LOGIN_VERSION: u8 = 1;
const NO_LOGIN: u8 = 0;
const WITH_LOGIN: u8 = 2;
const CONNECT: u8 = 1;
const ADDRESS: u8 = 1;
const NAME: u8 = 3;
const LONG_ADDRESS: u8 = 4;

/// The longest file with a login that can be one: two lines of 255 bytes, their ends, and a mark in front.
pub const MAX_LOGIN_FILE: usize = 2 * (255 + 2) + BOM.len();
/// The longest [`Login::message`].
pub const MAX_LOGIN: usize = 3 + 2 * 255;
const BOM: &[u8] = b"\xef\xbb\xbf";

/// Where all of Sift's packets go in `socks5` mode. The owner's word, so it may be any address, and is no `Contact`. Only
/// the config and the pipe from the keeper make one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proxy(SocketAddrV4);

impl Proxy {
    /// Not a name: to look one up a packet would have to go around the proxy.
    pub fn new(at: SocketAddrV4) -> Option<Proxy> {
        let fine = !matches!(at.ip().octets()[0], 0 | 224..) && at.port() != 0;
        fine.then_some(Proxy(at))
    }

    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }

    /// Where the proxy wants datagrams, from what it answered. Taken is a port at the address of the proxy itself. All zeros
    /// stand for that address: RFC 1928 does not say so, but it is what a proxy sends that does not know by which address it
    /// is reached. Any other address would let the proxy, or whoever changes its answers on the way, aim Sift's datagrams
    /// at anybody.
    pub fn relay(self, answered: SocketAddrV4) -> Option<Relay> {
        let own = answered.ip().is_unspecified() || answered.ip() == self.0.ip();
        let at = SocketAddrV4::new(*self.0.ip(), answered.port());
        (own && answered.port() != 0).then_some(Relay(at))
    }
}

/// Where the proxy takes datagrams: always at its own address. Only [`Proxy::relay`] makes one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Relay(SocketAddrV4);

impl Relay {
    pub fn addr(self) -> SocketAddrV4 {
        self.0
    }
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxy")
    }
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Relay")
    }
}

/// The user name and the password. Held as the one message that they are for, so that there is no second copy. Never shown.
#[derive(PartialEq, Eq)]
pub struct Login(Wiped);

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login")
    }
}

/// Why a file holds no login. Nothing of what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoLogin {
    NotTwoLines,
    /// One of the two is empty, or longer than the 255 bytes that RFC 1929 has room for.
    Length,
    /// Control characters, or another encoding than UTF-8, which would be sent as it is and refused.
    NotText,
}

impl fmt::Display for NoLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoLogin::NotTwoLines => {
                "it must have two lines, the user name and then the password, and nothing else"
            }
            NoLogin::Length => "the user name and the password must each have 1 to 255 bytes",
            NoLogin::NotText => "it must be plain text in UTF-8, without control characters",
        })
    }
}

impl Login {
    /// The user name on the first line, the password on the second. Spaces count, since a password may have them.
    pub fn read(file: &[u8]) -> Result<Login, NoLogin> {
        let text = file.strip_prefix(BOM).unwrap_or(file);
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let mut lines = text
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let (Some(user), Some(password), None) = (lines.next(), lines.next(), lines.next()) else {
            return Err(NoLogin::NotTwoLines);
        };
        Login::new(user, password)
    }

    fn new(user: &[u8], password: &[u8]) -> Result<Login, NoLogin> {
        let mut message = Wiped::with_capacity(3 + user.len() + password.len());
        message.push(&[LOGIN_VERSION]);
        for part in [user, password] {
            let text = str::from_utf8(part).map_err(|_| NoLogin::NotText)?;
            if text.contains(char::is_control) {
                return Err(NoLogin::NotText);
            }
            let length = u8::try_from(part.len()).ok().filter(|n| *n != 0);
            message.push(&[length.ok_or(NoLogin::Length)?]);
            message.push(part);
        }
        Ok(Login(message))
    }

    /// What is sent to the proxy, and to the crawler over the pipe.
    pub fn message(&self) -> &[u8] {
        &self.0
    }

    /// The other way round.
    pub fn from_message(message: &[u8]) -> Option<Login> {
        let (&[LOGIN_VERSION, n], rest) = message.split_first_chunk()? else {
            return None;
        };
        let (user, rest) = rest.split_at_checked(n.into())?;
        let (&n, password) = rest.split_first()?;
        (password.len() == usize::from(n)).then(|| Login::new(user, password).ok())?
    }
}

/// What is wrong with an answer of the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// This is no SOCKS5.
    Nonsense,
    /// It does not take the user name and password, or wants one and was given none.
    Login,
    /// It will not do what was asked.
    Refused(Refusal),
}

/// Why, as the proxy says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Rules,
    NoNetwork,
    NoHost,
    /// By the other end.
    Connection,
    TimedOut,
    Unsupported,
    /// Anything else, a general failure included.
    Other,
}

/// The first message: the ways to log in that Sift offers. With a login still both, so that a proxy that wants none does
/// not get to see it.
pub fn greeting(login: bool) -> &'static [u8] {
    if login {
        &[VERSION, 2, NO_LOGIN, WITH_LOGIN]
    } else {
        &[VERSION, 1, NO_LOGIN]
    }
}

/// Whether the proxy wants the login now. `offered` is what [`greeting`] was given.
pub fn wants_login(answer: [u8; 2], offered: bool) -> Result<bool, Bad> {
    match answer {
        [VERSION, NO_LOGIN] => Ok(false),
        [VERSION, WITH_LOGIN] if offered => Ok(true),
        [VERSION, 0xff] => Err(Bad::Login),
        _ => Err(Bad::Nonsense),
    }
}

/// The answer to [`Login::message`].
pub fn logged_in(answer: [u8; 2]) -> Result<(), Bad> {
    match answer {
        [LOGIN_VERSION, 0] => Ok(()),
        [LOGIN_VERSION, _] => Err(Bad::Login),
        _ => Err(Bad::Nonsense),
    }
}

/// Asks for a relay of datagrams. Where they will come from is left open, as RFC 1928 allows: Sift's address on its own
/// network is nothing the proxy needs to learn.
pub const ASSOCIATE: [u8; 10] = [VERSION, 3, 0, ADDRESS, 0, 0, 0, 0, 0, 0];

/// Whom the proxy shall reach. A node or a peer is a [`Contact`], here as everywhere.
#[derive(Debug, Clone, Copy)]
pub enum To<'a> {
    Address {
        of: Contact,
    },
    /// A host of the owner's config, which the proxy looks up (SPEC 6.5), and the port there.
    Name(&'a Name, u16),
}

impl To<'_> {
    fn write(self, out: &mut Vec<u8>) {
        let port = match self {
            To::Address { of } => {
                let at = of.addr();
                out.push(ADDRESS);
                out.extend(at.ip().octets());
                at.port()
            }
            To::Name(name, port) => {
                let text = name.text();
                out.push(NAME);
                out.push(text.len().try_into().expect("a name has 253 bytes at most"));
                out.extend(text.into_bytes());
                port
            }
        };
        out.extend(port.to_be_bytes());
    }
}

/// Asks for a connection.
pub fn connect(to: To) -> Vec<u8> {
    let mut out = vec![VERSION, CONNECT, 0];
    to.write(&mut out);
    out
}

/// What goes in front of a datagram to the relay: it is whole, and this is where it shall go.
pub fn front(to: To) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    to.write(&mut out);
    out
}

/// A datagram from the relay: where the proxy says it came from, and what is in it. `None` for a piece of a longer one, for
/// one that came from anything but an IPv4 address and a port, and for what is no SOCKS5.
pub fn open(packet: &[u8]) -> Option<(SocketAddrV4, &[u8])> {
    let (head, data) = packet.split_first_chunk::<10>()?;
    let [0, 0, 0, ADDRESS, address @ ..] = head else {
        return None;
    };
    let from = address_of(address);
    (!from.ip().is_unspecified() && from.port() != 0).then_some((from, data))
}

fn address_of(&[a, b, c, d, hi, lo]: &[u8; 6]) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), u16::from_be_bytes([hi, lo]))
}

/// What follows the first four bytes of an answer: an address at the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follows {
    /// Six bytes, for [`bound`].
    Address,
    /// This many, which say nothing to Sift.
    Other(usize),
    /// A byte with the length of a name, then the name and two bytes more.
    Name,
}

/// The first four bytes of the answer to [`connect`] or [`ASSOCIATE`]. What follows a refusal does not matter, and some
/// proxies leave it out. The third byte should be zero, and nothing depends on it.
pub fn answer([version, code, _, kind]: [u8; 4]) -> Result<Follows, Bad> {
    if version != VERSION {
        return Err(Bad::Nonsense);
    }
    match code {
        0 => {}
        2 => return Err(Bad::Refused(Refusal::Rules)),
        3 => return Err(Bad::Refused(Refusal::NoNetwork)),
        4 => return Err(Bad::Refused(Refusal::NoHost)),
        5 => return Err(Bad::Refused(Refusal::Connection)),
        6 => return Err(Bad::Refused(Refusal::TimedOut)),
        7 | 8 => return Err(Bad::Refused(Refusal::Unsupported)),
        _ => return Err(Bad::Refused(Refusal::Other)),
    }
    match kind {
        ADDRESS => Ok(Follows::Address),
        LONG_ADDRESS => Ok(Follows::Other(18)),
        NAME => Ok(Follows::Name),
        _ => Err(Bad::Nonsense),
    }
}

/// The address behind [`Follows::Address`].
pub fn bound(bytes: [u8; 6]) -> SocketAddrV4 {
    address_of(&bytes)
}

#[cfg(test)]
mod tests;
