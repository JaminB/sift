//! Row 10 of SPEC 6.2 for `socks5`: reads what reached the proxy, byte by byte, and takes off what belongs to SOCKS5. What
//! is left are Sift's packets to nodes and peers, for [`super::check`].
//!
//! Written from RFC 1928 and 1929, and not from `sift_wire::socks`, so that one mistake cannot hide in both.

use super::{Event, Sent, What};
use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

/// Something that reached the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reached {
    /// A connection, with a number that its bytes carry too.
    Connect(u64),
    Bytes(u64, Vec<u8>),
    /// At the relay.
    Datagram(Vec<u8>),
}

/// What the owner and the proxy agreed on.
#[derive(Debug, Clone, Copy, Default)]
pub struct Agreed<'a> {
    /// The user name and the password, if the owner has them for this proxy.
    pub login: Option<(&'a [u8], &'a [u8])>,
    /// Whether the proxy asks for them.
    pub asks: bool,
    /// Hosts of the owner's config, and where they are.
    pub names: &'a [(&'a str, SocketAddrV4)],
}

/// What is wrong, without a byte of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrong {
    /// Bytes on a connection nobody opened.
    Unopened,
    /// Other ways to log in offered than there are.
    Greeting,
    /// The login where it was not asked for, or another one.
    Login,
    /// Neither a connection asked for nor a relay.
    Request,
    /// Something of this machine told to the proxy: the address that datagrams will come from.
    Told,
    /// Anything after the relay was asked for.
    AfterRelay,
    /// A destination that is neither an IPv4 address nor a name of the config.
    Destination,
    /// A datagram without the ten bytes in front, or with others.
    Front,
}

/// The packet that is wrong, counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub number: usize,
    pub wrong: Wrong,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "packet {} to the proxy is not in SPEC 6.2: {:?}",
            self.number, self.wrong
        )
    }
}

impl std::error::Error for Fault {}

/// How far a connection has come. What it sent and was not looked at yet waits beside it.
#[derive(Clone, Copy)]
enum Step {
    Greeting,
    Login,
    Request,
    /// The proxy has only to carry the rest.
    To(SocketAddrV4),
    Relay,
}

/// What Sift sent to nodes and peers through the proxy, and when.
pub fn unwrap(reached: &[(Duration, Reached)], agreed: &Agreed) -> Result<Vec<Event>, Fault> {
    let mut streams: HashMap<u64, (Step, Vec<u8>)> = HashMap::new();
    let mut out = Vec::new();
    for (n, (at, what)) in reached.iter().enumerate() {
        let mut sent = |to, what| out.push(Event::Sent(Sent { at: *at, to, what }));
        let found = match what {
            Reached::Connect(id) => {
                streams.insert(*id, (Step::Greeting, Vec::new()));
                Ok(())
            }
            Reached::Datagram(bytes) => datagram(bytes, agreed).map(|(to, data)| {
                sent(to, What::Datagram(data.to_vec()));
            }),
            Reached::Bytes(id, bytes) => match streams.get_mut(id) {
                None => Err(Wrong::Unopened),
                Some((step, waiting)) => {
                    waiting.extend(bytes);
                    follow(step, waiting, agreed, |what| match what {
                        Carried::Opened(to) => sent(to, What::Connect(*id)),
                        Carried::Bytes(to, bytes) => sent(to, What::Bytes(*id, bytes)),
                    })
                }
            },
        };
        found.map_err(|wrong| Fault {
            number: n + 1,
            wrong,
        })?;
    }
    Ok(out)
}

enum Carried {
    Opened(SocketAddrV4),
    Bytes(SocketAddrV4, Vec<u8>),
}

/// Takes from `waiting` whatever is whole. What is not has to be the beginning of something that is allowed.
fn follow(
    step: &mut Step,
    waiting: &mut Vec<u8>,
    agreed: &Agreed,
    mut carried: impl FnMut(Carried),
) -> Result<(), Wrong> {
    loop {
        let (taken, next) = match *step {
            Step::Greeting => {
                let want: &[u8] = match agreed.login {
                    None => &[5, 1, 0],
                    Some(_) => &[5, 2, 0, 2],
                };
                let next = match agreed.asks {
                    true => Step::Login,
                    false => Step::Request,
                };
                (starts(waiting, want, Wrong::Greeting)?, next)
            }
            Step::Login => {
                let (user, password) = agreed.login.ok_or(Wrong::Login)?;
                let lengths = [&[1, user.len() as u8][..], &[password.len() as u8]];
                let want = [lengths[0], user, lengths[1], password].concat();
                (starts(waiting, &want, Wrong::Login)?, Step::Request)
            }
            Step::Request => match waiting.get(1) {
                Some(3) => {
                    let told = match waiting.starts_with(&[5, 3, 0, 1]) {
                        true => Wrong::Told,
                        false => Wrong::Request,
                    };
                    let want = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
                    (starts(waiting, &want, told)?, Step::Relay)
                }
                _ => {
                    let head = starts(waiting, &[5, 1, 0], Wrong::Request)?;
                    let Some(n) = head else { return Ok(()) };
                    match destination(&waiting[n..], agreed)? {
                        None => return Ok(()),
                        Some((to, length)) => {
                            carried(Carried::Opened(to));
                            (Some(n + length), Step::To(to))
                        }
                    }
                }
            },
            Step::To(to) => {
                if !waiting.is_empty() {
                    carried(Carried::Bytes(to, std::mem::take(waiting)));
                }
                return Ok(());
            }
            Step::Relay if waiting.is_empty() => return Ok(()),
            Step::Relay => return Err(Wrong::AfterRelay),
        };
        let Some(taken) = taken else { return Ok(()) };
        waiting.drain(..taken);
        *step = next;
    }
}

/// The length of `want` if it is there, none if only its beginning is.
fn starts(bytes: &[u8], want: &[u8], wrong: Wrong) -> Result<Option<usize>, Wrong> {
    let n = want.len().min(bytes.len());
    match bytes[..n] == want[..n] {
        true => Ok((n == want.len()).then_some(n)),
        false => Err(wrong),
    }
}

/// Where to, and in how many bytes that is said.
fn destination(bytes: &[u8], agreed: &Agreed) -> Result<Option<(SocketAddrV4, usize)>, Wrong> {
    match *bytes {
        [] => Ok(None),
        [1, a, b, c, d, hi, lo, ..] => {
            let port = u16::from_be_bytes([hi, lo]);
            let to = SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port);
            Ok(Some((to, 7)))
        }
        [3, n, ref rest @ ..] if rest.len() >= usize::from(n) + 2 => {
            let (name, rest) = rest.split_at(n.into());
            let port = u16::from_be_bytes([rest[0], rest[1]]);
            let known = agreed.names.iter();
            let known = known.filter(|(host, to)| host.as_bytes() == name && to.port() == port);
            let to = known.map(|(_, to)| *to).next().ok_or(Wrong::Destination)?;
            Ok(Some((to, 4 + usize::from(n))))
        }
        [1, ..] => Ok(None),
        // Not whole. It must still be able to become one of them
        [3, ref rest @ ..] => {
            let mut whole = agreed.names.iter().map(|(host, to)| {
                let length = [host.len() as u8];
                [&length, host.as_bytes(), &to.port().to_be_bytes()].concat()
            });
            let known = whole.any(|w| w.starts_with(rest));
            known.then_some(None).ok_or(Wrong::Destination)
        }
        _ => Err(Wrong::Destination),
    }
}

fn datagram<'a>(bytes: &'a [u8], agreed: &Agreed) -> Result<(SocketAddrV4, &'a [u8]), Wrong> {
    let rest = bytes.strip_prefix(&[0, 0, 0]).ok_or(Wrong::Front)?;
    let (to, length) = destination(rest, agreed)?.ok_or(Wrong::Front)?;
    Ok((to, &rest[length..]))
}

#[cfg(test)]
mod tests;
