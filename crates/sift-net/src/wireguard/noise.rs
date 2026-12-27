//! The WireGuard protocol. The only file that knows boringtun, so that another implementation can take its place
//! (SPEC 21, 13).
//!
//! Sift begins every handshake. One that the endpoint begins is not looked at: whoever saw it on the way, and kept it from
//! arriving or saw it in an earlier run, could send it later, and it would count as new. boringtun has one time for the
//! age of all its sessions, which that would set back, so that the one in use would end without being renewed.
//!
//! What boringtun holds of the keys it does not wipe in every place (the preshared key, session keys). [`copied`] wipes
//! the copy it makes, but not what the compiler leaves of `StaticSecret::from(*k)` and `Some(*k)`, which take the key
//! by value: a second copy on the stack each, until something else is written there.

use super::{health::EXPIRED, random};
use boringtun::{
    noise::{Tunn, TunnResult, rate_limiter::RateLimiter},
    x25519::{PublicKey, StaticSecret},
};
use sift_wire::{
    tunnel::{Key, Tunnel},
    wiped::wipe,
};
use std::{io, sync::Arc, time::Duration};

/// What a sealed packet is longer than the packet inside.
pub(super) const OVERHEAD: usize = 32;
/// The longest message about the tunnel itself, a handshake's first.
const HANDSHAKE: usize = 148;
/// The first bytes of a message that begins a handshake.
const BEGIN: [u8; 4] = [1, 0, 0, 0];
/// And of one that answers it.
const ANSWER: [u8; 4] = [2, 0, 0, 0];

pub(super) struct Noise {
    tunn: Tunn,
    #[cfg(feature = "sim")]
    start: tokio::time::Instant,
}

/// What a datagram from outside was.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Heard {
    /// Nothing the endpoint made for this session, or something anyone could have made.
    Nothing,
    /// The answer to a handshake of ours.
    Answer,
    /// Of the endpoint, with nothing inside.
    Alive,
    /// Of the endpoint: this many bytes at the start of the memory given are an IP packet.
    Packet(usize),
}

/// A message about the tunnel itself, to be sent also while the tunnel is lost.
pub(super) struct Control(pub Vec<u8>);

impl Control {
    pub fn begins_handshake(&self) -> bool {
        self.0.starts_with(&BEGIN)
    }
}

impl Noise {
    pub fn new(config: &Tunnel) -> io::Result<Self> {
        let index = u32::from_le_bytes(random()?);
        #[cfg(feature = "sim")]
        mock_instant::MockClock::set_time(Duration::ZERO);
        let private = copied(&config.private_key, |k| StaticSecret::from(*k));
        let preshared = config.preshared_key.as_ref();
        // Without a limit. boringtun's own is 10 handshake messages a second, answers to Sift's included, and old ones
        // count: whoever sends them again would keep the one real answer out. An old one costs little, since it answers
        // no handshake that is under way
        let limit = RateLimiter::new(&PublicKey::from(&private), u64::MAX);
        let new = |k| {
            Tunn::new(
                private,
                PublicKey::from(*config.public_key.bytes()),
                k,
                config.keepalive,
                index,
                Some(Arc::new(limit)),
            )
        };
        let tunn = match preshared {
            Some(key) => copied(key, |k| new(Some(*k))),
            None => new(None),
        };
        Ok(Self {
            tunn,
            #[cfg(feature = "sim")]
            start: tokio::time::Instant::now(),
        })
    }

    /// boringtun has a clock of its own. For tests it is one that only this sets, before every use, to tokio's.
    fn clock(&self) {
        #[cfg(feature = "sim")]
        mock_instant::MockClock::set_time(self.start.elapsed());
    }

    /// How old the session in use is, if there is one.
    pub fn age(&self) -> Option<Duration> {
        self.clock();
        self.tunn.time_since_last_handshake()
    }

    /// What boringtun wants sent of its own by now: a handshake again, or a sign of life.
    pub fn tick(&mut self) -> Option<Control> {
        self.clock();
        control(self.tunn.update_timers(&mut [0; HANDSHAKE]))
    }

    /// Begins a handshake, whether or not one is under way.
    pub fn begin(&mut self) -> Option<Control> {
        self.clock();
        let mut out = [0; HANDSHAKE];
        control(self.tunn.format_handshake_initiation(&mut out, true))
    }

    /// Seals an IP packet. Without a session, or with one that is too old, there is no way to, and it is not kept for later.
    /// The age is asked here because after a sleep of the machine this may run before anything else has noticed. Zeros are added up to a
    /// multiple of 16 bytes, but not beyond `mtu`, as WireGuard does: the endpoint takes them off again.
    pub fn seal(&mut self, packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
        if self.age()? >= EXPIRED {
            return None;
        }
        let len = packet.len().next_multiple_of(16).min(mtu);
        let mut padded = packet.to_vec();
        padded.resize(len.max(packet.len()), 0);
        let mut out = vec![0; (padded.len() + OVERHEAD).max(HANDSHAKE)];
        let sealed = match self.tunn.encapsulate(&padded, &mut out) {
            TunnResult::WriteToNetwork(sealed) => Some(sealed.len()),
            _ => None,
        };
        out.truncate(sealed?);
        Some(out)
    }

    /// Opens a datagram from outside into `plain`, which must be at least as long, and has to be wiped.
    pub fn open(&mut self, datagram: &[u8], plain: &mut [u8]) -> (Heard, Option<Control>) {
        // To boringtun an empty one means something else
        if datagram.is_empty() || datagram[0] == BEGIN[0] {
            return (Heard::Nothing, None);
        }
        self.clock();
        match self.tunn.decapsulate(None, datagram, plain) {
            TunnResult::WriteToTunnelV4(packet, _) => (Heard::Packet(packet.len()), None),
            // Sift speaks no IPv6
            TunnResult::WriteToTunnelV6(..) => (Heard::Alive, None),
            // A cookie is no sign of life: whoever saw our handshake can make one. One sent again changes nothing
            TunnResult::Done if datagram[0] == 4 => (Heard::Alive, None),
            TunnResult::Done | TunnResult::Err(_) => (Heard::Nothing, None),
            reply @ TunnResult::WriteToNetwork(_) => {
                let heard = match datagram.starts_with(&ANSWER) {
                    true => Heard::Answer,
                    false => Heard::Alive,
                };
                (heard, control(reply))
            }
        }
    }
}

fn control(result: TunnResult<'_>) -> Option<Control> {
    match result {
        TunnResult::WriteToNetwork(message) => Some(Control(message.to_vec())),
        _ => None,
    }
}

/// Hands on a copy of a key and wipes it.
fn copied<T>(key: &Key, to: impl FnOnce(&[u8; 32]) -> T) -> T {
    let mut copy = *key.bytes();
    let out = to(&copy);
    wipe(&mut copy);
    out
}
