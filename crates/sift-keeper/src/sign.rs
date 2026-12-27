//! What the owner is told of the way out, and whether a VPN that was seen and is gone holds Sift back (SPEC 6.4).
//!
//! That one was seen is kept in `vpn.seen`, so a restart, a crash or a boot before the VPN is up does not send from the
//! owner's address unasked. [`go_on`] takes the file away. The next VPN that is seen brings it back, so whoever says to go
//! on says it for this one loss.

use crate::{
    config::Egress,
    files::{self, Data, Kept},
    log::Event,
    places::Places,
};
use sift_core::routes::Seen;
use std::{collections::VecDeque, fmt, sync::Arc, time::Duration};

/// What Sift sees of its way out. It says where packets seem to go, and never what that is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sign {
    /// Sift's own WireGuard tunnel.
    Tunnel,
    Proxy,
    /// `direct`, and a VPN of the system seems to be on.
    Vpn,
    /// `direct`, and none was seen that takes what Sift sends.
    NoVpn,
    /// `direct`, and it cannot be told.
    NotKnown,
}

impl Sign {
    /// None without a way out. `look` is asked for in `direct` mode only.
    pub fn of(egress: &Egress, look: impl FnOnce() -> Seen) -> Option<Self> {
        match egress {
            Egress::Unset | Egress::Interface { .. } => None,
            Egress::WireGuard { .. } => Some(Self::Tunnel),
            Egress::Socks5 { .. } => Some(Self::Proxy),
            Egress::Direct { .. } => Some(match look() {
                Seen::On => Self::Vpn,
                Seen::NotSeen => Self::NoVpn,
                Seen::NotKnown => Self::NotKnown,
            }),
        }
    }
}

impl fmt::Display for Sign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tunnel => "the way out is Sift's own tunnel: nodes and peers see the address at its other end",
            Self::Proxy => "the way out is the proxy of egress.proxy: nodes and peers see the proxy's address",
            Self::Vpn => "a VPN seems to be on: a guess from this machine's network cards and routes",
            Self::NoVpn => "no VPN was seen that takes all that Sift sends: nodes and peers see your address. egress.mode = \"wireguard\" or \"socks5\" would change that",
            Self::NotKnown => "whether a VPN is on is not known: nodes and peers may see your address. egress.mode = \"wireguard\" or \"socks5\" would change that",
        })
    }
}

/// How it stands with the way out, for the log, the terminal and the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub sign: Sign,
    /// A VPN was seen before and is not seen now, and the owner has not said to go on: nothing is sent.
    pub held: bool,
}

/// So many changes are told in an hour, or a VPN that comes and goes would wash the log away. The last state is told once
/// there is room again.
const TOLD: usize = 20;
const HOUR: Duration = Duration::from_secs(3600);

/// Remembers in `direct` mode whether a VPN was seen.
pub struct Memory {
    data: Arc<Data>,
    /// One was seen, and the file could not be written.
    unsaved: bool,
    told: Option<Status>,
    times: VecDeque<Duration>,
}

impl Memory {
    pub fn new(data: Arc<Data>) -> Self {
        Self {
            data,
            unsaved: false,
            told: None,
            times: VecDeque::new(),
        }
    }

    /// After a look. The second value is there when the file could not be written, the first time.
    pub fn judge(&mut self, sign: Sign) -> (Status, Option<Event>) {
        let on = sign == Sign::Vpn;
        let mut failed = None;
        if self.unsaved || on && !self.data.has(Kept::VpnSeen) {
            let saved = self.data.save(Kept::VpnSeen, |_| Ok(()));
            if let (Err(files::Error::Io(_, kind)), false) = (&saved, self.unsaved) {
                failed = Some(Event::NotSaved(Kept::VpnSeen, *kind));
            }
            self.unsaved = saved.is_err();
        }
        let held = !on && (self.unsaved || self.data.has(Kept::VpnSeen));
        (Status { sign, held }, failed)
    }

    /// What there is to tell about it; nothing if it was told or too much was. `now` is running time.
    pub fn news(&mut self, status: Status, now: Duration) -> Vec<Event> {
        if self.told == Some(status) {
            return Vec::new();
        }
        while self
            .times
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= HOUR)
        {
            self.times.pop_front();
        }
        if self.times.len() >= TOLD {
            return Vec::new();
        }
        self.times.push_back(now);
        let before = self.told.replace(status);
        let was_held = before.is_some_and(|before| before.held);
        let sign = (before.map(|b| b.sign) != Some(status.sign)).then_some(Event::Way(status.sign));
        let held = match (was_held, status.held) {
            (false, true) => Some(Event::VpnGone),
            (true, false) if status.sign != Sign::Vpn => Some(Event::WithoutVpn),
            _ => None,
        };
        sign.into_iter().chain(held).collect()
    }
}

/// `sift go-on`: the owner says that Sift may send although a VPN that was seen is gone. Also while Sift runs, which then
/// goes on within a second or two. The answer is for the terminal.
pub fn go_on(places: Option<Places>) -> Result<&'static str, files::Error> {
    let places = places.ok_or(files::Error::NoPlaces)?;
    Ok(if files::forget_vpn(&places.data)? {
        "Sift goes on without the VPN that was seen before. In the mode \"direct\" nodes and peers may then see your \
         address. When a VPN is seen again and goes again, Sift stops again."
    } else {
        "Nothing was held back: no VPN was seen since you last said this."
    })
}

#[cfg(test)]
mod tests;
