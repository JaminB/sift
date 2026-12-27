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
            Self::NotKnown => "whether a VPN is on is not known: nodes and peers may see your address, and if there is a VPN and it goes, Sift may not notice and goes on sending. egress.mode = \"wireguard\" or \"socks5\" would change that",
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

/// So many changes are told in an hour as they come, or a VPN that comes and goes would wash the log away.
const TOLD: usize = 20;
const HOUR: Duration = Duration::from_secs(3600);
/// Beyond that a state is told once it has lasted this long. That a VPN is gone is told at once, unless the last thing
/// told says so already: while it comes and goes, "seems to be on" is never the last word.
const LASTS: Duration = Duration::from_secs(60);

/// Remembers in `direct` mode whether a VPN was seen.
pub struct Memory {
    data: Arc<Data>,
    /// One was seen, and the file could not be written.
    unsaved: bool,
    told: Option<Status>,
    /// The last state, and since when.
    now: Option<(Status, Duration)>,
    times: VecDeque<Duration>,
}

impl Memory {
    pub fn new(data: Arc<Data>) -> Self {
        Self {
            data,
            unsaved: false,
            told: None,
            now: None,
            times: VecDeque::new(),
        }
    }

    /// After a look. Only a data directory that is there and has no such file says that none was ever seen.
    pub fn judge(&self, sign: Sign) -> Status {
        let held =
            sign != Sign::Vpn && (self.unsaved || self.data.has(Kept::VpnSeen) != Some(false));
        Status { sign, held }
    }

    /// Writes down that a VPN was seen, if it is not. To be called before the crawler hears that packets may leave: if Sift
    /// ends right after that, the next start has to know. A slow disk only makes the first packet later. Returns what there
    /// is to tell when it fails. Then the memory of this run has to do, and [`try_again`](Self::try_again) goes on.
    pub fn remember(&mut self, sign: Sign) -> Option<Event> {
        if self.unsaved || sign != Sign::Vpn || self.data.has(Kept::VpnSeen) == Some(true) {
            return None;
        }
        self.write().err().and_then(|e| match e {
            files::Error::Io(_, kind) => Some(Event::NotSaved(Kept::VpnSeen, kind)),
            _ => None,
        })
    }

    /// Writes what could not be written before. To be called after the crawler has heard, or a disk that fails would hold up
    /// every look. It was told once, so nothing is told here.
    pub fn try_again(&mut self) {
        if self.unsaved {
            let _ = self.write();
        }
    }

    fn write(&mut self) -> Result<(), files::Error> {
        let saved = self.data.save(Kept::VpnSeen, |_| Ok(()));
        // It can be there although something went wrong after that. Then it holds by itself, and can be taken away
        self.unsaved = saved.is_err() && self.data.has(Kept::VpnSeen) != Some(true);
        saved
    }

    /// What there is to tell about it; nothing if it was told, or if it is too much for now. To be asked after every look.
    /// `now` is running time.
    pub fn news(&mut self, status: Status, now: Duration) -> Vec<Event> {
        let since = match self.now {
            Some((before, since)) if before == status => since,
            _ => now,
        };
        self.now = Some((status, since));
        if self.told == Some(status) {
            return Vec::new();
        }
        let old = |at: &Duration| now.saturating_sub(*at) >= HOUR;
        while self.times.front().is_some_and(old) {
            self.times.pop_front();
        }
        let was_held = self.told.is_some_and(|told| told.held);
        let stops = status.held && !was_held;
        if self.times.len() >= TOLD && !stops && now.saturating_sub(since) < LASTS {
            return Vec::new();
        }
        self.times.push_back(now);
        let before = self.told.replace(status);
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
        "There was nothing to take away: vpn.seen is not there. If a Sift that runs has said that it cannot write \
         vpn.seen, it still holds: say this again once it can, or start it again."
    })
}

#[cfg(test)]
mod tests;
