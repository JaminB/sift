//! The way out that the owner chose, and what the keeper hears of it (SPEC 6.4).

use crate::{
    fetch,
    pipe::{NotSent, Outbox},
};
use sift_core::pipe::{Event, Fetched, ProxyWay, Settings, Unchecked, Wanted};
use sift_net::{
    direct::{Direct, Leave},
    gate::{Lost, State},
    guard::Guarded,
    https::{Named, Tls},
    socks::{Socks, Trouble},
    transport::Transport,
    wireguard::Wireguard,
};
use sift_wire::{
    addr::{Contact, Filter},
    dns::Name,
    http::Day,
    socks::Login,
    tunnel,
};
use std::{
    future::{Future, poll_fn},
    io,
    net::Ipv4Addr,
    pin::pin,
    sync::Arc,
    time::SystemTime,
};
use tokio::sync::watch;

/// The one that was chosen.
pub enum Way {
    Wireguard(Arc<Guarded<Wireguard>>),
    Direct(Arc<Guarded<Direct>>),
    Socks(Arc<Guarded<Socks>>),
}

/// What the crawl needs to know of a way out beside [`Transport`].
pub trait Road: Transport {
    /// Where nothing may be sent beside what the filter of addresses refuses anyway: where Sift itself is, or the owner's
    /// proxy. Whoever names nodes and peers could name these. It can change, but only in a loss.
    fn own(&self) -> Option<Ipv4Addr>;

    /// Whether the other end looks names up, and no address comes back (SPEC 6.5).
    fn far(&self) -> bool {
        false
    }

    /// Looks up a name of the bootstrap list. Nothing when that did not go well. Not for a way out that is [`far`](Self::far).
    fn resolve(
        &self,
        name: &Name,
        port: u16,
        filter: &Filter,
    ) -> impl Future<Output = Vec<Contact>> + Send;

    /// Asks a node by its name, when the way out is [`far`](Self::far).
    fn send_named(&self, _: &Name, _: u16, _: &[u8]) -> Result<(), Lost> {
        Err(Lost)
    }
}

impl Road for Guarded<Wireguard> {
    fn own(&self) -> Option<Ipv4Addr> {
        Some(self.way().address())
    }

    async fn resolve(&self, name: &Name, port: u16, filter: &Filter) -> Vec<Contact> {
        let found = self.way().resolve(name, port, filter).await;
        found.unwrap_or_default()
    }
}

impl Road for Guarded<Direct> {
    fn own(&self) -> Option<Ipv4Addr> {
        *self.way().own().borrow()
    }

    async fn resolve(&self, name: &Name, port: u16, filter: &Filter) -> Vec<Contact> {
        let found = self.way().resolve(name, port, filter).await;
        found.unwrap_or_default()
    }
}

impl Road for Guarded<Socks> {
    fn own(&self) -> Option<Ipv4Addr> {
        Some(*self.way().proxy().addr().ip())
    }

    fn far(&self) -> bool {
        true
    }

    async fn resolve(&self, _: &Name, _: u16, _: &Filter) -> Vec<Contact> {
        vec![]
    }

    fn send_named(&self, name: &Name, port: u16, packet: &[u8]) -> Result<(), Lost> {
        self.send_name(name, port, packet)
    }
}

/// The filter of SPEC 12 with what this way out must not reach either.
pub fn filter(own: Option<Ipv4Addr>) -> Filter {
    Filter::new(own.into_iter().collect())
}

/// Opens it. Through `direct` nothing is sent yet; a proxy is asked for its relay, and a tunnel begins its handshake. None if
/// the settings name none: then no socket is opened and nothing can be sent. `leave` is for `direct`, which sends only while the
/// keeper says that it may.
///
/// An error can pass: a tunnel cannot be opened on a machine without a network. The settings stay whole for another try.
///
/// `seal` is [`no_more_sockets`](sift_sys::sandbox::no_more_sockets). With a tunnel it comes right after the only socket that
/// there will be, and if it fails, that one is closed again: nothing goes out beside the tunnel (SPEC 6.4).
pub async fn open(
    settings: &Settings,
    leave: Leave,
    seal: impl FnOnce() -> io::Result<()>,
) -> io::Result<Option<Way>> {
    let forbid = settings.forbid.clone();
    if let Some(config) = &settings.tunnel {
        let (config, _) = tunnel::parse(config).map_err(|_| io::ErrorKind::InvalidData)?;
        let tunnel = Wireguard::open(config).await?;
        seal()?;
        let way = Arc::new(Guarded::new(tunnel, forbid));
        return Ok(Some(Way::Wireguard(way)));
    }
    if let Some(ProxyWay { at, login }) = &settings.proxy {
        let login = login.as_ref().map(Login::message);
        let socks = Socks::open(*at, login.and_then(Login::from_message)).await?;
        return Ok(Some(Way::Socks(Arc::new(Guarded::new(socks, forbid)))));
    }
    let Some(understood) = settings.direct else {
        return Ok(None);
    };
    let direct = Direct::open(understood, settings.dns, leave).await?;
    Ok(Some(Way::Direct(Arc::new(Guarded::new(direct, forbid)))))
}

impl Way {
    /// See [`report`].
    pub async fn report(&self, out: &Outbox) -> Result<(), NotSent> {
        let (_nobody, nothing) = watch::channel(None);
        match self {
            Way::Wireguard(way) => report(way, nothing, out).await,
            Way::Direct(way) => report(way, nothing, out).await,
            Way::Socks(way) => report(way, way.way().trouble(), out).await,
        }
    }

    /// Gets a file by HTTPS. Its certificate has to hold at the time `now`.
    pub async fn fetch(
        &self,
        what: Wanted,
        newer_than: Option<Day>,
        now: SystemTime,
    ) -> Result<Unchecked, Fetched> {
        match self {
            Way::Wireguard(way) => get(way, what, newer_than, now).await,
            Way::Direct(way) => get(way, what, newer_than, now).await,
            Way::Socks(way) => get(way, what, newer_than, now).await,
        }
    }
}

async fn get<T: Road + Named>(
    way: &Arc<T>,
    what: Wanted,
    newer_than: Option<Day>,
    now: SystemTime,
) -> Result<Unchecked, Fetched> {
    let (tls, filter) = (Tls::new(now), filter(way.own()));
    fetch::get(&**way, &tls, what, newer_than, &filter).await
}

fn why(trouble: Trouble) -> Event {
    match trouble {
        Trouble::Unreachable => Event::ProxyUnreachable,
        Trouble::Silent => Event::ProxySilent,
        Trouble::Closed => Event::ProxyClosed,
        Trouble::Login => Event::ProxyLogin,
        Trouble::NoDatagrams => Event::ProxyNoDatagrams,
        Trouble::Refused => Event::ProxyRefused,
        Trouble::Relay => Event::ProxyRelay,
        Trouble::Nonsense => Event::ProxyNonsense,
    }
}

/// Tells the keeper how it stands with the way out and each time that changes, and what is wrong with a proxy, once for each
/// reason in one loss. Returns when the guard has stopped it for good, or the keeper is gone.
pub async fn report<T: Transport>(
    way: &Guarded<T>,
    mut trouble: watch::Receiver<Option<Trouble>>,
    out: &Outbox,
) -> Result<(), NotSent> {
    let mut state = way.state();
    let mut hit = way.hit();
    let mut said = None;
    let mut told = Vec::new();
    // Whether the state changed, also when it is the same again
    let mut news = true;
    loop {
        let now = {
            let state = state.borrow_and_update();
            news |= state.has_changed();
            *state
        };
        if *hit.borrow_and_update() {
            return out.event(Event::AddressForbidden).await;
        }
        if said == Some(now) && now == State::Ready && news {
            // It was lost in between, too briefly to be seen
            out.event(Event::WayOutLost).await?;
        }
        if said != Some(now) || now == State::Ready && news {
            out.event(match now {
                State::Ready => Event::WayOutReady,
                State::Lost => Event::WayOutLost,
            })
            .await?;
        }
        said = Some(now);
        let wrong = *trouble.borrow_and_update();
        if now == State::Ready || news {
            // Also when it was there too briefly to be seen
            told.clear();
        }
        if let (State::Lost, Some(wrong)) = (now, wrong)
            && !told.contains(&wrong)
        {
            told.push(wrong);
            out.event(why(wrong)).await?;
        }
        // Whichever comes first: the guard can speak up during a loss too
        let (mut other, mut stopped) = (pin!(state.changed()), pin!(hit.changed()));
        let mut wrong = pin!(trouble.changed());
        let changed = poll_fn(|cx| {
            for changed in [stopped.as_mut().poll(cx), wrong.as_mut().poll(cx)] {
                if changed.is_ready() {
                    return changed.map_ok(|()| false);
                }
            }
            other.as_mut().poll(cx).map_ok(|()| true)
        });
        match changed.await {
            Ok(state) => news = state,
            Err(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
