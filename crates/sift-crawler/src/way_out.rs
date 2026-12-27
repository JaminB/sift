//! The way out that the owner chose, and what the keeper hears of it (SPEC 6.4).

use crate::{
    fetch,
    pipe::{NotSent, Outbox},
};
use sift_core::pipe::{Event, Fetched, ProxyWay, Settings, Unchecked, Wanted};
use sift_net::{
    direct::{Direct, Leave},
    gate::State,
    guard::Guarded,
    https::Tls,
    socks::{Socks, Trouble},
    transport::Transport,
};
use sift_wire::{addr::Filter, http::Day};
use std::{
    future::{Future, poll_fn},
    io,
    net::Ipv4Addr,
    pin::pin,
    time::SystemTime,
};
use tokio::sync::watch;

/// The one that was chosen.
pub enum Way {
    Direct(Guarded<Direct>),
    Socks(Guarded<Socks>),
}

/// Opens it. Through `direct` nothing is sent yet; a proxy is asked for its relay. None if the settings name none: then no
/// socket is opened and nothing can be sent. The login is taken out of the settings. `leave` is for `direct`, which sends only
/// while the keeper says that it may.
pub async fn open(settings: &mut Settings, leave: Leave) -> io::Result<Option<Way>> {
    let forbid = settings.forbid.clone();
    if let Some(ProxyWay { at, login }) = settings.proxy.take() {
        let socks = Socks::open(at, login).await?;
        return Ok(Some(Way::Socks(Guarded::new(socks, forbid))));
    }
    let Some(understood) = settings.direct else {
        return Ok(None);
    };
    let direct = Direct::open(understood, settings.dns, leave).await?;
    Ok(Some(Way::Direct(Guarded::new(direct, forbid))))
}

impl Way {
    /// See [`report`].
    pub async fn report(&self, out: &Outbox) -> Result<(), NotSent> {
        match self {
            Way::Direct(way) => {
                let (_nobody, nothing) = watch::channel(None);
                report(way, nothing, out).await
            }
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
        let tls = Tls::new(now);
        match self {
            Way::Direct(way) => {
                let filter = without_own(&way.way().own());
                fetch::get(way, &tls, what, newer_than, &filter).await
            }
            // The proxy looks the names up, and no address comes back
            Way::Socks(way) => fetch::get(way, &tls, what, newer_than, &Filter::new(vec![])).await,
        }
    }
}

/// The filter of SPEC 12 with the address that packets leave from.
fn without_own(own: &watch::Receiver<Option<Ipv4Addr>>) -> Filter {
    Filter::new(own.borrow().into_iter().collect())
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
