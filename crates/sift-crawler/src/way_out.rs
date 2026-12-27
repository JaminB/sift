//! The way out that the owner chose, and what the keeper hears of it (SPEC 6.4).

use crate::pipe::{NotSent, Outbox};
use sift_core::pipe::{Event, Settings};
use sift_net::{direct::Direct, gate::State, guard::Guarded, transport::Transport};
use std::{
    future::{Future, poll_fn},
    io,
    pin::pin,
    task::Poll,
};

/// Opens it, and sends nothing. None if the settings name none: then no socket is opened and nothing can be sent.
pub async fn open(settings: &Settings) -> io::Result<Option<Guarded<Direct>>> {
    let Some(understood) = settings.direct else {
        return Ok(None);
    };
    let direct = Direct::open(understood, settings.dns).await?;
    Ok(Some(Guarded::new(direct, settings.forbid.clone())))
}

/// Tells the keeper how it stands with the way out and each time that changes. Returns when the guard has stopped it for
/// good, or the keeper is gone.
pub async fn report<T: Transport>(way: &Guarded<T>, out: &Outbox) -> Result<(), NotSent> {
    let mut state = way.state();
    let mut hit = way.hit();
    let mut said = None;
    loop {
        let now = *state.borrow_and_update();
        if *hit.borrow_and_update() {
            return out.event(Event::AddressForbidden).await;
        }
        if said == Some(now) && now == State::Ready {
            // It was lost in between, too briefly to be seen
            out.event(Event::WayOutLost).await?;
        }
        if said != Some(now) || now == State::Ready {
            out.event(match now {
                State::Ready => Event::WayOutReady,
                State::Lost => Event::WayOutLost,
            })
            .await?;
        }
        said = Some(now);
        // Whichever comes first: the guard can speak up during a loss too
        let (mut other, mut stopped) = (pin!(state.changed()), pin!(hit.changed()));
        let news = poll_fn(|cx| match stopped.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            _ => other.as_mut().poll(cx),
        });
        if news.await.is_err() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;
