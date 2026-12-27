//! The second guard of SPEC 6.4: a node that says it sees Sift at an address of `egress.forbid` ends all sending.
//!
//! It costs no packet, and it comes late: the node has seen the address by then. Only the answer to an open question is
//! believed, and only the first. Else a stranger who knows where Sift is could send one guess after another at the owner's
//! address, and Sift falling silent would confirm the right one. A node that was asked still has one guess for each
//! question.

use crate::{
    gate::{Lost, State},
    transport::{Inspect, Transport},
};
use sift_wire::{
    addr::Contact,
    egress::Prefix4,
    krpc::{self, Tx},
};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

/// How long an answer is believed. Sift itself waits 2 s (SPEC 13), and one that is late has seen the address too.
pub(crate) const KEPT: Duration = Duration::from_secs(3);
/// Questions kept, answered ones included. The largest budget asks 1,200 in [`KEPT`].
const MAX_OPEN: usize = 4096;

type Key = (SocketAddrV4, Tx);

/// Stands for a node that was asked by its name, whose address only its answer says. So whoever has the id that was sent
/// is believed.
const UNKNOWN: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);

/// The questions whose answer is still believed.
#[derive(Default)]
struct Questions {
    open: BTreeMap<Key, Instant>,
    /// In the order they were asked, with those that were answered.
    asked: VecDeque<(Instant, Key)>,
}

impl Questions {
    /// False if there is no room: then it must not be asked, since its answer would go unseen.
    fn add(&mut self, key: Key, now: Instant) -> bool {
        while let Some(&(at, old)) = self.asked.front()
            && now.saturating_duration_since(at) >= KEPT
        {
            self.asked.pop_front();
            // Not when the same was asked again since
            if self.open.get(&old) == Some(&at) {
                self.open.remove(&old);
            }
        }
        if self.asked.len() >= MAX_OPEN {
            return false;
        }
        self.asked.push_back((now, key));
        self.open.insert(key, now);
        true
    }

    /// Whether this answers an open question, which it then closes.
    fn take(&mut self, key: Key, now: Instant) -> bool {
        let asked = self.open.remove(&key);
        asked.is_some_and(|at| now.saturating_duration_since(at) < KEPT)
    }
}

struct Guard {
    forbid: Vec<Prefix4>,
    questions: Mutex<Questions>,
    hit: watch::Sender<bool>,
}

impl Guard {
    fn questions(&self) -> MutexGuard<'_, Questions> {
        self.questions.lock().expect("no panic while it was held")
    }

    /// Whether this datagram ends all sending.
    fn forbids(&self, from: SocketAddrV4, packet: &[u8]) -> bool {
        let Some((tx, seen)) = krpc::answered(packet) else {
            return false;
        };
        let now = Instant::now();
        let mut questions = self.questions();
        let asked = questions.take((from, tx), now) || questions.take((UNKNOWN, tx), now);
        drop(questions);
        let hit = asked && seen.is_some_and(|seen| self.forbid.iter().any(|p| p.contains(seen.0)));
        if hit {
            self.hit.send_replace(true);
        }
        hit
    }
}

/// A way out behind the guard, which is shown each datagram before anybody else, also those the way out throws away.
pub struct Guarded<T> {
    way: T,
    guard: Arc<Guard>,
    unsent: AtomicU64,
}

impl<T: Transport> Guarded<T> {
    pub fn new(way: T, forbid: Vec<Prefix4>) -> Self {
        let guard = Arc::new(Guard {
            forbid,
            questions: Mutex::default(),
            hit: watch::Sender::new(false),
        });
        if !guard.forbid.is_empty() {
            let guard = guard.clone();
            way.inspect(Box::new(move |from, packet| guard.forbids(from, packet)));
        }
        Self {
            way,
            guard,
            unsent: AtomicU64::new(0),
        }
    }

    pub fn way(&self) -> &T {
        &self.way
    }

    /// Whether the guard ended all sending. It can say so when the way out was lost already, and the state then stays as it
    /// was: whoever waits for news has to wait for both.
    pub fn hit(&self) -> watch::Receiver<bool> {
        self.guard.hit.subscribe()
    }

    /// Questions that were not sent because too many were open.
    pub fn unsent(&self) -> u64 {
        self.unsent.load(SeqCst)
    }

    /// Notes the question in `packet` and hands it over with `send`. `to` is none for a node asked by its name.
    pub(crate) fn ask(
        &self,
        to: Option<Contact>,
        packet: &[u8],
        send: impl FnOnce(&T) -> Result<(), Lost>,
    ) -> Result<(), Lost> {
        let guard = &self.guard;
        if guard.forbid.is_empty() {
            return send(&self.way);
        }
        let tx = krpc::asked(packet).expect("Sift sends only questions");
        let key = (to.map_or(UNKNOWN, Contact::addr), tx);
        // Before it leaves, since the answer can be quick
        if !guard.questions().add(key, Instant::now()) {
            self.unsent.fetch_add(1, SeqCst);
            let ready = *self.way.state().borrow() == State::Ready;
            return ready.then_some(()).ok_or(Lost);
        }
        let sent = send(&self.way);
        if sent.is_err() {
            guard.questions().take(key, Instant::now());
        }
        sent
    }
}

impl<T: Transport> Transport for Guarded<T> {
    type Stream = T::Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.ask(Some(to), packet, |way| way.send(to, packet))
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        self.way.recv().await
    }

    async fn connect(&self, to: Contact) -> io::Result<T::Stream> {
        self.way.connect(to).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.way.state()
    }

    fn stop(&self) {
        self.way.stop();
    }

    fn inspect(&self, by: Inspect) {
        self.way.inspect(by);
    }
}

#[cfg(test)]
mod tests;
