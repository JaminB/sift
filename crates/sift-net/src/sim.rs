//! A network that exists only in memory (SPEC 15). No sockets, a clock that jumps to the next event, and everything
//! decided by one seed, so a run can be repeated exactly. Everything Sift sends into it is recorded.
//!
//! What the other side does is a [`World`]. This module carries bytes to it and back, late, or not at all.

mod pipe;
mod rng;

pub use pipe::SimStream;
pub use rng::Rng;

use crate::{
    gate::{Gate, Lost, State},
    transport::{MAX_DATAGRAM, Transport},
};
use pipe::Pipe;
use sift_wire::addr::Contact;
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    future::{Future, pending},
    io,
    net::SocketAddrV4,
    ops::RangeInclusive,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    time::{Instant, sleep, sleep_until},
};

/// A datagram for Sift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Where it says it comes from: need not be the address asked.
    pub from: SocketAddrV4,
    pub data: Vec<u8>,
    /// How long the sender thinks before it answers, on top of the way there and back.
    pub after: Duration,
}

/// What a peer does with the connection once it is open. Runs as a task of its own.
pub type Serve = Box<dyn FnOnce(SimStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

pub enum Answer {
    /// Nothing comes back, ever.
    Silent,
    Refused,
    Accept(Serve),
}

/// Everything on the other side of the network.
pub trait World: Send + 'static {
    /// A datagram arrived at `to`. `at` is the time since the start of the run.
    fn datagram(&mut self, to: SocketAddrV4, data: &[u8], at: Duration) -> Vec<Reply>;
    /// A connection attempt arrived at `to`.
    fn connection(&mut self, to: SocketAddrV4, at: Duration) -> Answer;
}

/// The way between Sift and the world.
#[derive(Debug, Clone)]
pub struct Link {
    /// One way.
    pub latency: RangeInclusive<Duration>,
    /// Of 1,000 datagrams, how many are lost, in each direction.
    pub lost_per_mille: u32,
    /// Datagrams and connection attempts per second that a router on the way carries; the rest is dropped without a word.
    pub per_second: Option<u32>,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            latency: Duration::from_millis(20)..=Duration::from_millis(150),
            lost_per_mille: 0,
            per_second: None,
        }
    }
}

/// Something Sift sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub at: Duration,
    pub to: SocketAddrV4,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    Datagram(Vec<u8>),
    /// A connection attempt, with a number that its bytes carry too.
    Connect(u64),
    Bytes(u64, Vec<u8>),
}

/// The simulated way out. Clones share everything.
#[derive(Clone)]
pub struct Sim(Arc<Shared>);

struct Shared {
    start: Instant,
    gate: Gate,
    arrived: Notify,
    inner: Mutex<Inner>,
}

/// When a datagram arrives, its number, who it is from, and its bytes.
type Arriving = (Instant, u64, SocketAddrV4, Vec<u8>);

struct Inner {
    world: Box<dyn World>,
    link: Link,
    rng: Rng,
    sent: Vec<Sent>,
    /// On their way to Sift: earliest first, and in the order sent when two arrive together.
    inbox: BinaryHeap<Reverse<Arriving>>,
    streams: Vec<Weak<Pipe>>,
    /// How often the way out was lost: a connection opens only when that did not happen meanwhile.
    losses: u64,
    /// Counts datagrams and connections, for a fixed order.
    count: u64,
    window: (u64, u32),
}

/// Runs a test on one thread with a clock that never waits: when nothing is left to do, it jumps to the next timer.
pub fn run<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build();
    rt.expect("a runtime").block_on(test)
}

impl Sim {
    /// Ready at once. Call it inside [`run`].
    pub fn new(seed: u64, link: Link, world: impl World) -> Self {
        let gate = Gate::default();
        gate.set(State::Ready);
        Self(Arc::new(Shared {
            start: Instant::now(),
            gate,
            arrived: Notify::new(),
            inner: Mutex::new(Inner {
                world: Box::new(world),
                link,
                rng: Rng::new(seed),
                sent: Vec::new(),
                inbox: BinaryHeap::new(),
                streams: Vec::new(),
                losses: 0,
                count: 0,
                window: (0, 0),
            }),
        }))
    }

    /// Takes the way out away or gives it back. Taking it away breaks every open stream.
    pub fn set(&self, state: State) {
        self.0.gate.set(state);
        if state == State::Lost {
            let mut inner = self.inner();
            inner.losses += 1;
            let streams = std::mem::take(&mut inner.streams);
            drop(inner);
            streams
                .iter()
                .filter_map(Weak::upgrade)
                .for_each(|p| p.break_off());
        }
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Sent> {
        self.inner().sent.clone()
    }

    /// The time since the start of the run.
    pub fn now(&self) -> Duration {
        self.0.start.elapsed()
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.inner.lock().expect("no panic while it was held")
    }

    fn record(&self, inner: &mut Inner, to: SocketAddrV4, what: What) {
        inner.sent.push(Sent {
            at: self.now(),
            to,
            what,
        });
    }
}

impl Inner {
    fn latency(&mut self) -> Duration {
        let (min, max) = (*self.link.latency.start(), *self.link.latency.end());
        let spread = max.saturating_sub(min).as_micros() as u64;
        min + Duration::from_micros(self.rng.below(spread + 1))
    }

    fn lost(&mut self) -> bool {
        self.rng.below(1000) < u64::from(self.link.lost_per_mille)
    }

    /// Whether the router on the way still carries this one.
    fn carried(&mut self, now: Duration) -> bool {
        if self.window.0 != now.as_secs() {
            self.window = (now.as_secs(), 0);
        }
        self.window.1 += 1;
        self.link.per_second.is_none_or(|max| self.window.1 <= max)
    }

    fn next(&mut self) -> u64 {
        self.count += 1;
        self.count
    }
}

impl Transport for Sim {
    type Stream = SimStream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        let mut inner = self.inner();
        self.0.gate.check()?;
        let to = to.addr();
        self.record(&mut inner, to, What::Datagram(packet.to_vec()));
        if !inner.carried(self.now()) || inner.lost() {
            return Ok(());
        }
        let there = inner.latency();
        for reply in inner.world.datagram(to, packet, self.now() + there) {
            let back = inner.latency();
            if inner.lost() || reply.data.len() > MAX_DATAGRAM {
                continue;
            }
            let at = Instant::now() + there + reply.after + back;
            let n = inner.next();
            inner.inbox.push(Reverse((at, n, reply.from, reply.data)));
        }
        drop(inner);
        self.0.arrived.notify_one();
        Ok(())
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        loop {
            let due = {
                let mut inner = self.inner();
                let due = inner.inbox.peek().map(|Reverse((at, ..))| *at);
                if due.is_some_and(|at| at <= Instant::now())
                    && let Some(Reverse((_, _, from, data))) = inner.inbox.pop()
                {
                    // What arrives while the way out is lost is lost too
                    if self.0.gate.check().is_ok() {
                        return (from, data);
                    }
                    continue;
                }
                due
            };
            let sooner = self.0.arrived.notified();
            match due {
                // Whichever comes first; a later look at the inbox decides
                Some(at) => drop(tokio::time::timeout_at(at, sooner).await),
                None => sooner.await,
            }
        }
    }

    async fn connect(&self, to: Contact) -> io::Result<SimStream> {
        let to = to.addr();
        let (id, losses, carried, there, back) = {
            let mut inner = self.inner();
            self.0.gate.check()?;
            let id = inner.next();
            self.record(&mut inner, to, What::Connect(id));
            let carried = inner.carried(self.now());
            (id, inner.losses, carried, inner.latency(), inner.latency())
        };
        if !carried {
            return self.nothing().await;
        }
        sleep(there).await;
        self.still(losses)?;
        let answer = self.inner().world.connection(to, self.now());
        let serve = match answer {
            Answer::Silent => return self.nothing().await,
            Answer::Refused => {
                sleep(back).await;
                self.still(losses)?;
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            Answer::Accept(serve) => serve,
        };
        sleep(back).await;
        self.still(losses)?;
        let mut inner = self.inner();
        let sim = Arc::downgrade(&self.0);
        let recorder = move |bytes: &[u8]| {
            if let Some(sim) = sim.upgrade().map(Sim) {
                let what = What::Bytes(id, bytes.to_vec());
                sim.record(&mut sim.inner(), to, what);
            }
        };
        let (near, far, pipes) = pipe::pair(there, back, Box::new(recorder));
        inner.streams.retain(|p| p.strong_count() > 0);
        inner.streams.extend(pipes);
        drop(inner);
        tokio::spawn(serve(far));
        Ok(near)
    }

    fn state(&self) -> watch::Receiver<State> {
        self.0.gate.watch()
    }
}

impl Sim {
    /// Whether the way out has been there all the time.
    fn still(&self, losses: u64) -> Result<(), Lost> {
        self.0.gate.check()?;
        let same = self.inner().losses == losses;
        same.then_some(()).ok_or(Lost)
    }

    /// No answer comes, unless the way out goes.
    async fn nothing(&self) -> io::Result<SimStream> {
        let mut state = self.state();
        let lost = state.wait_for(|s| *s == State::Lost).await.is_ok();
        if lost {
            return Err(Lost.into());
        }
        pending().await
    }
}

/// Waits until `at` after the start of the run.
pub async fn until(sim: &Sim, at: Duration) {
    sleep_until(sim.0.start + at).await;
}

#[cfg(test)]
mod tests;
