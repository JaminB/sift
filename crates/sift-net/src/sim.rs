//! A network that exists only in memory (SPEC 15). No sockets, a clock that jumps to the next event, and everything
//! decided by one seed, so a run can be repeated exactly. Everything Sift sends into it is recorded.
//!
//! What the other side does is a [`World`]. This module carries bytes to it and back, late, or not at all.
//!
//! The seed does not reach everything. `tokio::select!` starts at a random branch unless it says `biased;` (a scan looks),
//! and the order of a `HashMap` differs in every run: what Sift sends must never follow from it.

pub mod dht;
mod pipe;
mod rng;

pub use pipe::SimStream;
pub use rng::Rng;

use crate::{
    gate::{Gate, Lost, State},
    transport::{MAX_DATAGRAM, MAX_SENT, Transport},
};
use pipe::Pipe;
use sift_wire::addr::Contact;
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    future::Future,
    io,
    net::SocketAddrV4,
    ops::RangeInclusive,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    sync::{Notify, watch},
    time::{Instant, sleep, sleep_until, timeout_at},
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
    /// The same, but the other side takes this long before it opens the connection.
    AcceptAfter(Duration, Serve),
}

/// Everything on the other side of the network. What arrives there comes in order: `at`, the time since the start of the
/// run, never goes back. Neither method may use the [`Sim`] that calls it, which is locked meanwhile.
pub trait World: Send + 'static {
    /// A datagram arrived at `to`.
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
    /// A simulated peer panicked: its test must fail, though the runtime keeps a task's panic to itself.
    failed: AtomicBool,
    inner: Mutex<Inner>,
}

/// A datagram on its way: when it arrives and its number, which keeps those that arrive together in order.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Moving {
    at: Instant,
    number: u64,
    /// The world's end of the way.
    other: SocketAddrV4,
    data: Vec<u8>,
    to_sift: bool,
    /// The losses when Sift sent it, or what it answers: after another one Sift's address may be a different one.
    losses: u64,
}

struct Inner {
    world: Box<dyn World>,
    link: Link,
    rng: Rng,
    sent: Vec<Sent>,
    moving: BinaryHeap<Reverse<Moving>>,
    streams: Vec<Weak<Pipe>>,
    /// How often the way out was lost. Nothing that began before a loss goes on after it.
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
            failed: AtomicBool::new(false),
            inner: Mutex::new(Inner {
                world: Box::new(world),
                link,
                rng: Rng::new(seed),
                sent: Vec::new(),
                moving: BinaryHeap::new(),
                streams: Vec::new(),
                losses: 0,
                count: 0,
                window: (0, 0),
            }),
        }))
    }

    /// Takes the way out away or gives it back. Taking it away breaks every open stream.
    pub fn set(&self, state: State) {
        let mut inner = self.inner();
        // With the lock held: whoever sees the loss finds nothing sent after it
        self.0.gate.set(state);
        if state == State::Lost {
            inner.losses += 1;
            let streams = std::mem::take(&mut inner.streams);
            // A stream takes its own lock first and this one second
            drop(inner);
            let streams = streams.iter().filter_map(Weak::upgrade);
            streams.for_each(|p| p.break_off(io::ErrorKind::NetworkDown));
        }
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Sent> {
        self.inner().sent.clone()
    }

    /// Everything sent since this was last called, for long runs.
    pub fn take_sent(&self) -> Vec<Sent> {
        std::mem::take(&mut self.inner().sent)
    }

    /// The time since the start of the run.
    pub fn now(&self) -> Duration {
        self.0.start.elapsed()
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        assert!(!self.0.failed.load(SeqCst), "a simulated peer panicked");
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

    /// Whether the way out is there and always was since `losses` was read.
    fn still(&self, losses: u64) -> Result<(), Lost> {
        (self.losses == losses).then_some(()).ok_or(Lost)
    }

    /// Moves every datagram that is due by now, in the order of arrival, until one is for Sift.
    fn settle(&mut self, start: Instant) -> Option<Moving> {
        let now = Instant::now();
        while self.moving.peek().is_some_and(|Reverse(m)| m.at <= now) {
            let Reverse(m) = self.moving.pop()?;
            if m.to_sift {
                if m.losses == self.losses {
                    return Some(m);
                }
                continue;
            }
            for reply in self.world.datagram(m.other, &m.data, m.at - start) {
                let back = self.latency();
                if self.lost() || reply.data.len() > MAX_DATAGRAM {
                    continue;
                }
                let number = self.next();
                self.moving.push(Reverse(Moving {
                    at: m.at + reply.after + back,
                    number,
                    other: reply.from,
                    data: reply.data,
                    to_sift: true,
                    losses: m.losses,
                }));
            }
        }
        None
    }
}

impl Transport for Sim {
    type Stream = SimStream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        assert!(packet.len() <= MAX_SENT, "Sift sends nothing this long");
        let mut inner = self.inner();
        self.0.gate.pass(|| {
            let other = to.addr();
            self.record(&mut inner, other, What::Datagram(packet.to_vec()));
            if !inner.carried(self.now()) || inner.lost() {
                return;
            }
            let there = inner.latency();
            let moving = Moving {
                at: Instant::now() + there,
                number: inner.next(),
                other,
                data: packet.to_vec(),
                to_sift: false,
                losses: inner.losses,
            };
            inner.moving.push(Reverse(moving));
        })?;
        drop(inner);
        self.0.arrived.notify_one();
        Ok(())
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        loop {
            let sooner = self.0.arrived.notified();
            let due = {
                let mut inner = self.inner();
                if let Some(m) = inner.settle(self.0.start) {
                    return (m.other, m.data);
                }
                inner.moving.peek().map(|Reverse(m)| m.at)
            };
            match due {
                // Whichever comes first; another look at what is moving decides
                Some(at) => drop(timeout_at(at, sooner).await),
                None => sooner.await,
            }
        }
    }

    async fn connect(&self, to: Contact) -> io::Result<SimStream> {
        let to = to.addr();
        let (id, losses, carried, there, back) = {
            let mut inner = self.inner();
            self.0.gate.pass(|| {
                let id = inner.next();
                self.record(&mut inner, to, What::Connect(id));
                let carried = inner.carried(self.now());
                let (there, back) = (inner.latency(), inner.latency());
                (id, inner.losses, carried, there, back)
            })?
        };
        if !carried {
            return Err(self.lost_since(losses).await.into());
        }
        sleep(there).await;
        let answer = {
            let mut inner = self.inner();
            inner.still(losses)?;
            self.arrive_first(&mut inner);
            inner.world.connection(to, self.now())
        };
        let (late, serve) = match answer {
            Answer::Silent => return Err(self.lost_since(losses).await.into()),
            Answer::Refused => (Duration::ZERO, None),
            Answer::Accept(serve) => (Duration::ZERO, Some(serve)),
            Answer::AcceptAfter(late, serve) => (late, Some(serve)),
        };
        sleep(late + back).await;
        // Held to the end: a loss comes before the stream is there, or finds it and breaks it
        let mut inner = self.inner();
        inner.still(losses)?;
        let Some(serve) = serve else {
            return Err(io::ErrorKind::ConnectionRefused.into());
        };
        let shared = Arc::downgrade(&self.0);
        let recorder = move |bytes: &[u8]| {
            // Without the simulator there is nobody left to look
            let Some(sim) = shared.upgrade().map(Sim) else {
                return Ok(());
            };
            let mut inner = sim.inner();
            inner.still(losses)?;
            sim.record(&mut inner, to, What::Bytes(id, bytes.to_vec()));
            Ok(())
        };
        let rng = Rng::new(inner.rng.number());
        let (near, far, pipes) = pipe::pair(there, back, Box::new(recorder), rng);
        inner.streams.retain(|p| p.strong_count() > 0);
        inner.streams.extend(pipes);
        drop(inner);
        let watch = Watch(Arc::downgrade(&self.0));
        tokio::spawn(async move {
            let _watch = watch;
            serve(far).await;
        });
        Ok(near)
    }

    fn state(&self) -> watch::Receiver<State> {
        self.0.gate.watch()
    }
}

impl Sim {
    /// Waits for the next loss after `losses` was read.
    async fn lost_since(&self, losses: u64) -> Lost {
        let mut state = self.state();
        while self.inner().still(losses).is_ok() {
            // Fails only without a sender, and `self` has it
            drop(state.changed().await);
        }
        Lost
    }

    /// Datagrams that reached the world before now go first. What comes back for Sift stays where it is.
    fn arrive_first(&self, inner: &mut Inner) {
        let mut back = Vec::new();
        while let Some(m) = inner.settle(self.0.start) {
            back.push(m);
        }
        inner.moving.extend(back.into_iter().map(Reverse));
    }
}

/// Notices when the task of a simulated peer panics.
struct Watch(Weak<Shared>);

impl Drop for Watch {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(shared) = self.0.upgrade()
        {
            shared.failed.store(true, SeqCst);
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let failed = self.failed.load(SeqCst) && !std::thread::panicking();
        assert!(!failed, "a simulated peer panicked");
    }
}

/// Waits until `at` after the start of the run.
pub async fn until(sim: &Sim, at: Duration) {
    sleep_until(sim.0.start + at).await;
}

#[cfg(test)]
mod tests;
