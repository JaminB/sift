//! A network that exists only in memory (SPEC 15). No sockets, a clock that jumps to the next event, and everything
//! decided by one seed, so a run can be repeated exactly. Everything Sift sends into it is recorded, and [`run`] fails when
//! anything of it is not in SPEC 6.2 ([`emission`]).
//!
//! What the other side does is a [`World`]. This module carries bytes to it and back, late, or not at all.
//!
//! The seed does not reach everything. `tokio::select!` starts at a random branch unless it says `biased;` (a scan looks),
//! and the order of a `HashMap` differs in every run: what Sift sends must never follow from it.

pub mod dht;
pub mod emission;
mod pipe;
mod rng;
pub mod web;

pub use pipe::SimStream;
pub use rng::Rng;

use crate::{
    gate::{Gate, Lost, State},
    https::{self, Failed, Host, Named},
    transport::{Inspect, MAX_DATAGRAM, MAX_SENT, Transport},
};
use emission::{Checker, Rule};
use pipe::{Pipe, Wrote};
use sift_wire::addr::{Contact, Filter};
use std::{
    cell::RefCell,
    cmp::Reverse,
    collections::BinaryHeap,
    future::Future,
    io,
    net::SocketAddrV4,
    ops::RangeInclusive,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, Weak,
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
    inspect: OnceLock<Inspect>,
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
    emission: Checker,
    /// Lost for good.
    stopped: bool,
    /// The run is over and what it sent was judged.
    over: bool,
    moving: BinaryHeap<Reverse<Moving>>,
    streams: Vec<Weak<Pipe>>,
    hosts: Vec<(String, SocketAddrV4)>,
    /// How often the way out was lost. Nothing that began before a loss goes on after it.
    losses: u64,
    /// Counts datagrams and connections, for a fixed order.
    count: u64,
    window: (u64, u32),
}

thread_local! {
    /// The simulators of the run on this thread. They are kept to its end, whoever drops or forgets them: a panic in a
    /// task that drops the last one would be lost.
    static RUNNING: RefCell<Option<Vec<Sim>>> = const { RefCell::new(None) };
}

/// Ends a run, also one that panicked.
struct Running;

impl Running {
    fn start() -> Self {
        let before = RUNNING.replace(Some(Vec::new()));
        assert!(before.is_none(), "one run at a time");
        Running
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let sims = RUNNING.take().unwrap_or_default();
        if !std::thread::panicking() {
            judge(&sims);
        }
    }
}

/// Fails the test when a simulated peer panicked, or Sift sent what it must not.
fn judge(sims: &[Sim]) {
    let mut ids = Vec::new();
    for sim in sims {
        let mut inner = sim.inner();
        inner.over = true;
        let result = inner.emission.finish();
        ids.extend(inner.emission.node_id());
        drop(inner);
        if let Err(broken) = result {
            panic!("{broken}");
        }
    }
    // Two simulators in one test are two runs of Sift
    let count = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert!(ids.len() == count, "Sift sent {}", Rule::NodeIdReused);
}

/// Runs a test on one thread with a clock that never waits: when nothing is left to do, it jumps to the next timer. Fails
/// if a simulator in it recorded anything that SPEC 6.2 does not list.
pub fn run<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build();
    run_on(rt.expect("a runtime"), test)
}

fn run_on<T>(rt: tokio::runtime::Runtime, test: impl Future<Output = T>) -> T {
    // Dropped last: what tasks send while they are dropped with the runtime is judged too
    let running = Running::start();
    let result = rt.block_on(test);
    drop(rt);
    drop(running);
    result
}

impl Sim {
    /// Ready at once. Only inside [`run`], which judges what was sent.
    pub fn new(seed: u64, link: Link, world: impl World) -> Self {
        let gate = Gate::default();
        gate.set(State::Ready);
        let sim = Self(Arc::new(Shared {
            start: Instant::now(),
            gate,
            arrived: Notify::new(),
            failed: AtomicBool::new(false),
            inspect: OnceLock::new(),
            inner: Mutex::new(Inner {
                world: Box::new(world),
                link,
                rng: Rng::new(seed),
                sent: Vec::new(),
                emission: Checker::new(),
                stopped: false,
                over: false,
                moving: BinaryHeap::new(),
                streams: Vec::new(),
                hosts: Vec::new(),
                losses: 0,
                count: 0,
                window: (0, 0),
            }),
        }));
        RUNNING.with_borrow_mut(|sims| {
            let sims = sims.as_mut().expect("a simulator belongs inside `run`");
            sims.push(sim.clone());
        });
        sim
    }

    /// Leaves rules of the emission check out, for a test that breaks them on purpose. A scan in `workspace.rs` lists every
    /// use: only tests of the simulator itself have a reason.
    pub fn waive(&self, rules: &[Rule]) {
        self.inner().emission.waive(rules);
    }

    /// For a run whose setting `lookups` is higher than its default of 8: 16 at most. The same scan lists every use.
    pub fn allow_lookups(&self, lookups: u8) {
        self.inner().emission.allow_lookups(lookups);
    }

    /// One more thing that may never be sent, such as a name the test gave this machine. 4 bytes or more.
    pub fn never_sends(&self, name: &[u8]) {
        self.inner().emission.never(name);
    }

    /// The program names a host, and this is where it is: whoever looks the name up here is told so, and Sift may fetch
    /// from it. Lookups themselves are no part of the simulator.
    pub fn host(&self, name: &str, at: SocketAddrV4) {
        let mut inner = self.inner();
        inner.emission.may_fetch(at, name);
        inner.hosts.push((name.to_owned(), at));
    }

    /// Takes the way out away or gives it back. Taking it away breaks every open stream. One that Sift stopped does not
    /// come back.
    pub fn set(&self, state: State) {
        self.change(self.inner(), state);
    }

    fn change(&self, mut inner: MutexGuard<'_, Inner>, state: State) {
        if inner.stopped && state == State::Ready {
            return;
        }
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
        assert!(!inner.over, "sent after the end of the run");
        let at = self.now();
        let sent = Sent { at, to, what };
        inner.emission.sent(&sent);
        inner.sent.push(sent);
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

    /// Moves every datagram that is due by now, in the order of arrival, until one is for Sift. That
    /// can be one from before a loss.
    fn settle(&mut self, start: Instant) -> Option<Moving> {
        let now = Instant::now();
        while self.moving.peek().is_some_and(|Reverse(m)| m.at <= now) {
            let Reverse(m) = self.moving.pop()?;
            if m.to_sift {
                return Some(m);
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
                    let inspect = self.0.inspect.get();
                    if inspect.is_some_and(|look| look(m.other, &m.data)) {
                        inner.stopped = true;
                        self.change(inner, State::Lost);
                        continue;
                    }
                    if inner.still(m.losses).is_err() {
                        continue;
                    }
                    inner.emission.heard(m.other, &m.data);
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
        let recorder = move |wrote: Wrote| {
            // Without the simulator there is nobody left to look
            let Some(sim) = shared.upgrade().map(Sim) else {
                return Ok(());
            };
            // No panic here: this may run while something is dropped
            let failed = || {
                let inner = sim.0.inner.lock();
                inner.into_iter().for_each(|mut i| i.emission.failed(id));
                Err(Lost)
            };
            let Wrote::Bytes(bytes) = wrote else {
                return failed();
            };
            let mut inner = sim.inner();
            if inner.still(losses).is_err() {
                drop(inner);
                return failed();
            }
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

    fn stop(&self) {
        let mut inner = self.inner();
        inner.stopped = true;
        self.change(inner, State::Lost);
    }

    fn inspect(&self, by: Inspect) {
        assert!(self.0.inspect.set(by).is_ok(), "there is one already");
    }
}

impl Named for Sim {
    async fn open(&self, host: &Host, filter: &Filter) -> Result<SimStream, Failed> {
        let name = host.name.text();
        let all = self.inner().hosts.clone();
        let mine = all
            .iter()
            .filter(|(n, at)| *n == name && at.port() == host.port);
        let found = mine.filter_map(|(_, at)| filter.allow(*at)).collect();
        https::first(self, Ok(found)).await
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

/// Waits until `at` after the start of the run. Fails at once if anything sent before was not allowed, so that a long run
/// does not go on for nothing.
pub async fn until(sim: &Sim, at: Duration) {
    let so_far = sim.inner().emission.so_far();
    so_far.unwrap_or_else(|broken| panic!("{broken}"));
    sleep_until(sim.0.start + at).await;
}

#[cfg(test)]
mod tests;
