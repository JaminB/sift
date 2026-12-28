//! Stages D and E (SPEC 8.2): which peer of a torrent is tried next, and the workers that fetch its info dict.
//!
//! ```text
//! loop {                                       one worker, one torrent, one call of `best`
//!     let worker = crew.idle().await?;
//!     match peers.best(now) {
//!         Some(torrent) => worker.fetch(torrent, |c| queries.knows(c)),
//!         None => …                            keep the worker until something is heard
//!     }
//! }
//! ```
//!
//! What was fetched comes out of the queue that [`Crew::new`] gives: a dict whose hash is right, and nothing else is known of
//! it. **The filter comes next** (SPEC 4.1): [`Fetched`] shows nothing, nothing here looks at the dict or writes of it, and
//! its memory is wiped when it is dropped.
//!
//! **One place, one connection.** There are as many places as the budget has connections. A worker has one, and a second peer
//! for the same torrent (H5) needs one more that nobody else wants, so it never takes one from another torrent.
//!
//! **What a failure says.** A torrent has failed when a peer that was named had its chance and gave nothing, and none was left
//! out. When one could not be tried now, since others were tried at its address a moment ago, or nobody at all answered
//! while it was silent, or Sift had no room, then the torrent is given up without a word against it (SPEC 8.4). Otherwise
//! whoever names a good peer for a hundred made-up torrents would bar the ones it has.

use crate::{
    budget::{Budgets, Held, Metadata, NoRoom, lock},
    courtesy::net,
    dial::{self, Dials, No, Open, Slot},
    past::End,
    peers::{Claim, Torrent},
    repute::{Last, Repute, turn},
    usual::{MOST, Usual},
};
use sift_net::{gate::State, transport::Transport};
use sift_wire::{
    addr::Contact,
    id::InfoHash,
    peer::{Fault, Fetch, PeerId, Phase, Step, Verified},
    wiped::Wiped,
};
use std::{
    fmt,
    future::{Future, pending, poll_fn},
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};

/// Verified dicts that wait for the filter. When there are so many the workers wait too.
const VERIFIED: usize = 256;

// SPEC 13. The wait for the connection itself is that of `usual`
/// Both handshakes of the peer.
const HANDSHAKES: Duration = Duration::from_secs(5);
/// Without a whole new piece.
const STALL: Duration = Duration::from_secs(3);
/// All of it, from the first packet on.
const WHOLE: Duration = Duration::from_secs(15);

/// How long a torrent waits when all of its peers that are left have to be let alone for a moment. An address is free 1 s
/// after its last connection.
const PATIENCE: Duration = Duration::from_secs(5);
/// How often a worker asks again, for room or for an address that is in use.
const AGAIN: Duration = Duration::from_millis(250);
/// For dicts that wait at the end of a run. The connections are closed at once.
const CLOSING: Duration = Duration::from_secs(2);
const READ: usize = 16 << 10;

/// Why a connection brought no dict. For counting only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Refused,
    /// Not connected in time.
    Silent,
    /// The same, or an error of this machine's own, while nobody else answered either. It counts against nobody.
    NoWord,
    /// Closed or reset by the peer.
    HungUp,
    /// The handshakes took too long.
    Slow,
    /// No new piece in time, or not all of them.
    Stalled,
    /// No BitTorrent, or an encrypted connection only (H7).
    Foreign,
    OtherHash,
    NoExtensions,
    NoMetadata,
    /// The size it claims is over the limit (H6).
    TooLarge,
    Rejected,
    WrongHash,
    /// Any other nonsense.
    Broken,
    /// Sift had no memory for it.
    NoRoom,
}

const CAUSES: usize = Cause::NoRoom as usize + 1;

impl From<Fault> for Cause {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::NotBitTorrent => Cause::Foreign,
            Fault::OtherHash => Cause::OtherHash,
            Fault::NoExtensions => Cause::NoExtensions,
            Fault::NoMetadata | Fault::BadSize => Cause::NoMetadata,
            Fault::TooLarge => Cause::TooLarge,
            Fault::Rejected => Cause::Rejected,
            Fault::WrongHash => Cause::WrongHash,
            Fault::Malformed
            | Fault::TooLong
            | Fault::TooMuch
            | Fault::WrongPiece
            | Fault::Over => Cause::Broken,
        }
    }
}

/// What happened so far. Numbers only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// Torrents that a worker took, those that failed, those of them of which no peer even connected, and those given up.
    pub torrents: u64,
    pub failed: u64,
    pub unconnected: u64,
    pub given_up: u64,
    /// Connections begun, those of them for a second peer (H5), those that came about, and those that brought a dict.
    pub dials: u64,
    pub seconds: u64,
    pub connected: u64,
    pub dicts: u64,
    /// Bytes read on connections that brought a dict, and on others.
    pub useful: u64,
    pub wasted: u64,
    causes: [u64; CAUSES],
}

impl Tally {
    /// Connections that ended so.
    pub fn ended(&self, cause: Cause) -> u64 {
        self.causes[cause as usize]
    }
}

/// An info dict whose hash is right, on its way to the filter.
pub struct Fetched {
    pub dict: Verified,
    /// How many addresses were named for it, and how many sampled it: see [`Torrent`].
    pub seen: u16,
    pub sampled: u8,
    /// Say what came of it: `Kept`, or `Refused` with both marks. Dropped, it counts as a failed round.
    pub claim: Claim,
    /// Its share of the memory for dicts. Keep it until the dict is parsed and gone (SPEC 8.4).
    pub room: Held,
}

impl fmt::Debug for Fetched {
    /// Without anything: the filter has not seen it (SPEC 4.1).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fetched")
    }
}

/// The hypotheses of SPEC 8.3, all of them on. Only their measurement turns one off. H6 has none: the size limit is a
/// setting.
#[derive(Debug, Clone, Copy)]
struct Tries {
    /// H3: whoever gave something goes first.
    repute: bool,
    /// H5: a second peer when the first takes longer than usual.
    second: bool,
    /// The same, but at once.
    at_once: bool,
    /// H9: who is a DHT node too goes before others.
    node: bool,
    /// H12: the wait for a connection follows what is usual.
    wait: bool,
}

const ALL: Tries = Tries {
    repute: true,
    second: true,
    at_once: false,
    node: true,
    wait: true,
};

/// All workers. Clones are the same crew.
pub struct Crew<T>(Arc<Shared<T>>);

impl<T> Clone for Crew<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

struct Shared<T> {
    way: Arc<T>,
    start: Instant,
    /// A place for each connection of the budget.
    places: Arc<Semaphore>,
    count: u32,
    /// The largest dict that is asked for.
    most: u32,
    metadata: Metadata,
    out: mpsc::Sender<Fetched>,
    stop: watch::Sender<bool>,
    inner: Mutex<Inner>,
    tries: Tries,
}

struct Inner {
    dials: Dials,
    repute: Repute,
    usual: Usual,
    tally: Tally,
    /// When anybody last answered anything.
    alive: Option<Duration>,
    random: Box<dyn FnMut() -> [u8; 20] + Send>,
}

/// A worker with nothing to do, and the right to one torrent.
#[must_use = "it is for one torrent"]
pub struct Worker<T> {
    crew: Arc<Shared<T>>,
    place: OwnedSemaphorePermit,
}

impl<T: Transport> Crew<T> {
    /// `random` is the system's generator: 20 bytes, new for every connection (SPEC 6.6).
    pub fn new(
        way: Arc<T>,
        budgets: &Budgets,
        random: impl FnMut() -> [u8; 20] + Send + 'static,
    ) -> (Self, mpsc::Receiver<Fetched>) {
        Self::with(way, budgets, random, ALL)
    }

    fn with(
        way: Arc<T>,
        budgets: &Budgets,
        random: impl FnMut() -> [u8; 20] + Send + 'static,
        tries: Tries,
    ) -> (Self, mpsc::Receiver<Fetched>) {
        let (out, fetched) = mpsc::channel(VERIFIED);
        let count = budgets.connections();
        let crew = Self(Arc::new(Shared {
            way,
            start: Instant::now(),
            places: Arc::new(Semaphore::new(count as usize)),
            count,
            most: budgets.info_dict_bytes().try_into().unwrap_or(u32::MAX),
            metadata: Metadata::new(budgets),
            out,
            stop: watch::Sender::new(false),
            inner: Mutex::new(Inner {
                dials: Dials::new(budgets),
                repute: Repute::default(),
                usual: Usual::default(),
                tally: Tally::default(),
                alive: None,
                random: Box::new(random),
            }),
            tries,
        }));
        (crew, fetched)
    }

    /// Waits for a worker that has nothing to do and for the way out to be there. None once the crew was stopped. May be
    /// dropped at any time.
    pub async fn idle(&self) -> Option<Worker<T>> {
        let crew = &self.0;
        let mut state = crew.way.state();
        let worker = async {
            let place = crew.places.clone().acquire_owned().await.ok()?;
            let ready = state.wait_for(|s| *s == State::Ready).await.is_ok();
            let crew = crew.clone();
            ready.then_some(Worker { crew, place })
        };
        match first(crew.stopped(), worker).await {
            First::One(()) => None,
            First::Two(worker) => worker,
        }
    }

    /// Somebody answered elsewhere, as a DHT node does, which shows that the way out is there. Without a word from anybody a
    /// peer's silence says nothing about it.
    pub fn heard(&self) {
        let now = self.0.now();
        lock(&self.0.inner).alive = Some(now);
    }

    /// Closes every connection and gives the torrents up. Dicts that are there still get [`CLOSING`] to be taken. Returns when
    /// all workers are done; one that somebody still holds idle is not waited for beyond that.
    pub async fn stop(&self) {
        self.0.stop.send_replace(true);
        let all = self.0.places.acquire_many(self.0.count);
        // Late or not, no connection is open
        let _ = timeout(CLOSING + AGAIN, all).await;
    }

    pub fn tally(&self) -> Tally {
        lock(&self.0.inner).tally
    }
}

impl<T: Transport> Worker<T> {
    /// Fetches this torrent, in a task of its own. `node` says of an address whether a DHT node has answered from there in
    /// this run: [`Queries::knows`](crate::queries::Queries::knows).
    pub fn fetch(self, torrent: Torrent, node: impl Fn(Contact) -> bool) {
        let peers = torrent.peers.iter().enumerate();
        let node = |c| self.crew.tries.node && node(c);
        let peers = peers.map(|(n, c)| Peer {
            at: *c,
            node: node(*c),
            named: n as u8,
        });
        let peers = peers.collect();
        tokio::spawn(self.crew.work(torrent, peers, self.place));
    }
}

/// One that was named for the torrent at hand and not tried yet.
#[derive(Clone, Copy)]
struct Peer {
    at: Contact,
    node: bool,
    /// Which one of them.
    named: u8,
}

/// What came of a torrent.
enum Outcome {
    Dict(Verified, Held),
    Failed,
    GivenUp,
}

/// What came of a connection.
enum Came {
    Dict(Verified, Held),
    /// The peer had its chance.
    Nothing,
    /// It had none.
    NoWord,
}

// How far a connection is
const CONNECTING: u8 = 0;
const CONNECTED: u8 = 1;
/// Both handshakes are done, and there is a dict on offer that may be fetched.
const OFFERS: u8 = 2;

struct Run {
    began: Duration,
    stage: Arc<AtomicU8>,
    work: Pin<Box<dyn Future<Output = Came> + Send>>,
}

impl Run {
    fn is(&self, stage: u8) -> bool {
        self.stage.load(Relaxed) == stage
    }
}

enum News {
    Over(usize, Came),
    Offers(usize),
    Time,
}

/// Whom to connect to now.
enum Pick {
    Peer(Contact, Slot),
    /// Nobody before this time.
    Wait(Duration),
    /// Nobody is left.
    Nobody,
}

/// What is known against a torrent.
#[derive(Default, Clone, Copy)]
struct Against {
    /// A connection to a peer came about.
    connected: bool,
    /// A peer had its chance.
    failed: bool,
    /// A peer had none.
    open: bool,
}

impl<T: Transport> Shared<T> {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    async fn stopped(&self) {
        // Fails only without a sender, and `self` has it
        let _ = self.stop.subscribe().wait_for(|stop| *stop).await;
    }

    async fn work(
        self: Arc<Self>,
        torrent: Torrent,
        peers: Vec<Peer>,
        place: OwnedSemaphorePermit,
    ) {
        let Torrent {
            hash,
            seen,
            sampled,
            claim,
            ..
        } = torrent;
        let mut state = self.way.state();
        lock(&self.inner).tally.torrents += 1;
        let lost = async {
            // Any change is a loss, however short. One from before counts if it is still there
            if *state.borrow_and_update() == State::Ready {
                let _ = state.changed().await;
            }
            lock(&self.inner).usual.forget();
        };
        // The end of the run and a loss first: what they break off is nobody's failure
        let outcome = match first(first(self.stopped(), lost), self.torrent(hash, peers)).await {
            First::One(_) => Outcome::GivenUp,
            First::Two(outcome) => outcome,
        };
        let end = match outcome {
            Outcome::Dict(dict, room) => {
                let fetched = Fetched {
                    dict,
                    seen,
                    sampled,
                    claim,
                    room,
                };
                return self.hand_over(fetched, place).await;
            }
            Outcome::Failed => End::Failed,
            Outcome::GivenUp => End::GivenUp,
        };
        {
            let tally = &mut lock(&self.inner).tally;
            match end {
                End::Failed => tally.failed += 1,
                _ => tally.given_up += 1,
            }
        }
        claim.end(end);
        // The torrent is decided before the next one can be taken
        drop(place);
    }

    /// Waits for room in the queue, with its place, so that no more is fetched than the filter can read. A lost way out
    /// changes nothing: this one is there.
    async fn hand_over(&self, fetched: Fetched, _place: OwnedSemaphorePermit) {
        let late = async {
            self.stopped().await;
            sleep(CLOSING).await;
        };
        match first(self.out.reserve(), late).await {
            First::One(Ok(room)) => room.send(fetched),
            First::One(Err(_)) | First::Two(()) => fetched.claim.end(End::GivenUp),
        }
    }

    /// Tries one peer after the other until one gives the dict.
    async fn torrent(self: &Arc<Self>, hash: InfoHash, mut peers: Vec<Peer>) -> Outcome {
        let mut against = Against::default();
        let mut runs: Vec<Run> = Vec::new();
        // For the second one, while there is one. The first has that of the worker
        let mut extra = None;
        // Until when it waits for peers that have to be let alone
        let mut patience = None;
        loop {
            let now = self.now();
            let first = runs.is_empty();
            let until = match self.may_start(&runs, &peers) {
                None => None,
                Some(at) if at > now => Some(at),
                Some(_) => {
                    if !first {
                        extra = self.places.clone().try_acquire_owned().ok();
                    }
                    let most = first.then(|| *patience.get_or_insert(now + PATIENCE));
                    let pick = match first || extra.is_some() {
                        true => self.pick(&hash, &mut peers, &mut against, most, now),
                        false => Pick::Wait(now + AGAIN),
                    };
                    match pick {
                        Pick::Peer(to, slot) => {
                            runs.push(self.run(to, hash, slot, now, !first));
                            patience = None;
                            continue;
                        }
                        Pick::Wait(at) => Some(at),
                        Pick::Nobody if first => return self.nobody_left(&against),
                        Pick::Nobody => None,
                    }
                }
            };
            match news(&mut runs, until.map(|at| self.start + at)).await {
                News::Time => {}
                News::Offers(n) => {
                    // The other one is closed here, and rests like any that Sift gave up
                    let winner = runs.swap_remove(n);
                    against.open |= !runs.is_empty();
                    runs = vec![winner];
                }
                News::Over(n, came) => {
                    against.connected |= !runs.remove(n).is(CONNECTING);
                    match came {
                        Came::Dict(dict, room) => return Outcome::Dict(dict, room),
                        Came::Nothing => against.failed = true,
                        Came::NoWord => against.open = true,
                    }
                }
            }
            if runs.len() < 2 {
                extra = None;
            }
        }
    }

    /// When the next peer may be tried, if at all.
    fn may_start(&self, runs: &[Run], peers: &[Peer]) -> Option<Duration> {
        match runs {
            [] => Some(Duration::ZERO),
            [one] if self.tries.second && !peers.is_empty() && one.is(CONNECTING) => {
                let usual = match self.tries.at_once {
                    true => Duration::ZERO,
                    false => lock(&self.inner).usual.wait() / 2,
                };
                Some(one.began + usual)
            }
            _ => None,
        }
    }

    fn nobody_left(&self, against: &Against) -> Outcome {
        if against.open || !against.failed {
            return Outcome::GivenUp;
        }
        if !against.connected {
            lock(&self.inner).tally.unconnected += 1;
        }
        Outcome::Failed
    }

    fn run(
        self: &Arc<Self>,
        to: Contact,
        hash: InfoHash,
        slot: Slot,
        now: Duration,
        second: bool,
    ) -> Run {
        let wait = {
            let mut inner = lock(&self.inner);
            inner.tally.dials += 1;
            inner.tally.seconds += u64::from(second);
            match self.tries.wait {
                true => inner.usual.begin(),
                false => MOST,
            }
        };
        let stage = Arc::new(AtomicU8::new(CONNECTING));
        let work = self.clone().connection(to, hash, slot, wait, stage.clone());
        Run {
            began: now,
            stage,
            work: Box::pin(work),
        }
    }

    /// One connection to one peer, from its first packet to its end.
    async fn connection(
        self: Arc<Self>,
        to: Contact,
        hash: InfoHash,
        slot: Slot,
        wait: Duration,
        stage: Arc<AtomicU8>,
    ) -> Came {
        let began = Instant::now();
        let connected = timeout_at(began + wait, self.way.connect(to)).await;
        let stream = match connected {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return self.not_connected(to, Some(e.kind()), began - self.start),
            Err(_) => return self.not_connected(to, None, began - self.start),
        };
        {
            let mut inner = lock(&self.inner);
            inner.alive = Some(self.now());
            inner.usual.heard((net(to) >> 8) as u16, began.elapsed());
            inner.tally.connected += 1;
        }
        stage.store(CONNECTED, Relaxed);
        let mut line = Line {
            stream: Some(stream),
            open: Some(slot.connected()),
            read: 0,
        };
        let talk = timeout_at(began + WHOLE, self.talk(&mut line, &hash, &stage)).await;
        let got = talk.unwrap_or(Err(Cause::Stalled));
        let ours = matches!(got, Err(Cause::NoRoom | Cause::NoWord));
        let read = line.read;
        line.close(match &got {
            Ok(_) => dial::End::Dict,
            Err(_) if ours => dial::End::GivenUp,
            Err(_) => dial::End::NoDict,
        });
        let mut inner = lock(&self.inner);
        match got {
            Ok((dict, room)) => {
                inner.repute.note(to, Last::Dict);
                inner.tally.dicts += 1;
                inner.tally.useful += read;
                Came::Dict(dict, room)
            }
            Err(cause) => {
                inner.tally.causes[cause as usize] += 1;
                inner.tally.wasted += read;
                if ours {
                    return Came::NoWord;
                }
                inner.repute.note(to, Last::Nothing);
                Came::Nothing
            }
        }
    }

    /// `kind` is none when it took too long. A silence counts only when somebody else was heard meanwhile.
    fn not_connected(&self, to: Contact, kind: Option<io::ErrorKind>, began: Duration) -> Came {
        use io::ErrorKind::{ConnectionRefused, HostUnreachable, Other, TimedOut};
        let mut inner = lock(&self.inner);
        let heard = inner.alive.is_some_and(|at| at > began);
        let cause = match kind {
            Some(ConnectionRefused) => {
                inner.alive = Some(self.now());
                Cause::Refused
            }
            // The last three are what a proxy says of a peer
            None | Some(HostUnreachable | TimedOut | Other) if heard => Cause::Silent,
            _ => Cause::NoWord,
        };
        inner.tally.causes[cause as usize] += 1;
        if cause == Cause::NoWord {
            return Came::NoWord;
        }
        inner.repute.note(to, Last::Dead);
        Came::Nothing
    }

    /// The best peer that may be tried now. Of those that may not, one that is free by `most` is waited for, and the others are
    /// left out; without `most` nobody is.
    fn pick(
        &self,
        hash: &InfoHash,
        peers: &mut Vec<Peer>,
        against: &mut Against,
        most: Option<Duration>,
        now: Duration,
    ) -> Pick {
        let Inner { dials, repute, .. } = &mut *lock(&self.inner);
        let last = |p: &Peer| self.tries.repute.then(|| repute.last(p.at)).flatten();
        peers.sort_by_cached_key(|p| (turn(last(p), p.node), p.named));
        let mut wait: Option<Duration> = None;
        let mut n = 0;
        while let Some(peer) = peers.get(n) {
            let until = match dials.dial(peer.at, hash, now) {
                Ok(slot) => return Pick::Peer(peers.remove(n).at, slot),
                // It had its chance at this torrent
                Err(No::Never) => {
                    against.failed = true;
                    peers.remove(n);
                    continue;
                }
                Err(No::Pace(until)) => return Pick::Wait(until),
                Err(No::Full) => return Pick::Wait(now + AGAIN),
                Err(No::Busy) => now + AGAIN,
                Err(No::Rest(until)) => until,
            };
            if most.is_some_and(|most| until > most) {
                // One that did not connect a moment ago had its chance. Of any other the rest says nothing: it can be that of
                // another torrent, or of another port
                match repute.last(peer.at) {
                    Some(Last::Dead) => against.failed = true,
                    _ => against.open = true,
                }
                peers.remove(n);
                continue;
            }
            wait = Some(wait.map_or(until, |w| w.min(until)));
            n += 1;
        }
        wait.map_or(Pick::Nobody, Pick::Wait)
    }

    /// What is said on a connection, until the dict is there.
    async fn talk(
        &self,
        line: &mut Line<T::Stream>,
        hash: &InfoHash,
        stage: &AtomicU8,
    ) -> Result<(Verified, Held), Cause> {
        let own = PeerId((lock(&self.inner).random)());
        let (mut fetch, hello) = Fetch::new(*hash, &own, self.most);
        // What a peer sent may be refused later, so it is wiped here as well
        let mut buffer = Wiped::from(vec![0; READ]);
        let mut room = None;
        let mut until = Instant::now() + HANDSHAKES;
        let mut late = Cause::Slow;
        in_time(until, late, line.write_all(&hello)).await?;
        loop {
            let n = in_time(until, late, line.read(&mut buffer)).await?;
            let step = fetch.receive(&buffer[..n])?;
            // Before anything is asked for, and also when all of it came unasked
            if let (None, Some(size)) = (&room, fetch.size()) {
                stage.store(OFFERS, Relaxed);
                room = Some(self.room(size).await?);
                late = Cause::Stalled;
                until = Instant::now() + STALL;
            }
            match step {
                Step::Wait => {}
                Step::Progress => {
                    if fetch.phase() == Phase::Pieces {
                        until = Instant::now() + STALL;
                    }
                }
                Step::Ask(requests) => {
                    until = Instant::now() + STALL;
                    in_time(until, late, line.write_all(&requests)).await?;
                }
                Step::Done(dict) => return Ok((dict, room.ok_or(Cause::Broken)?)),
            }
        }
    }

    /// Room for a dict of this size, which is waited for as long as a peer waits for a piece.
    async fn room(&self, size: u32) -> Result<Held, Cause> {
        let until = Instant::now() + STALL;
        loop {
            match self.metadata.hold(size.into()) {
                Ok(room) => return Ok(room),
                Err(NoRoom::Ever) => return Err(Cause::TooLarge),
                Err(NoRoom::Now) if Instant::now() >= until => return Err(Cause::NoRoom),
                Err(NoRoom::Now) => sleep(AGAIN).await,
            }
        }
    }
}

/// An open connection. When it is only dropped, Sift gave it up: another peer was faster (H5), the way out was lost, or the
/// run is over.
struct Line<S> {
    stream: Option<S>,
    open: Option<Open>,
    /// Bytes.
    read: u64,
}

impl<S> Line<S> {
    /// Closes the connection, and says so only then.
    fn close(&mut self, how: dial::End) {
        self.stream = None;
        if let Some(open) = self.open.take() {
            open.end(how);
        }
    }
}

impl<S> Drop for Line<S> {
    fn drop(&mut self) {
        self.close(dial::End::GivenUp);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Line<S> {
    fn stream(&mut self) -> io::Result<Pin<&mut S>> {
        let stream = self.stream.as_mut().map(Pin::new);
        stream.ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// Never 0 bytes.
    async fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let mut into = ReadBuf::new(into);
        poll_fn(|cx| self.stream()?.poll_read(cx, &mut into)).await?;
        let n = into.filled().len();
        self.read += n as u64;
        match n {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            n => Ok(n),
        }
    }

    async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            match poll_fn(|cx| self.stream()?.poll_write(cx, bytes)).await? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => bytes = &bytes[n..],
            }
        }
        poll_fn(|cx| self.stream()?.poll_flush(cx)).await
    }
}

async fn in_time<R>(
    until: Instant,
    late: Cause,
    work: impl Future<Output = io::Result<R>>,
) -> Result<R, Cause> {
    match timeout_at(until, work).await {
        Ok(Ok(done)) => Ok(done),
        // The way out is lost, which is not the peer's doing
        Ok(Err(e)) if e.kind() == io::ErrorKind::NetworkDown => Err(Cause::NoWord),
        Ok(Err(_)) => Err(Cause::HungUp),
        Err(_) => Err(late),
    }
}

/// What happens next among the connections of one torrent, or that it is `until`.
async fn news(runs: &mut [Run], until: Option<Instant>) -> News {
    let mut timer = pin!(async {
        match until {
            Some(until) => sleep_until(until).await,
            None => pending().await,
        }
    });
    poll_fn(|cx| {
        for (n, run) in runs.iter_mut().enumerate() {
            if let Poll::Ready(came) = run.work.as_mut().poll(cx) {
                return Poll::Ready(News::Over(n, came));
            }
        }
        if runs.len() > 1
            && let Some(n) = runs.iter().position(|r| r.is(OFFERS))
        {
            return Poll::Ready(News::Offers(n));
        }
        timer.as_mut().poll(cx).map(|()| News::Time)
    })
    .await
}

enum First<A, B> {
    One(A),
    Two(B),
}

/// Whichever is done first, and the first of the two when both are. The other is dropped.
async fn first<A, B>(a: impl Future<Output = A>, b: impl Future<Output = B>) -> First<A, B> {
    let (mut a, mut b) = (pin!(a), pin!(b));
    poll_fn(|cx| {
        if let Poll::Ready(a) = a.as_mut().poll(cx) {
            return Poll::Ready(First::One(a));
        }
        b.as_mut().poll(cx).map(First::Two)
    })
    .await
}

#[cfg(test)]
mod tests;
