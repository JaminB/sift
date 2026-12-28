//! Stages D and E (SPEC 8.2): which peer of a torrent is tried next, and the workers that fetch its info dict.
//!
//! ```text
//! loop {                                       one worker, one torrent, one call of `best`
//!     let worker = crew.idle().await?;
//!     match peers.best(now) {
//!         Some(torrent) => worker.fetch(torrent),
//!         None => …                            keep the worker until something is heard
//!     }
//! }
//! ```
//!
//! What was fetched comes out of the queue that [`Crew::new`] gives: a dict whose hash is right, and nothing else is known of
//! it. **The filter comes next** (SPEC 4.1): [`Fetched`] shows nothing, nothing here looks at the dict or writes of it, and
//! its memory is wiped when it is dropped.
//!
//! **One place, one connection.** There are as many workers as the budget has connections, and each has one at a time. A
//! second peer for the same torrent (H5) would take the place of one for another, and was measured to be worth less.
//!
//! **What a failure says.** A torrent has failed when all peers that were named had their chance and gave nothing. When one had
//! none, it is only [`End::Unreached`]: others were tried at its address a moment ago, it cannot be reached from here, Sift had
//! no room, or the torrent's time was over. The next node that sampled it is asked, and it is no failed round. Otherwise
//! whoever names a good peer for a hundred made-up torrents would bar the ones it has.
//! [`End::Late`] is for a peer that was not waited for in full (H12), which bars nothing by itself: the next round of that
//! torrent waits in full.
//! [`End::GivenUp`] is for what nobody who names peers can bring about: the end of the run, a lost way out, and one on which
//! nobody at all answers.

use crate::{
    budget::{Budgets, Held, Metadata, NoRoom, lock},
    courtesy::net,
    dial::{self, Dials, No, Slot},
    open::Alive,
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
    future::{Future, poll_fn},
    io,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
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
/// After so long no further peer of a torrent is tried. With 32 that each use up their time it would hold its worker for
/// eight minutes. The one that is being tried then still has all of [`WHOLE`].
const TORRENT: Duration = Duration::from_secs(30);
/// How often a worker asks again, for room or for an address that is in use.
const AGAIN: Duration = Duration::from_millis(250);
/// For dicts that wait at the end of a run. The connections are closed at once.
const CLOSING: Duration = Duration::from_secs(2);
const READ: usize = 16 << 10;

/// Why a connection brought no dict. For counting only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Refused,
    /// Not connected in the longest wait.
    Silent,
    /// Not connected in a shorter one (H12).
    Late,
    /// Silent while nobody else answered either, or an error of this machine's own. It counts against nobody.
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
    /// Torrents that a worker took, those that failed, those of them of which no peer even connected, and those that ended with
    /// nothing known against them.
    pub torrents: u64,
    pub failed: u64,
    pub unconnected: u64,
    pub given_up: u64,
    /// Connections begun, those of them that came about, and those of them that brought a dict.
    pub dials: u64,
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

/// The hypotheses of SPEC 8.3 that were found to hold, both on. Only their measurement turns one off. H6 has none: the size
/// limit is a setting.
#[derive(Debug, Clone, Copy)]
struct Tries {
    /// H3: whoever gave something goes first.
    repute: bool,
    /// H12: the wait for a connection follows what is usual.
    wait: bool,
    /// No limit of the kind, but [`TORRENT`], which was measured too.
    torrent: Duration,
}

const ALL: Tries = Tries {
    repute: true,
    wait: true,
    torrent: TORRENT,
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
    alive: Alive,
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
    /// To see a loss also when no worker has a torrent.
    state: watch::Receiver<State>,
    random: Box<dyn FnMut() -> [u8; 20] + Send>,
}

/// A worker with nothing to do, and the right to one torrent.
#[must_use = "it is for one torrent"]
pub struct Worker<T> {
    crew: Arc<Shared<T>>,
    place: OwnedSemaphorePermit,
}

impl<T: Transport> Crew<T> {
    /// `alive` is that of [`Open::alive`](crate::open::Open::alive), and `random` the system's generator: 20 bytes, new for
    /// every connection (SPEC 6.6). Two keys of tables come from it too.
    pub fn new(
        way: Arc<T>,
        budgets: &Budgets,
        alive: Alive,
        random: impl FnMut() -> [u8; 20] + Send + 'static,
    ) -> (Self, mpsc::Receiver<Fetched>) {
        Self::with(way, budgets, alive, random, ALL)
    }

    fn with(
        way: Arc<T>,
        budgets: &Budgets,
        alive: Alive,
        random: impl FnMut() -> [u8; 20] + Send + 'static,
        tries: Tries,
    ) -> (Self, mpsc::Receiver<Fetched>) {
        let (out, fetched) = mpsc::channel(VERIFIED);
        let count = budgets.connections();
        let state = way.state();
        let mut random = random;
        let [dials, repute] = [random(), random()];
        let crew = Self(Arc::new(Shared {
            way,
            start: Instant::now(),
            places: Arc::new(Semaphore::new(count as usize)),
            count,
            most: budgets.info_dict_bytes().try_into().unwrap_or(u32::MAX),
            metadata: Metadata::new(budgets),
            alive,
            out,
            stop: watch::Sender::new(false),
            inner: Mutex::new(Inner {
                dials: Dials::new(budgets, dials),
                repute: Repute::new(repute),
                usual: Usual::default(),
                tally: Tally::default(),
                state,
                random: Box::new(random),
            }),
            tries,
        }));
        (crew, fetched)
    }

    /// With a table of peers that is full after minutes and not hours.
    #[cfg(test)]
    pub fn remember_few(&self, rows: usize) {
        let inner = &mut *lock(&self.0.inner);
        inner.repute = Repute::with((inner.random)(), rows);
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
    /// Fetches this torrent, in a task of its own.
    pub fn fetch(self, torrent: Torrent) {
        tokio::spawn(self.crew.work(torrent, self.place));
    }
}

/// One that was named for the torrent at hand and was not tried yet, and which one of them.
type Peer = (Contact, usize);

/// What came of a torrent.
enum Outcome {
    Dict(Verified, Held),
    Failed,
    Late,
    Unreached,
    GivenUp,
}

/// What came of a connection.
enum Came {
    Dict(Verified, Held),
    /// The peer had its chance and did not connect, or did and gave nothing.
    Dead,
    Nothing,
    /// It did not connect in a wait that was cut short.
    Late,
    /// It had none.
    NoChance,
    /// There was no room for the dict.
    NoRoom,
    /// Nobody at all answers.
    NoWord,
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
    /// A peer had its chance.
    failed: bool,
    /// A peer had none.
    open: bool,
    /// One was not waited for in full.
    late: bool,
    /// Nobody answered while one was silent.
    silence: bool,
    /// One connected.
    connected: bool,
}

impl<T: Transport> Shared<T> {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    async fn stopped(&self) {
        // Fails only without a sender, and `self` has it
        let _ = self.stop.subscribe().wait_for(|stop| *stop).await;
    }

    async fn work(self: Arc<Self>, torrent: Torrent, place: OwnedSemaphorePermit) {
        let Torrent {
            hash,
            peers,
            seen,
            sampled,
            patient,
            claim,
        } = torrent;
        let mut state = self.way.state();
        lock(&self.inner).tally.torrents += 1;
        let lost = async {
            // Any change is a loss, however short. One from before counts if it is still there
            if *state.borrow_and_update() == State::Ready {
                let _ = state.changed().await;
            }
        };
        // The end of the run and a loss first: what they break off is nobody's failure
        let outcome = match first(
            first(self.stopped(), lost),
            self.torrent(hash, peers, patient),
        )
        .await
        {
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
            Outcome::Late => End::Late,
            Outcome::Unreached => End::Unreached,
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
    async fn torrent(&self, hash: InfoHash, peers: Vec<Contact>, patient: bool) -> Outcome {
        let mut peers: Vec<Peer> = peers.into_iter().zip(0..).collect();
        let mut against = Against::default();
        // Until when it waits for peers that have to be let alone
        let mut patience = None;
        let over = self.now() + self.tries.torrent;
        loop {
            let now = self.now();
            if now >= over {
                against.open |= !peers.is_empty();
                return self.nobody_left(&against);
            }
            let most = *patience.get_or_insert(now + PATIENCE);
            match self.pick(&hash, &mut peers, &mut against, most, now) {
                Pick::Wait(until) => sleep_until(self.start + until).await,
                Pick::Nobody => return self.nobody_left(&against),
                Pick::Peer(to, slot) => {
                    patience = None;
                    match self.connection(to, &hash, slot, patient).await {
                        Came::Dict(dict, room) => return Outcome::Dict(dict, room),
                        Came::Dead => against.failed = true,
                        Came::Nothing => (against.failed, against.connected) = (true, true),
                        Came::Late => against.late = true,
                        Came::NoChance => against.open = true,
                        Came::NoWord => against.silence = true,
                        // Any other peer has the same dict, and there is no room for that either
                        Came::NoRoom => return Outcome::Unreached,
                    }
                    // Whoever breaks off a connection says so there too, sooner or later
                    if *self.way.state().borrow() == State::Lost {
                        return Outcome::GivenUp;
                    }
                }
            }
        }
    }

    fn nobody_left(&self, against: &Against) -> Outcome {
        if against.open {
            return Outcome::Unreached;
        }
        if against.silence {
            return Outcome::GivenUp;
        }
        if against.late {
            return Outcome::Late;
        }
        // Never so far: a torrent comes with a peer. Without one nothing is known against it
        if !against.failed {
            return Outcome::Unreached;
        }
        lock(&self.inner).tally.unconnected += u64::from(!against.connected);
        Outcome::Failed
    }

    /// One connection to one peer, from its first packet to its end.
    async fn connection(&self, to: Contact, hash: &InfoHash, slot: Slot, patient: bool) -> Came {
        let wait = {
            let mut inner = lock(&self.inner);
            // Any change since the last time was a loss, however short
            if inner.state.has_changed().unwrap_or(false) {
                inner.state.mark_unchanged();
                inner.usual.forget();
            }
            inner.tally.dials += 1;
            match self.tries.wait && !patient {
                true => inner.usual.begin(),
                false => MOST,
            }
        };
        let (began, others) = (Instant::now(), self.alive.count());
        let connected = timeout_at(began + wait, self.way.connect(to)).await;
        let stream = match connected {
            Ok(Ok(stream)) => stream,
            other => {
                drop(slot);
                // None when it took too long
                let kind = other.ok().and_then(Result::err).map(|e| e.kind());
                return self.not_connected(to, kind, wait, others);
            }
        };
        {
            let mut inner = lock(&self.inner);
            self.alive.note();
            // Those that were late once are slower than others, and no fair sample
            if !patient {
                let net = (net(to) >> 8) as u16;
                inner.usual.heard(net, began.elapsed(), wait);
            }
            inner.tally.connected += 1;
        }
        let mut line = Line {
            stream: Some(stream),
            open: Some(slot.connected()),
            read: 0,
        };
        let talk = timeout_at(began + WHOLE, self.talk(&mut line, hash)).await;
        let got = talk.unwrap_or(Err(Cause::Stalled));
        let ours = matches!(got, Err(Cause::NoRoom | Cause::NoWord));
        let read = line.read;
        line.close(match &got {
            Ok(_) => dial::End::Dict,
            Err(_) if ours => dial::End::GivenUp,
            Err(_) => dial::End::NoDict,
        });
        let mut inner = lock(&self.inner);
        inner.dials.take_in(self.now());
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
                match cause {
                    Cause::NoRoom => return Came::NoRoom,
                    Cause::NoWord => return Came::NoWord,
                    _ => {}
                }
                inner.repute.note(to, Last::Nothing);
                Came::Nothing
            }
        }
    }

    /// `kind` is none when it took longer than `wait`. A silence counts only when somebody else was heard meanwhile: more than
    /// the `others` before.
    fn not_connected(
        &self,
        to: Contact,
        kind: Option<io::ErrorKind>,
        wait: Duration,
        others: u64,
    ) -> Came {
        use io::ErrorKind::{ConnectionRefused, HostUnreachable, NetworkDown, Other, TimedOut};
        let mut inner = lock(&self.inner);
        inner.dials.take_in(self.now());
        let heard = self.alive.count() > others;
        let (cause, last, came) = match kind {
            Some(ConnectionRefused) => {
                self.alive.note();
                (Cause::Refused, Some(Last::Dead), Came::Dead)
            }
            None if heard && wait < MOST => (Cause::Late, Some(Last::Late), Came::Late),
            // The last three are what a proxy says of a peer
            None | Some(HostUnreachable | TimedOut | Other) if heard => {
                (Cause::Silent, Some(Last::Dead), Came::Dead)
            }
            None | Some(HostUnreachable | TimedOut | Other | NetworkDown) => {
                (Cause::NoWord, None, Came::NoWord)
            }
            // This machine cannot send there
            Some(_) => (Cause::NoWord, None, Came::NoChance),
        };
        inner.tally.causes[cause as usize] += 1;
        if let Some(last) = last {
            inner.repute.note(to, last);
        }
        came
    }

    /// The best peer that may be tried now. Of those that may not, one that is free by `most` is waited for, and the others are
    /// left out.
    fn pick(
        &self,
        hash: &InfoHash,
        peers: &mut Vec<Peer>,
        against: &mut Against,
        most: Duration,
        now: Duration,
    ) -> Pick {
        let Inner { dials, repute, .. } = &mut *lock(&self.inner);
        let last = |c| self.tries.repute.then(|| repute.last(c)).flatten();
        peers.sort_by_cached_key(|(c, named)| (turn(last(*c)), *named));
        let mut wait: Option<Duration> = None;
        let mut n = 0;
        while let Some((peer, _)) = peers.get(n).copied() {
            let until = match dials.dial(peer, hash, now) {
                Ok(slot) => {
                    peers.remove(n);
                    return Pick::Peer(peer, slot);
                }
                // It had its chance at this torrent
                Err(No::Never) => {
                    against.failed = true;
                    peers.remove(n);
                    continue;
                }
                Err(No::Pace(until)) => return Pick::Wait(until),
                // Not while there are as many places as connections
                Err(No::Full) => return Pick::Wait(now + AGAIN),
                Err(No::Busy) => now + AGAIN,
                Err(No::Rest(until)) => until,
            };
            if until <= most {
                wait = Some(wait.map_or(until, |w| w.min(until)));
                n += 1;
                continue;
            }
            // One that is known not to connect had its chance. Of any other the rest says nothing: it can be for another
            // torrent, or for another port
            match repute.last(peer) {
                Some(Last::Dead) => against.failed = true,
                Some(Last::Late) => against.late = true,
                _ => against.open = true,
            }
            peers.remove(n);
        }
        wait.map_or(Pick::Nobody, Pick::Wait)
    }

    /// What is said on a connection, until the dict is there.
    async fn talk(
        &self,
        line: &mut Line<T::Stream>,
        hash: &InfoHash,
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
                room = Some(self.room(size).await?);
                late = Cause::Stalled;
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

/// An open connection. When it is only dropped, Sift gave it up: the way out was lost, or the run is over.
struct Line<S> {
    stream: Option<S>,
    open: Option<dial::Open>,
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

pub(crate) enum First<A, B> {
    One(A),
    Two(B),
}

/// Whichever is done first, and the first of the two when both are. The other is dropped.
pub(crate) async fn first<A, B>(
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> First<A, B> {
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
