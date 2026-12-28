//! Starts the crawler, listens to it and ends it (SPEC 3).
//!
//! ```text
//! writer thread     writes the start message, later "stop"
//! reader thread     reads the crawler's messages and hands each to the Sink before it reads on
//! this thread       waits for whatever comes first, and holds the time limits
//! ```
//!
//! **The crawler is not trusted.** It reads what strangers send and may be taken over by it. So:
//!
//! * there is no queue between the pipe and the [`Sink`]: a crawler that floods fills the pipe and then waits;
//! * no more than one message is held, and its length is checked before it is taken in (`sift_core::pipe`);
//! * a message that makes no sense ends the crawler, as there is no telling where the next one begins;
//! * time that the [`Sink`] takes is not held against the crawler, but only for so much of what it sends ([`Slack`]);
//! * only the reader, the writer and what kills it wait for the crawler without a limit, and nothing waits for those: a
//!   killed process can take many seconds to go (Windows, measured: up to 38), and one that was taken over may have handed
//!   its end of the pipe to another, so this thread also looks whether the process is still there;
//! * bytes from a web server are taken only while a file is asked for, up to its longest length, and come out as
//!   [`Unchecked`];
//! * its standard error goes nowhere: a panic message can quote what a stranger sent;
//! * it runs in a sandbox (`sift_sys::sandbox`), and without one it does not run.

use sift_core::{
    mark::Mark,
    pipe::{
        self, Again, Counter, Event, Fetched, Met, NodesPart, Start, ToKeeper, Unchecked, Wanted,
        frame::{Bad, Decoder, Frame},
    },
    record::Record,
    shape::{Figures, Kinds, Snapshot},
};
use sift_sys::sandbox::{self, Child};
use sift_wire::http::Day;
use std::{
    fmt,
    io::{self, Read, Write},
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// Where the crawler's messages go: the store, the do-not-fetch set, the statistics and the log. Called from one
/// thread at a time. Taking long is fine: the crawler waits.
pub trait Sink: Send + 'static {
    /// The crawler has started, in its sandbox. Comes first, if at all.
    fn ready(&mut self);
    /// It passed the filter. `met` is what the crawler saw of it until then.
    fn record(&mut self, record: Record, met: Met);
    /// So often torrents were met again that the crawler takes for stored ones.
    fn again(&mut self, again: Again);
    /// A piece of the node cache, and [`nodes_whole`](Self::nodes_whole) when that was the last one.
    fn nodes(&mut self, part: NodesPart);
    fn nodes_whole(&mut self);
    fn refused(&mut self, mark: Mark);
    /// `more` is the crawler's word: add it so that it cannot overflow.
    fn count(&mut self, counter: Counter, more: u32);
    /// For the plates (SPEC 10.4), and as little to be believed as the rest.
    fn figures(&mut self, figures: Figures);
    fn shape(&mut self, snapshot: Snapshot);
    fn kinds(&mut self, kinds: Kinds);
    fn event(&mut self, event: Event);
    /// So many events were left out, because they came too fast.
    fn events_lost(&mut self, number: u64);
    /// What came of a file that a [`Fetcher`] asked for. Whoever sent it is unknown until its signature was checked.
    fn fetched(&mut self, what: Wanted, file: Result<Unchecked, Fetched>);
    /// Nothing more will come, however the crawler ended: commit, and take no longer than `limit` to try again what
    /// fails. Called once.
    fn finish(&mut self, limit: Duration);
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From the start of the process until the start message, filters included, was read.
    pub start: Duration,
    /// From the request to stop until the crawler has ended: 2 s for its connections and the rest for handing over
    /// what it holds (SPEC 8.2). The time the sink takes meanwhile comes on top.
    pub stop: Duration,
    /// The same when the system is about to end the keeper too. Nothing comes on top.
    pub stop_now: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(120),
            stop: Duration::from_secs(10),
            // Of the 5 s that Windows gives: the commit needs the rest
            stop_now: Duration::from_secs(3),
        }
    }
}

/// How long a crawler may take to end once it said it is done, and how long the keeper goes on reading what is still in
/// the pipe of one that is gone or was killed.
const LEAVE: Duration = Duration::from_secs(2);
/// The same when the system is about to end the keeper too.
const LEAVE_NOW: Duration = Duration::from_millis(300);
/// How long the last commit may be tried again then: with `stop_now` and `LEAVE_NOW` this stays below the 5 s of Windows.
const COMMIT_NOW: Duration = Duration::from_secs(1);
/// How often the keeper looks whether the process is still there.
const LOOK: Duration = Duration::from_millis(250);
/// So many looks in a row that found the crawler halted by the system mean that it crashed: 2 s. Not fewer, since a
/// computer that goes to sleep may halt both, and need not wake the crawler first.
const FROZEN: u32 = 8;
/// How long a request to stop may come after the death it explains: Ctrl+C reaches both at the same moment.
const TOGETHER: Duration = Duration::from_millis(500);

/// Why the crawler ended when nobody asked it to, or not as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// It ended by itself, in order.
    Left,
    /// It was gone from one moment to the next: a crash, or something killed it. Or it crashed and the system still
    /// holds on to it.
    Died,
    /// It sent something that is no message, and was killed.
    Message(Bad),
    /// The system refused it a part of its sandbox. It read nothing.
    NoSandbox,
    /// It did not read its start message in time, and was killed.
    NotStarted,
    /// It did not stop in time, and was killed.
    NotStopped,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Left => "the crawler ended by itself",
            Self::Died => "the crawler died",
            Self::Message(_) => "the crawler sent something that is no message and was ended",
            Self::NoSandbox => "the crawler did not run: the system refused its sandbox",
            Self::NotStarted => "the crawler did not start in time and was ended",
            Self::NotStopped => "the crawler did not stop in time and was ended",
        })
    }
}

/// Why there was no crawler at all.
#[derive(Debug)]
pub enum NotRun {
    /// A part of the start message is over its cap.
    StartTooLong,
    System(io::Error),
}

impl fmt::Display for NotRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartTooLong => f.write_str("the start message for the crawler is too long"),
            Self::System(e) => write!(f, "the crawler could not be started: {}", e.kind()),
        }
    }
}

impl std::error::Error for NotRun {}
impl std::error::Error for Fault {}

impl From<io::Error> for NotRun {
    fn from(e: io::Error) -> Self {
        Self::System(e)
    }
}

#[derive(Debug, Clone, Copy)]
enum Notice {
    Ready,
    Stop,
    StopNow,
    /// Ctrl+Z.
    Halt,
    Fetch(Wanted, Option<Day>),
    /// See [`Stopper::may_leave`].
    MayLeave(Option<Instant>),
    /// The pipe from the crawler has ended, or is not worth reading any further.
    Over(Result<(), Fault>),
}

/// What the thread that waits for the crawler tells the one that writes to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Stop,
    MayLeave(Option<Instant>),
    Fetch(Wanted, Option<Day>),
}

/// What is still to be said to the crawler. While it does not read more comes, and of whether packets may leave only the last
/// word is about now.
#[derive(Default)]
struct Waiting {
    stop: bool,
    leave: Option<Option<Instant>>,
    fetch: Option<(Wanted, Option<Day>)>,
}

impl Waiting {
    fn add(&mut self, ask: Ask) {
        match ask {
            Ask::Stop => self.stop = true,
            Ask::MayLeave(until) => self.leave = Some(until),
            // One is open at a time
            Ask::Fetch(what, day) => self.fetch = Some((what, day)),
        }
    }

    /// A stop goes before everything else and ends it, and no wish for a file is before the word on the way out.
    fn next(&mut self) -> Option<Frame> {
        if self.stop {
            *self = Self::default();
            return Some(pipe::stop());
        }
        if let Some(until) = self.leave.take() {
            // What is used up while it waited here does not begin anew
            let left = until.map(|until| until.saturating_duration_since(Instant::now()));
            return Some(pipe::may_leave(left.unwrap_or_default()));
        }
        self.fetch.take().map(|(what, day)| pipe::fetch(what, day))
    }
}

/// Asks the crawler to stop, from any thread. Asking twice changes nothing.
#[derive(Clone)]
pub struct Stopper(Sender<Notice>, Arc<AtomicBool>);

impl Stopper {
    pub fn stop(&self) {
        self.1.store(true, Ordering::Relaxed);
        // The other end is gone when the crawler is: nothing left to stop
        let _ = self.0.send(Notice::Stop);
    }

    /// For when the system gives the keeper itself only seconds. Also after `stop`.
    pub fn stop_now(&self) {
        self.1.store(true, Ordering::Relaxed);
        let _ = self.0.send(Notice::StopNow);
    }

    /// Whether anybody asked, also before the crawler hears of it.
    pub fn asked(&self) -> bool {
        self.1.load(Ordering::Relaxed)
    }

    /// Tells the crawler until when packets may leave in `direct` mode (SPEC 6.4); none if they may not.
    pub fn may_leave(&self, until: Option<Instant>) {
        let _ = self.0.send(Notice::MayLeave(until));
    }

    /// Halts the crawler and then this whole process, until something lets it go on. Only on Linux, where the crawler does
    /// not hear of Ctrl+Z by itself.
    pub fn halt(&self) {
        let _ = self.0.send(Notice::Halt);
    }
}

/// Asks the crawler for a file, from any thread.
#[derive(Clone)]
pub struct Fetcher {
    notify: Sender<Notice>,
    open: Open,
}

impl Fetcher {
    /// Whether it was asked: one file at a time. The answer goes to [`Sink::fetched`]. None comes from a crawler that ends
    /// before, or is ending already.
    pub fn fetch(&self, what: Wanted, newer_than: Option<Day>) -> bool {
        self.open.begin(what, newer_than.is_some())
            && self.notify.send(Notice::Fetch(what, newer_than)).is_ok()
    }
}

/// The file that is asked for now, and what has come of it.
#[derive(Clone, Default)]
struct Open(Arc<Mutex<Option<Coming>>>);

struct Coming {
    what: Wanted,
    /// It may be said to be no newer than a day.
    dated: bool,
    so_far: Unchecked,
}

impl Open {
    fn with<T>(&self, then: impl FnOnce(&mut Option<Coming>) -> T) -> T {
        // Bytes that nobody believes: a thread that panicked cannot have made them worse
        then(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn begin(&self, what: Wanted, dated: bool) -> bool {
        self.with(|open| {
            let free = open.is_none();
            if free {
                let so_far = Unchecked::default();
                *open = Some(Coming {
                    what,
                    dated,
                    so_far,
                });
            }
            free
        })
    }

    fn piece(&self, piece: &Unchecked) -> Result<(), Bad> {
        self.with(|open| {
            let coming = open.as_mut().ok_or(Bad::Order)?;
            if coming.so_far.len() + piece.len() > coming.what.cap() {
                return Err(Bad::Long);
            }
            coming.so_far.push(piece);
            Ok(())
        })
    }

    fn end(&self, how: Fetched) -> Result<(Wanted, Result<Unchecked, Fetched>), Bad> {
        let coming = self.with(Option::take).ok_or(Bad::Order)?;
        let file = match how {
            Fetched::Whole => Ok(coming.so_far),
            Fetched::NotNewer if !coming.dated => return Err(Bad::Order),
            other => Err(other),
        };
        Ok((coming.what, file))
    }
}

pub struct Crawler {
    notices: Receiver<Notice>,
    notify: Sender<Notice>,
    asked: Arc<AtomicBool>,
    open: Open,
}

impl Default for Crawler {
    fn default() -> Self {
        let (notify, notices) = mpsc::channel();
        let open = Open::default();
        Self {
            notices,
            notify,
            asked: Arc::default(),
            open,
        }
    }
}

impl Crawler {
    pub fn stopper(&self) -> Stopper {
        Stopper(self.notify.clone(), self.asked.clone())
    }

    pub fn fetcher(&self) -> Fetcher {
        Fetcher {
            notify: self.notify.clone(),
            open: self.open.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn was_asked(&self) -> bool {
        matches!(self.notices.try_recv(), Ok(Notice::Stop))
    }

    /// Runs `program` as the crawler until it has ended. `Ok(Ok(()))` is a crawler that was asked to stop and did.
    ///
    /// The start message goes through the pipe and nowhere else: arguments and environment can be read by other
    /// programs. `program` is a whole path, since the crawler does not start in this directory. The thread that calls this
    /// is the one the crawler ends with, so it must not be a passing one.
    pub fn run(
        self,
        program: &Path,
        argument: &str,
        start: Start,
        sink: impl Sink,
        limits: Limits,
    ) -> Result<Result<(), Fault>, NotRun> {
        // Looked at before there is a process to clean up after
        drop(start.frames().map_err(|_| NotRun::StartTooLong)?);
        let ending = Ending::ready()?;
        let (mut child, to, from) = sandbox::start(program, argument)?;

        let (ask, asked) = mpsc::channel();
        thread::Builder::new()
            .name("to crawler".to_owned())
            .spawn(move || write(to, start, &asked))?;
        let desk = Desk::new(sink, self.open.clone());
        let (over, at) = (Over(self.notify.clone(), Err(Fault::Died)), desk.clone());
        thread::Builder::new()
            .name("from crawler".to_owned())
            .spawn(move || read(from, &at, over))?;

        let mut watch = Watch {
            notices: &self.notices,
            ask: &ask,
            slack: &desk.slack,
            limits,
            now: false,
        };
        let mut frozen = Frozen::default();
        let result = watch.run(|halt| {
            if halt {
                halt_both(&mut child);
            }
            // Its last words are in the pipe already. Should it be let go after all, it is ended all the same
            child.is_gone() || frozen.for_long(child.is_frozen(), Instant::now())
        });
        let leave = watch.leave();
        let commit = if watch.now { COMMIT_NOW } else { limits.stop };
        let rest = |limit| self.over_within(limit);
        close(child, ending, result, leave, rest, || desk.finish(commit));
        Ok(result)
    }

    /// Waits until the reader is done, or for `limit`.
    fn over_within(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.notices.recv_timeout(left) {
                Ok(Notice::Over(_)) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

/// The time limits.
struct Watch<'a> {
    notices: &'a Receiver<Notice>,
    ask: &'a Sender<Ask>,
    slack: &'a Slack,
    limits: Limits,
    /// The system is about to end the keeper.
    now: bool,
}

impl Watch<'_> {
    /// Waits for the end, asking for it when told to. `is_gone` looks at the process: the end of the pipe alone does not
    /// say it, since a child of the crawler may hold it open. When it is called with `true`, it first halts both
    /// processes and returns when they go on.
    fn run(&mut self, mut is_gone: impl FnMut(bool) -> bool) -> Result<(), Fault> {
        let mut until = Some(self.until(self.limits.start, Fault::NotStarted));
        let (mut ready, mut stopping, mut gone) = (false, false, false);
        let result = loop {
            let left = until.map(|(at, _)| self.left(at));
            if let (Some(Duration::ZERO), Some((_, fault))) = (left, until) {
                break Err(fault);
            }
            // Not less than a moment: while the sink is busy, what is left does not shrink
            let wait = left.unwrap_or(LOOK).clamp(Duration::from_millis(1), LOOK);
            match self.notices.recv_timeout(wait) {
                Ok(Notice::Ready) => {
                    ready = true;
                    if !stopping && !gone {
                        until = None;
                    }
                }
                Ok(Notice::Stop) if !stopping => {
                    stopping = true;
                    self.slack.begin();
                    if !gone {
                        until = Some(self.until(self.limits.stop, Fault::NotStopped));
                    }
                    let _ = self.ask.send(Ask::Stop);
                }
                Ok(Notice::Stop) => {}
                Ok(Notice::MayLeave(until)) => {
                    let _ = self.ask.send(Ask::MayLeave(until));
                }
                Ok(Notice::StopNow) if !self.now => {
                    self.now = true;
                    self.slack.end();
                    let limit = self.until(self.limits.stop_now, Fault::NotStopped);
                    // Never later than it was, if that was an end already
                    let kept = until.filter(|u| (stopping || gone) && u.0 < limit.0);
                    until = Some(kept.unwrap_or(limit));
                    if !stopping {
                        stopping = true;
                        let _ = self.ask.send(Ask::Stop);
                    }
                }
                Ok(Notice::StopNow) => {}
                Ok(Notice::Halt) => {
                    let (begun, excused) = (Instant::now(), self.slack.spent());
                    is_gone(true);
                    // Neither could do anything meanwhile. While the sink is busy that is given back already
                    let twice = self.slack.spent() - excused;
                    let more = begun.elapsed().saturating_sub(twice);
                    until = until.map(|(at, fault)| (at + more, fault));
                }
                // Later than that it would not answer
                Ok(Notice::Fetch(what, day)) if !stopping => {
                    let _ = self.ask.send(Ask::Fetch(what, day));
                }
                Ok(Notice::Fetch(..)) => {}
                Ok(Notice::Over(result)) => break result,
                Err(_) => {}
            }
            if !gone && is_gone(false) {
                gone = true;
                self.slack.begin();
                // What it wrote before may still be in the pipe
                until = Some(self.until(self.leave(), Fault::Died));
            }
        };
        match result {
            Ok(()) if !stopping => Err(Fault::Left),
            // Ctrl+C in a terminal reaches the crawler too, and until it is ready it may not have learnt to leave that to
            // the keeper
            Err(Fault::Died) if !ready && (stopping || self.asked_within(TOGETHER)) => Ok(()),
            result => result,
        }
    }

    fn leave(&self) -> Duration {
        if self.now { LEAVE_NOW } else { LEAVE }
    }

    fn until(&self, limit: Duration, fault: Fault) -> (Instant, Fault) {
        // What was excused before does not count again
        let at = Instant::now() + limit;
        (at.checked_sub(self.slack.spent()).unwrap_or(at), fault)
    }

    fn left(&self, at: Instant) -> Duration {
        (at + self.slack.spent()).saturating_duration_since(Instant::now())
    }

    fn asked_within(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.notices.recv_timeout(left) {
                Ok(Notice::Stop | Notice::StopNow) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }
}

/// The time the sink takes for what the crawler hands over at the end. It is not the crawler's fault, so it does not
/// count towards the limit. That holds for as much as the crawler's queue holds (SPEC 8.2), so that one that goes on
/// sending still comes to its end.
#[derive(Clone, Default)]
struct Slack(Arc<Mutex<Excused>>);

#[derive(Default)]
struct Excused {
    on: bool,
    messages: usize,
    bytes: usize,
    spent: Duration,
    /// The sink is busy since then.
    busy: Option<Instant>,
    /// And that is excused since then.
    since: Option<Instant>,
}

impl Slack {
    const MESSAGES: usize = 1024;
    const BYTES: usize = 32 << 20;

    fn with<T>(&self, then: impl FnOnce(&mut Excused) -> T) -> T {
        // Numbers only: a thread that panicked cannot have left them half done
        then(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// From here on. Beginning again gives no more.
    fn begin(&self) {
        self.with(|e| {
            if !e.on {
                e.on = true;
                // What the sink has in its hands counts too, from now
                e.since = e.busy.map(|_| Instant::now());
            }
        });
    }

    /// Nothing is excused any longer.
    fn end(&self) {
        self.with(|e| {
            e.on = true;
            e.messages = Self::MESSAGES;
            e.stop_the_clock();
        });
    }

    fn spent(&self) -> Duration {
        self.with(|e| e.spent + e.since.map_or(Duration::ZERO, |s| s.elapsed()))
    }

    /// The sink gets a message that came in so many bytes.
    fn busy(&self, bytes: usize) {
        self.with(|e| {
            let now = Instant::now();
            e.busy = Some(now);
            if e.on && e.messages < Self::MESSAGES && e.bytes < Self::BYTES {
                e.messages += 1;
                e.bytes = e.bytes.saturating_add(bytes);
                e.since = Some(now);
            }
        });
    }

    fn idle(&self) {
        self.with(|e| {
            e.busy = None;
            e.stop_the_clock();
        });
    }
}

impl Excused {
    fn stop_the_clock(&mut self) {
        if let Some(since) = self.since.take() {
            self.spent += since.elapsed();
        }
    }
}

/// Counts the looks that found the crawler halted. Looks and not time: that also passes while this process is halted itself.
#[derive(Default)]
struct Frozen {
    looks: u32,
    last: Option<Instant>,
}

impl Frozen {
    fn for_long(&mut self, frozen: bool, now: Instant) -> bool {
        if !frozen {
            *self = Self::default();
        } else if self.last.is_none_or(|last| now >= last + LOOK) {
            self.looks += 1;
            self.last = Some(now);
        }
        self.looks > FROZEN
    }
}

/// What is asked of the crawler's process at the end.
trait Process: Send + 'static {
    fn is_gone(&mut self) -> bool;
    fn kill(&mut self);
}

impl Process for Child {
    fn is_gone(&mut self) -> bool {
        Child::is_gone(self)
    }
    fn kill(&mut self) {
        Child::kill(self);
    }
}

/// The thread that ends the crawler. It is there before the crawler is: when that crashes because no memory is left, there
/// may be none for a thread either.
struct Ending<P> {
    take: Sender<P>,
    gone: Receiver<()>,
}

impl<P: Process> Ending<P> {
    fn ready() -> io::Result<Self> {
        let (take, taken) = mpsc::channel::<P>();
        let (tell, gone) = mpsc::channel();
        thread::Builder::new()
            .name("ending".to_owned())
            .spawn(move || {
                let _tell = tell;
                if let Ok(mut child) = taken.recv() {
                    child.kill();
                    gone_within(&mut child, LEAVE);
                }
            })?;
        Ok(Self { take, gone })
    }

    /// Returns when the child is gone, or after `limit`.
    fn end(self, child: P, limit: Duration) {
        let _ = self.take.send(child);
        let _ = self.gone.recv_timeout(limit);
    }
}

/// Ends the crawler, reads the `rest` of the pipe where there may be one, and commits. One that is there still holds its
/// sockets, and the commit may take long, so the crawler goes first.
///
/// It is killed in a thread of its own, and waited for no longer than `leave`: on a disk that stands still the call that
/// kills blocked for 18 s when it was timed, and by the length of whole runs for 40 (issue 118). Then the commit comes
/// while the process is still there.
fn close<P: Process>(
    mut child: P,
    ending: Ending<P>,
    result: Result<(), Fault>,
    leave: Duration,
    rest: impl FnOnce(Duration),
    commit: impl FnOnce(),
) {
    if matches!(result, Ok(()) | Err(Fault::Left)) {
        // It said it was done: let it leave by itself
        gone_within(&mut child, leave);
    }
    ending.end(child, leave);
    if matches!(result, Err(Fault::NotStarted | Fault::NotStopped)) {
        rest(leave);
    }
    commit();
}

#[cfg(target_os = "linux")]
fn halt_both(child: &mut Child) {
    child.halt_both();
}

/// Elsewhere the terminal halts both.
#[cfg(not(target_os = "linux"))]
fn halt_both(_: &mut Child) {}

fn gone_within(child: &mut impl Process, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if child.is_gone() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// An error in here says only that the crawler is gone, which the reader finds out as well.
///
/// Keeps the pipe open to the end: to the crawler, a closed one means that the keeper is gone.
fn write(mut to: impl Write, start: Start, asked: &Receiver<Ask>) {
    let mut put = |frame: &Frame| to.write_all(frame.bytes()).and_then(|()| to.flush());
    let Ok(frames) = start.frames() else { return };
    let mut waiting = Waiting::default();
    for frame in frames {
        if put(&frame).is_err() {
            return;
        }
        match asked.try_recv() {
            Ok(Ask::Stop) => {
                let _ = put(&pipe::stop());
                while asked.recv().is_ok() {}
                return;
            }
            // It takes a wish only behind the whole start message
            Ok(ask) => waiting.add(ask),
            Err(_) => {}
        }
    }
    // The keys and filters are not needed here any longer
    drop(start);
    loop {
        // Before each frame, so that a newer word overtakes what has not been said yet
        asked.try_iter().for_each(|ask| waiting.add(ask));
        let Some(frame) = waiting.next() else {
            match asked.recv() {
                Ok(ask) => waiting.add(ask),
                Err(_) => return,
            }
            continue;
        };
        if put(&frame).is_err() {
            return;
        }
    }
}

/// Says that the reader is done, also when a sink panics.
struct Over(Sender<Notice>, Result<(), Fault>);

impl Drop for Over {
    fn drop(&mut self) {
        let _ = self.0.send(Notice::Over(self.1));
    }
}

/// The sink, and what is counted before it. The keeper finishes it even while the reader is still
/// waiting for the pipe.
struct Desk<S> {
    sink: Arc<Mutex<Option<(S, Meter)>>>,
    slack: Slack,
    open: Open,
}

impl<S> Clone for Desk<S> {
    fn clone(&self) -> Self {
        Self {
            sink: self.sink.clone(),
            slack: self.slack.clone(),
            open: self.open.clone(),
        }
    }
}

impl<S: Sink> Desk<S> {
    fn new(sink: S, open: Open) -> Self {
        Self {
            sink: Arc::new(Mutex::new(Some((sink, Meter::default())))),
            slack: Slack::default(),
            open,
        }
    }

    /// Hands on a message that came in so many bytes.
    fn take(&self, message: ToKeeper, bytes: usize, now: Duration) -> Result<(), Fault> {
        match message {
            ToKeeper::Piece(piece) => self.open.piece(&piece).map_err(Fault::Message),
            ToKeeper::Fetched(how) => {
                let (what, file) = self.open.end(how).map_err(Fault::Message)?;
                self.hand(bytes, |sink, _| sink.fetched(what, file))
            }
            message => self.hand(bytes, |sink, meter| tell(sink, meter, message, now)),
        }
    }

    /// [`Fault::Died`] once the sink is finished.
    fn hand(&self, bytes: usize, tell: impl FnOnce(&mut S, &mut Meter)) -> Result<(), Fault> {
        let mut desk = self.sink.lock().map_err(|_| Fault::Died)?;
        let (sink, meter) = desk.as_mut().ok_or(Fault::Died)?;
        self.slack.busy(bytes);
        tell(sink, meter);
        self.slack.idle();
        Ok(())
    }

    /// Waits for a message that the sink is still busy with.
    fn finish(&self, limit: Duration) {
        // Poisoned is a sink that panicked: there is nothing to commit with
        let Ok(mut desk) = self.sink.lock() else {
            return;
        };
        if let Some((mut sink, meter)) = desk.take() {
            if meter.lost > 0 {
                sink.events_lost(meter.lost);
            }
            sink.finish(limit);
        }
    }
}

fn tell(sink: &mut impl Sink, meter: &mut Meter, message: ToKeeper, now: Duration) {
    match message {
        ToKeeper::Record(r, met) => sink.record(r, met),
        ToKeeper::Again(again) => sink.again(again),
        ToKeeper::Nodes(part) => sink.nodes(part),
        ToKeeper::NodesWhole => sink.nodes_whole(),
        ToKeeper::Refused(m) => sink.refused(m),
        ToKeeper::Count(c, more) => sink.count(c, more),
        ToKeeper::Figures(figures) => sink.figures(figures),
        ToKeeper::Shape(snapshot) => sink.shape(snapshot),
        ToKeeper::Kinds(kinds) => sink.kinds(kinds),
        ToKeeper::Event(e) => {
            if let Some(lost) = meter.take(now) {
                if lost > 0 {
                    sink.events_lost(lost);
                }
                sink.event(e);
            }
        }
        ToKeeper::Ready => sink.ready(),
        ToKeeper::Done | ToKeeper::NoSandbox | ToKeeper::Piece(_) | ToKeeper::Fetched(_) => {}
    }
}

fn read(mut from: impl Read, desk: &Desk<impl Sink>, mut over: Over) {
    let notify = over.0.clone();
    over.1 = listen(&mut from, desk, || {
        let _ = notify.send(Notice::Ready);
    });
}

/// Hands on what the crawler sends until it is done.
fn listen(from: &mut impl Read, desk: &Desk<impl Sink>, ready: impl Fn()) -> Result<(), Fault> {
    let begun = Instant::now();
    let mut decoder = Decoder::default();
    let mut buffer = vec![0; 64 << 10];
    let mut is_ready = false;
    // Since the last message that was handed on
    let mut bytes = 0;
    loop {
        let n = match from.read(&mut buffer) {
            Ok(0) => return Err(Fault::Died),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Fault::Died),
        };
        bytes += n;
        decoder.feed(&buffer[..n]);
        while let Some(message) = decoder.next().map_err(Fault::Message)? {
            match message {
                ToKeeper::Ready if !is_ready => {
                    is_ready = true;
                    ready();
                    desk.take(message, 0, begun.elapsed())?;
                }
                ToKeeper::NoSandbox if !is_ready => return Err(Fault::NoSandbox),
                // Also from one that was asked to stop before it had started
                ToKeeper::Done => return Ok(()),
                message
                    if is_ready && !matches!(message, ToKeeper::Ready | ToKeeper::NoSandbox) =>
                {
                    desk.take(message, std::mem::take(&mut bytes), begun.elapsed())?;
                }
                _ => return Err(Fault::Message(Bad::Order)),
            }
        }
    }
}

/// Lets so many events a minute and a day through, so that a crawler cannot wash the log away: with its two files of
/// 1 MiB, this takes months.
#[derive(Default)]
struct Meter {
    minute: u64,
    in_minute: u32,
    day: u64,
    in_day: u32,
    lost: u64,
}

impl Meter {
    const A_MINUTE: u32 = 6;
    const A_DAY: u32 = 200;

    /// None if this one is left out. Else how many were before it that nobody was told of yet.
    fn take(&mut self, now: Duration) -> Option<u64> {
        let minute = now.as_secs() / 60;
        if minute != self.minute {
            (self.minute, self.in_minute) = (minute, 0);
        }
        let day = minute / (24 * 60);
        if day != self.day {
            (self.day, self.in_day) = (day, 0);
        }
        if self.in_minute >= Self::A_MINUTE || self.in_day >= Self::A_DAY {
            self.lost += 1;
            return None;
        }
        self.in_minute += 1;
        self.in_day += 1;
        Some(std::mem::take(&mut self.lost))
    }
}

#[cfg(test)]
mod tests;
