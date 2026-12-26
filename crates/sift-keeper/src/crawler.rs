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
//! * only the reader and the writer wait for the crawler without a limit, and nothing waits for those two: a killed process
//!   can take many seconds to go (Windows, measured: up to 25), and one that was taken over may have handed its end of the
//!   pipe to another;
//! * its standard error goes nowhere: a panic message can quote what a stranger sent.

use sift_core::{
    mark::Mark,
    pipe::{
        self, Counter, Event, Start, ToKeeper,
        frame::{Bad, Decoder, Frame},
    },
    record::Record,
};
use std::{
    fmt,
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// Where the crawler's messages go: the store, the do-not-fetch set, the statistics and the log. Called from one
/// thread at a time. Taking long is fine: the crawler waits.
pub trait Sink: Send + 'static {
    fn record(&mut self, record: Record);
    fn refused(&mut self, mark: Mark);
    /// `more` is the crawler's word: add it so that it cannot overflow.
    fn count(&mut self, counter: Counter, more: u32);
    fn event(&mut self, event: Event);
    /// So many events were left out, because they came too fast.
    fn events_lost(&mut self, number: u64);
    /// Nothing more will come, however the crawler ended: commit. Called once.
    fn finish(&mut self);
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From the start of the process until the start message, filters included, was read.
    pub start: Duration,
    /// From the request to stop until the crawler has ended: 2 s for its connections and the rest for handing over
    /// what it holds (SPEC 8.2).
    pub stop: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            start: Duration::from_secs(120),
            stop: Duration::from_secs(10),
        }
    }
}

/// How long a crawler may take to end once it said it is done, and how long the keeper goes on reading what is still in
/// the pipe of one that was killed.
const LEAVE: Duration = Duration::from_secs(2);

/// Why the crawler ended when nobody asked it to, or not as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// It ended by itself, in order.
    Left,
    /// It was gone from one moment to the next: a crash, or something killed it.
    Died,
    /// It sent something that is no message, and was killed.
    Message(Bad),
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

enum Notice {
    Ready,
    Stop,
    /// The pipe from the crawler has ended, or is not worth reading any further.
    Over(Result<(), Fault>),
}

/// Asks the crawler to stop, from any thread. Asking twice changes nothing.
#[derive(Clone)]
pub struct Stopper(Sender<Notice>);

impl Stopper {
    pub fn stop(&self) {
        // The other end is gone when the crawler is: nothing left to stop
        let _ = self.0.send(Notice::Stop);
    }
}

pub struct Crawler {
    notices: Receiver<Notice>,
    notify: Sender<Notice>,
}

impl Default for Crawler {
    fn default() -> Self {
        let (notify, notices) = mpsc::channel();
        Self { notices, notify }
    }
}

impl Crawler {
    pub fn stopper(&self) -> Stopper {
        Stopper(self.notify.clone())
    }

    /// Runs `program` as the crawler until it has ended. `Ok(Ok(()))` is a crawler that was asked to stop and did.
    ///
    /// The start message goes through the pipe and nowhere else: arguments and environment can be read by other
    /// programs.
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
        let mut command = Command::new(program);
        command
            .arg(argument)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        apart(&mut command);
        let mut child = Process(command.spawn()?);
        let (Some(to), Some(from)) = (child.0.stdin.take(), child.0.stdout.take()) else {
            return Err(NotRun::System(io::ErrorKind::BrokenPipe.into()));
        };

        let (ask, asked) = mpsc::channel();
        thread::Builder::new()
            .name("to crawler".to_owned())
            .spawn(move || write(to, start, &asked))?;
        let desk = Desk::new(sink);
        let (over, at) = (Over(self.notify.clone(), Err(Fault::Died)), desk.clone());
        thread::Builder::new()
            .name("from crawler".to_owned())
            .spawn(move || read(from, &at, over))?;

        let result = self.watch(&ask, limits);
        match result {
            // It said it was done: let it leave by itself
            Ok(()) | Err(Fault::Left) => {
                child.gone_within(LEAVE);
            }
            Err(fault) => {
                child.kill();
                if matches!(fault, Fault::NotStarted | Fault::NotStopped) {
                    self.over_within(LEAVE);
                }
            }
        }
        desk.finish();
        // Dropping the child kills what is left of it
        Ok(result)
    }

    /// Waits for the end, asking for it when told to.
    fn watch(&self, ask: &Sender<()>, limits: Limits) -> Result<(), Fault> {
        let mut deadline = Some(Instant::now() + limits.start);
        let mut late = Fault::NotStarted;
        loop {
            let notice = match deadline {
                Some(d) => self
                    .notices
                    .recv_timeout(d.saturating_duration_since(Instant::now())),
                None => self
                    .notices
                    .recv()
                    .map_err(|_| RecvTimeoutError::Disconnected),
            };
            match notice {
                Ok(Notice::Ready) if late == Fault::NotStarted => deadline = None,
                Ok(Notice::Ready) => {}
                Ok(Notice::Stop) => {
                    if late == Fault::NotStarted {
                        late = Fault::NotStopped;
                        deadline = Some(Instant::now() + limits.stop);
                        let _ = ask.send(());
                    }
                }
                Ok(Notice::Over(Ok(()))) if late == Fault::NotStarted => return Err(Fault::Left),
                Ok(Notice::Over(result)) => return result,
                Err(_) => return Err(late),
            }
        }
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

/// On Windows the crawler gets a console of its own, without a window: it cannot write to the terminal, Ctrl+C there does
/// not reach it, and a keeper without a console does not make one appear. Elsewhere it stays in the keeper's group, so
/// that Ctrl+Z halts both, and it leaves Ctrl+C to the keeper by itself.
fn apart(program: &mut Command) {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(program, CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = program;
}

/// Killed when it is dropped, so that no way out of this file leaves a crawler behind.
struct Process(Child);

impl Process {
    fn gone_within(&mut self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            match self.0.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                _ => return false,
            }
        }
    }

    fn kill(&mut self) {
        // An error says that it is gone already
        let _ = self.0.kill();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.kill();
        // Collects what Unix keeps of it. Where it takes longer, the keeper is about to end as well.
        self.gone_within(Duration::from_millis(500));
    }
}

/// An error in here says only that the crawler is gone, which the reader finds out as well.
///
/// Keeps the pipe open to the end: to the crawler, a closed one means that the keeper is gone.
fn write(mut to: impl Write, start: Start, asked: &Receiver<()>) {
    let mut put = |frame: &Frame| to.write_all(frame.bytes()).and_then(|()| to.flush());
    let Ok(frames) = start.frames() else { return };
    for frame in frames {
        if put(&frame).is_err() {
            return;
        }
        if asked.try_recv().is_ok() {
            let _ = put(&pipe::stop());
            let _ = asked.recv();
            return;
        }
    }
    // The keys and filters are not needed here any longer
    drop(start);
    while asked.recv().is_ok() {
        if put(&pipe::stop()).is_err() {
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
struct Desk<S>(Arc<Mutex<Option<(S, Meter)>>>);

impl<S> Clone for Desk<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S: Sink> Desk<S> {
    fn new(sink: S) -> Self {
        Self(Arc::new(Mutex::new(Some((sink, Meter::default())))))
    }

    /// False once it is finished.
    fn take(&self, message: ToKeeper, now: Duration) -> bool {
        let Ok(mut desk) = self.0.lock() else {
            return false;
        };
        let Some((sink, meter)) = desk.as_mut() else {
            return false;
        };
        match message {
            ToKeeper::Record(r) => sink.record(r),
            ToKeeper::Refused(m) => sink.refused(m),
            ToKeeper::Count(c, more) => sink.count(c, more),
            ToKeeper::Event(e) => {
                let (pass, lost) = meter.take(now);
                if lost > 0 {
                    sink.events_lost(lost);
                }
                if pass {
                    sink.event(e);
                }
            }
            ToKeeper::Ready | ToKeeper::Done => {}
        }
        true
    }

    /// Waits for a message that the sink is still busy with.
    fn finish(&self) {
        // Poisoned is a sink that panicked: there is nothing to commit with
        let Ok(mut desk) = self.0.lock() else { return };
        if let Some((mut sink, meter)) = desk.take() {
            if meter.lost > 0 {
                sink.events_lost(meter.lost);
            }
            sink.finish();
        }
    }
}

fn read(mut from: impl Read, desk: &Desk<impl Sink>, mut over: Over) {
    let notify = over.0.clone();
    over.1 = listen(&mut from, desk, || drop(notify.send(Notice::Ready)));
}

/// Hands on what the crawler sends until it is done.
fn listen(from: &mut impl Read, desk: &Desk<impl Sink>, ready: impl Fn()) -> Result<(), Fault> {
    let begun = Instant::now();
    let mut decoder = Decoder::default();
    let mut buffer = vec![0; 64 << 10];
    let mut is_ready = false;
    loop {
        let n = match from.read(&mut buffer) {
            Ok(0) => return Err(Fault::Died),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Fault::Died),
        };
        decoder.feed(&buffer[..n]);
        while let Some(message) = decoder.next().map_err(Fault::Message)? {
            match message {
                ToKeeper::Ready if !is_ready => {
                    is_ready = true;
                    ready();
                }
                // Also from one that was asked to stop before it had started
                ToKeeper::Done => return Ok(()),
                message if is_ready && message != ToKeeper::Ready => {
                    if !desk.take(message, begun.elapsed()) {
                        return Err(Fault::Died);
                    }
                }
                _ => return Err(Fault::Message(Bad::Order)),
            }
        }
    }
}

/// Lets so many events a minute through, so that a crawler cannot wash the log away.
#[derive(Default)]
struct Meter {
    minute: u64,
    passed: u32,
    lost: u64,
}

impl Meter {
    const EVENTS: u32 = 60;

    /// Whether this one passes, and how many were left out before it that nobody was told of yet.
    fn take(&mut self, now: Duration) -> (bool, u64) {
        let minute = now.as_secs() / 60;
        let mut lost = 0;
        if minute != self.minute {
            lost = std::mem::take(&mut self.lost);
            *self = Self {
                minute,
                ..Self::default()
            };
        }
        let pass = self.passed < Self::EVENTS;
        if pass {
            self.passed += 1;
        } else {
            self.lost += 1;
        }
        (pass, lost)
    }
}

#[cfg(test)]
mod tests;
