//! The crawler's end of the pipe (SPEC 3).
//!
//! ```text
//! listener thread   reads the start message, then waits for "stop" or for the keeper to be gone
//! this thread       runs the crawl
//! writer thread     writes what the crawl hands to its Outbox
//! ```
//!
//! The keeper is gone when the pipe from it ends, whatever ended it: the system closes a dead process's end on every
//! platform. The crawl then has [`GRACE`] to end by itself.

use sift_core::{
    caught,
    mark::Mark,
    pipe::{
        Again, Counter, Event, Fetched, Gather, Heard, MAX_RECORD, Met, Start, ToKeeper, Unchecked,
        Wanted,
        frame::{Bad, Decoder, Frame, TooLong},
        nodes_frames,
    },
    record::Record,
    shape::{Figures, Kinds, Snapshot},
};
use sift_net::direct::Leave;
use sift_sys::sandbox::Held;
use sift_wire::http::Day;
use std::{
    fmt,
    future::Future,
    io::{self, Read, Write},
    panic,
    process::{self, ExitCode},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::Instant,
};

/// How long the crawler may outlive its keeper.
pub const GRACE: Duration = Duration::from_secs(5);
/// Messages waiting to be written (SPEC 8.2), and their bytes. One of the longest always fits.
const QUEUE: usize = 1024;
const QUEUE_BYTES: usize = 32 << 20;
const _: () = assert!(MAX_RECORD + 1024 < QUEUE_BYTES);

/// Why something was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotSent {
    /// The record is over the cap of the pipe. That is a cap like any other: the torrent is refused.
    TooLong,
    /// The keeper is gone.
    Gone,
}

impl From<TooLong> for NotSent {
    fn from(_: TooLong) -> Self {
        Self::TooLong
    }
}

/// Each with its share of the bytes, which is given back once it is written.
pub(crate) type Frames = mpsc::Receiver<(Frame, OwnedSemaphorePermit)>;

/// Takes what is to go to the keeper. When the keeper is slow and the queue is full, each of these waits; nothing that
/// was accepted is dropped.
#[derive(Clone)]
pub struct Outbox {
    queue: mpsc::Sender<(Frame, OwnedSemaphorePermit)>,
    room: Arc<Semaphore>,
}

impl Outbox {
    pub(crate) fn new(messages: usize, bytes: usize) -> (Self, Frames) {
        let (queue, frames) = mpsc::channel(messages);
        let room = Arc::new(Semaphore::new(bytes));
        (Self { queue, room }, frames)
    }

    /// A torrent the filter let through.
    pub async fn record(&self, record: Record, met: Met) -> Result<(), NotSent> {
        let message = ToKeeper::Record(record, met);
        let frame = message.frame();
        if let (Err(TooLong), ToKeeper::Record(record, _)) = (&frame, message) {
            record.wipe();
        }
        self.put(frame?).await
    }

    /// One it did not, or that is over a cap, `TooLong` above included. [`Mark::both`] is all that is left of it.
    pub async fn refused(&self, marks: [Mark; 2]) -> Result<(), NotSent> {
        for mark in marks {
            self.send(ToKeeper::Refused(mark)).await?;
        }
        Ok(())
    }

    /// Add up first and call this now and then: it waits as the others do, and the stages that send packets must not.
    pub async fn count(&self, counter: Counter, more: u32) -> Result<(), NotSent> {
        self.send(ToKeeper::Count(counter, more)).await
    }

    /// Stored torrents that were samples again.
    pub async fn again(&self, met: Again) -> Result<(), NotSent> {
        self.send(ToKeeper::Again(met)).await
    }

    /// The next `nodes.bin`.
    pub async fn nodes(&self, cache: &[u8]) -> Result<(), NotSent> {
        for frame in nodes_frames(cache) {
            self.put(frame).await?;
        }
        Ok(())
    }

    pub async fn figures(&self, figures: Figures) -> Result<(), NotSent> {
        self.send(ToKeeper::Figures(figures)).await
    }

    pub async fn shape(&self, snapshot: Snapshot) -> Result<(), NotSent> {
        self.send(ToKeeper::Shape(snapshot)).await
    }

    pub async fn kinds(&self, kinds: Kinds) -> Result<(), NotSent> {
        self.send(ToKeeper::Kinds(kinds)).await
    }

    pub async fn event(&self, event: Event) -> Result<(), NotSent> {
        self.send(ToKeeper::Event(event)).await
    }

    /// The file that was asked for, or why there is none.
    pub async fn fetched(&self, file: Result<Unchecked, Fetched>) -> Result<(), NotSent> {
        match file {
            Ok(file) => {
                for frame in file.frames() {
                    self.put(frame).await?;
                }
                Ok(())
            }
            Err(why) => self.send(ToKeeper::Fetched(why)).await,
        }
    }

    async fn send(&self, message: ToKeeper) -> Result<(), NotSent> {
        self.put(message.frame()?).await
    }

    async fn put(&self, frame: Frame) -> Result<(), NotSent> {
        let bytes = u32::try_from(frame.bytes().len()).map_err(|_| NotSent::TooLong)?;
        let room = self.room.clone().acquire_many_owned(bytes);
        let room = room.await.map_err(|_| NotSent::Gone)?;
        let sent = self.queue.send((frame, room)).await;
        sent.map_err(|_| NotSent::Gone)
    }
}

/// Tells when to stop, and in `direct` mode whether packets may leave.
#[derive(Clone)]
pub struct Stopping(watch::Receiver<bool>, Leave);

impl Stopping {
    /// Returns once the crawl should end: no more packets, then hand over what is there (SPEC 8.2).
    pub async fn wait(&mut self) {
        // An error means that the listener is gone, and with it the keeper
        let _ = self.0.wait_for(|stop| *stop).await;
    }

    /// For [`way_out::open`](crate::way_out::open).
    pub fn leave(&self) -> Leave {
        self.1.clone()
    }
}

/// The files the keeper asks for. It waits for the answer to one before it asks for another.
pub struct Wishes(mpsc::Receiver<Wish>);

type Wish = (Wanted, Option<Day>);

impl Wishes {
    /// None once the keeper is gone.
    pub async fn next(&mut self) -> Option<Wish> {
        self.0.recv().await
    }
}

/// Why the crawler ended before its time.
#[derive(Debug)]
pub enum End {
    /// The keeper is gone.
    Gone,
    /// The start message was wrong.
    Start(Bad),
    /// The system gave no thread or timer.
    System(io::Error),
}

impl fmt::Display for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gone => f.write_str("the keeper is gone"),
            Self::Start(bad) => write!(f, "the start message was wrong: {bad:?}"),
            Self::System(e) => write!(f, "the system refused: {}", e.kind()),
        }
    }
}

impl std::error::Error for End {}

/// The whole life of the crawler process, over its standard input and output.
///
/// `sandbox` is what [`sift_sys::sandbox::enter`] said. Without one nothing is read, and the keeper is told why.
pub fn process<F: Future<Output = ()>>(
    sandbox: io::Result<Held>,
    crawl: impl FnOnce(Start, Outbox, Stopping, Wishes) -> F,
) -> ExitCode {
    // A panic message can hold what a stranger sent, and an abort can leave a memory dump with all of it on the disk
    // (SPEC 4.1). So a panic, in any thread, only ends the process, and the keeper sees that it is gone. One in the filter
    // refuses the torrent that was being read, and is as silent (4.9).
    panic::set_hook(Box::new(|_| {
        if !caught::excused() {
            process::exit(101);
        }
    }));
    let Ok(held) = sandbox else {
        let none = ToKeeper::NoSandbox.frame().expect("an empty body fits");
        // Where it cannot be written the keeper is gone
        let _ = put(&mut io::stdout(), &none);
        return ExitCode::FAILURE;
    };
    let crawl = async |start, out: Outbox, stopping, wishes| {
        if held == Held::WithoutLandlock {
            // A keeper that is gone is noticed elsewhere
            let _ = out.event(Event::NoLandlock).await;
        }
        crawl(start, out, stopping, wishes).await;
    };
    let leave = || process::exit(1);
    // The reason has nowhere to go: the keeper is gone, or knows
    match run(io::stdin(), io::stdout(), leave, crawl) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Speaks with the keeper over `input` and `output` and runs `crawl` in between.
///
/// `leave` is called from another thread when the keeper is gone and the crawl did not end within [`GRACE`]. It has to
/// end the process.
fn run<F: Future<Output = ()>>(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    leave: impl FnOnce() + Send + 'static,
    crawl: impl FnOnce(Start, Outbox, Stopping, Wishes) -> F,
) -> Result<(), End> {
    let (started, start) = oneshot::channel();
    let (stop, stopping) = watch::channel(false);
    let (wish, wishes) = mpsc::channel(1);
    let (may, allowed) = watch::channel(None);
    thread::Builder::new()
        .name("listener".to_owned())
        .spawn(move || {
            listen(input, started, &stop, &may, &wish);
            thread::sleep(GRACE);
            leave();
        })
        .map_err(End::System)?;

    let start = match start.blocking_recv() {
        Ok(Ok(start)) => start,
        Ok(Err(bad)) => return Err(End::Start(bad)),
        Err(_) => return Err(End::Gone),
    };

    let (out, frames) = Outbox::new(QUEUE, QUEUE_BYTES);
    let writer = thread::Builder::new()
        .name("writer".to_owned())
        .spawn(move || write(output, frames))
        .map_err(End::System)?;

    if let Some(start) = start {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(End::System)?;
        runtime.block_on(async {
            // A keeper that is gone already is noticed below
            let _ = out.send(ToKeeper::Ready).await;
            let stopping = Stopping(stopping, allowed);
            crawl(*start, out.clone(), stopping, Wishes(wishes)).await;
        });
        // This ends the tasks that were left, and with them their outboxes. A thread that still reads a dict is not waited for,
        // as `drop` would: it has nobody to tell, and ends with the process
        runtime.shutdown_background();
    }
    drop(out);

    // Only now is it certain that nothing follows
    let mut output = writer.join().ok().flatten().ok_or(End::Gone)?;
    let done = ToKeeper::Done.frame().expect("an empty body fits");
    put(&mut output, &done).map_err(|_| End::Gone)
}

type Started = oneshot::Sender<Result<Option<Box<Start>>, Bad>>;

/// Hands over the start message (none when asked to stop before it was whole), then sets `stop` when the keeper says so.
/// Whether packets may leave goes to `may`. Returns when the keeper is gone.
fn listen(
    mut input: impl Read,
    started: Started,
    stop: &watch::Sender<bool>,
    may: &watch::Sender<Option<Instant>>,
    wish: &mpsc::Sender<Wish>,
) {
    let mut started = Some(started);
    let mut decoder = Decoder::default();
    let mut gather = Gather::default();
    let mut buffer = vec![0; 64 << 10];
    let bad = 'gone: loop {
        let n = match input.read(&mut buffer) {
            Ok(0) => break None,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break None,
        };
        decoder.feed(&buffer[..n]);
        loop {
            let heard = match decoder.next() {
                Ok(Some(message)) => gather.take(message),
                Ok(None) => break,
                Err(bad) => Err(bad),
            };
            let start = match heard {
                Ok(Heard::More) => continue,
                Ok(Heard::Start(start)) => Some(Box::new(start)),
                Ok(Heard::MayLeave(left)) => {
                    may.send_replace((!left.is_zero()).then(|| Instant::now() + left));
                    continue;
                }
                Ok(Heard::Fetch(what, day)) => match wish.try_send((what, day)) {
                    Err(mpsc::error::TrySendError::Full(_)) => break 'gone Some(Bad::Order),
                    // Also when the crawl is over and takes none
                    _ => continue,
                },
                Ok(Heard::Stop) => {
                    stop.send_replace(true);
                    None
                }
                Err(bad) => break 'gone Some(bad),
            };
            match started.take() {
                Some(started) => drop(started.send(Ok(start))),
                None if start.is_some() => break 'gone Some(Bad::Order),
                None => {}
            }
        }
    };
    may.send_replace(None);
    // A keeper that makes no sense is as good as gone
    stop.send_replace(true);
    if let (Some(started), Some(bad)) = (started, bad) {
        let _ = started.send(Err(bad));
    }
}

/// Writes until every outbox is dropped, and gives the pipe back. None when the keeper stopped reading: the queue is
/// dropped then, so nobody waits on it any longer.
fn write<W: Write>(mut output: W, mut frames: Frames) -> Option<W> {
    while let Some((frame, _room)) = frames.blocking_recv() {
        put(&mut output, &frame).ok()?;
    }
    Some(output)
}

fn put(output: &mut impl Write, frame: &Frame) -> io::Result<()> {
    output.write_all(frame.bytes())?;
    output.flush()
}

#[cfg(test)]
mod tests;
