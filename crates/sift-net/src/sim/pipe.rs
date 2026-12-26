//! A connection in memory: two pipes, each with its delay.

use super::Rng;
use crate::gate::Lost;
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep, sleep_until},
};

/// Bytes on the way in one direction before a writer waits, about what a real connection holds.
const WINDOW: usize = 64 * 1024;

/// The most one read gives: what one packet carries. A program must not take one read for one message.
const SEGMENT: u64 = 1380;

/// What came of a write at Sift's end.
pub(super) enum Wrote<'a> {
    Bytes(&'a [u8]),
    /// The connection is broken, and what was sent may end anywhere.
    Failed,
}

/// Writes down what Sift sends, unless the way out was lost since the connection opened.
type Recorder = Box<dyn Fn(Wrote) -> Result<(), Lost> + Send + Sync>;

/// One direction.
pub(super) struct Pipe {
    delay: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// What was written, and when it can be read.
    parts: VecDeque<(Instant, VecDeque<u8>)>,
    held: usize,
    /// The writer is done: when its end can be read.
    ended: Option<Instant>,
    /// The reader is gone.
    unread: bool,
    /// The connection failed, and how.
    broken: Option<io::ErrorKind>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    fn check(&self) -> io::Result<()> {
        match self.broken {
            None => Ok(()),
            Some(io::ErrorKind::NetworkDown) => Err(Lost.into()),
            Some(kind) => Err(kind.into()),
        }
    }

    fn wake(&mut self) {
        self.reader.take().into_iter().for_each(Waker::wake);
        self.writer.take().into_iter().for_each(Waker::wake);
    }
}

impl Pipe {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            delay,
            state: Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no panic while it was held")
    }

    /// Both ends fail from now on.
    pub(super) fn break_off(&self, how: io::ErrorKind) {
        let mut s = self.state();
        s.broken.get_or_insert(how);
        s.wake();
    }
}

/// One end of a connection. Dropping it closes both directions.
pub struct SimStream {
    read: Arc<Pipe>,
    write: Arc<Pipe>,
    timer: Pin<Box<Sleep>>,
    recorder: Option<Recorder>,
    rng: Rng,
}

impl SimStream {
    /// Ends the connection the hard way: the other end gets an error, and what was on its way is gone.
    pub fn reset(self) {
        for pipe in [&self.read, &self.write] {
            pipe.break_off(io::ErrorKind::ConnectionReset);
        }
    }
}

/// Sift's end, whose writes are recorded, and the peer's end.
pub(super) fn pair(
    there: Duration,
    back: Duration,
    recorder: Recorder,
    mut rng: Rng,
) -> (SimStream, SimStream, [Weak<Pipe>; 2]) {
    let (out, home) = (Pipe::new(there), Pipe::new(back));
    let weak = [Arc::downgrade(&out), Arc::downgrade(&home)];
    let mut end = |read: &Arc<Pipe>, write: &Arc<Pipe>, recorder| SimStream {
        read: read.clone(),
        write: write.clone(),
        timer: Box::pin(sleep_until(Instant::now())),
        recorder,
        rng: Rng::new(rng.number()),
    };
    let near = end(&home, &out, Some(recorder));
    let far = end(&out, &home, None);
    (near, far, weak)
}

impl AsyncRead for SimStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pipe = self.read.clone();
        let due = {
            let mut s = pipe.state();
            s.check()?;
            let now = Instant::now();
            let mut most = buf.remaining();
            if s.parts.front().is_some_and(|(at, _)| *at <= now) {
                most = most.min(1 + self.rng.below(SEGMENT) as usize);
            }
            let mut left = most;
            while left > 0
                && let Some((at, part)) = s.parts.front_mut()
                && *at <= now
            {
                let n = part.len().min(left);
                part.drain(..n).for_each(|b| buf.put_slice(&[b]));
                if part.is_empty() {
                    s.parts.pop_front();
                }
                left -= n;
                s.held -= n;
                s.writer.take().into_iter().for_each(Waker::wake);
            }
            if left < most || most == 0 {
                return Poll::Ready(Ok(()));
            }
            let due = s.parts.front().map(|p| p.0).or(s.ended);
            if s.parts.is_empty() && s.ended.is_some_and(|at| at <= now) {
                return Poll::Ready(Ok(()));
            }
            s.reader = Some(cx.waker().clone());
            due
        };
        if let Some(at) = due {
            self.timer.as_mut().reset(at);
            // Registers the waker; the time has not come, or the bytes would have been read above
            if self.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
}

impl AsyncWrite for SimStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let pipe = self.write.clone();
        let mut s = pipe.state();
        let broken = s.check().err();
        if let Some(e) = broken.or_else(|| s.unread.then(|| io::ErrorKind::BrokenPipe.into())) {
            // The answer changes nothing any more, and the peer's end has no recorder
            self.recorder
                .iter()
                .for_each(|record| _ = record(Wrote::Failed));
            return Poll::Ready(Err(e));
        }
        // Closed by the writer itself: no excuse for half a message
        if s.ended.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let free = WINDOW - s.held;
        if free == 0 {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        // Often less than was given, as a busy system does
        let n = data
            .len()
            .min(free)
            .min(1 + self.rng.below(16 * SEGMENT) as usize);
        // First, and with the pipe held: what is not written down does not leave
        if let Some(record) = &self.recorder {
            record(Wrote::Bytes(&data[..n])).map_err(io::Error::from)?;
        }
        let at = Instant::now() + pipe.delay;
        s.parts.push_back((at, data[..n].iter().copied().collect()));
        s.held += n;
        s.reader.take().into_iter().for_each(Waker::wake);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.write.state().check())
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.write.state();
        s.check()?;
        let at = Instant::now() + self.write.delay;
        s.ended.get_or_insert(at);
        s.wake();
        Poll::Ready(Ok(()))
    }
}

impl Drop for SimStream {
    fn drop(&mut self) {
        let at = Instant::now() + self.write.delay;
        let mut s = self.write.state();
        // Whoever closed before it broke has no excuse for half a message
        let broken = s.broken.is_some() && s.ended.is_none();
        s.ended.get_or_insert(at);
        s.wake();
        drop(s);
        if broken && let Some(record) = &self.recorder {
            _ = record(Wrote::Failed);
        }
        let mut s = self.read.state();
        s.unread = true;
        s.wake();
    }
}
