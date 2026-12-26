//! A connection in memory: two pipes, each with its delay.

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

type Recorder = Box<dyn Fn(&[u8]) + Send + Sync>;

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
    broken: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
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

    /// The way out is gone: both ends fail from now on.
    pub(super) fn break_off(&self) {
        let mut s = self.state();
        s.broken = true;
        s.wake();
    }
}

/// One end of a connection. Dropping it closes both directions.
pub struct SimStream {
    read: Arc<Pipe>,
    write: Arc<Pipe>,
    timer: Pin<Box<Sleep>>,
    recorder: Option<Recorder>,
}

/// Sift's end, whose writes are recorded, and the peer's end.
pub(super) fn pair(
    there: Duration,
    back: Duration,
    recorder: Recorder,
) -> (SimStream, SimStream, [Weak<Pipe>; 2]) {
    let (out, home) = (Pipe::new(there), Pipe::new(back));
    let weak = [Arc::downgrade(&out), Arc::downgrade(&home)];
    let end = |read: &Arc<Pipe>, write: &Arc<Pipe>, recorder| SimStream {
        read: read.clone(),
        write: write.clone(),
        timer: Box::pin(sleep_until(Instant::now())),
        recorder,
    };
    let near = end(&home, &out, Some(recorder));
    (near, end(&out, &home, None), weak)
}

fn broken() -> Poll<io::Result<()>> {
    Poll::Ready(Err(crate::gate::Lost.into()))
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
            if s.broken {
                return broken();
            }
            let now = Instant::now();
            // The buffer may hold bytes from before
            let had = buf.filled().len();
            while buf.remaining() > 0
                && let Some((at, part)) = s.parts.front_mut()
                && *at <= now
            {
                let n = part.len().min(buf.remaining());
                part.drain(..n).for_each(|b| buf.put_slice(&[b]));
                if part.is_empty() {
                    s.parts.pop_front();
                }
                s.held -= n;
                s.writer.take().into_iter().for_each(Waker::wake);
            }
            if buf.filled().len() > had || buf.remaining() == 0 {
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
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.write.state();
        if s.broken {
            return Poll::Ready(Err(crate::gate::Lost.into()));
        }
        if s.unread || s.ended.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = data.len().min(WINDOW - s.held);
        if n == 0 && !data.is_empty() {
            s.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let at = Instant::now() + self.write.delay;
        s.parts.push_back((at, data[..n].iter().copied().collect()));
        s.held += n;
        s.reader.take().into_iter().for_each(Waker::wake);
        drop(s);
        if let Some(record) = &self.recorder {
            record(&data[..n]);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write.state().broken {
            return broken();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.write.state();
        if s.broken {
            return broken();
        }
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
        s.ended.get_or_insert(at);
        s.wake();
        drop(s);
        let mut s = self.read.state();
        s.unread = true;
        s.wake();
    }
}
