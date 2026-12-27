use super::*;
use sift_core::{
    pipe::{Settings, fetch, stop},
    testkit,
};
use std::{
    io::{PipeReader, PipeWriter, pipe},
    sync::atomic::{AtomicU32, Ordering},
};

const SHORT: Duration = Duration::from_millis(300);

fn record(size: u32) -> Record {
    testkit::record(&"x".repeat(1000), size)
}

/// A crawler in a thread of its own, and the keeper's ends of its two pipes.
fn crawler<F: Future<Output = ()>>(
    crawl: impl FnOnce(Start, Outbox, Stopping, Wishes) -> F + Send + 'static,
) -> (PipeWriter, PipeReader, thread::JoinHandle<Result<(), End>>) {
    let (input, to) = pipe().unwrap();
    let (from, output) = pipe().unwrap();
    let run = move || run(input, output, || {}, crawl);
    (to, from, thread::spawn(run))
}

fn send_start(to: &mut PipeWriter) {
    for f in Start::new(Settings::default()).frames().unwrap() {
        to.write_all(f.bytes()).unwrap();
    }
}

fn hear(from: &mut PipeReader) -> Vec<ToKeeper> {
    let mut bytes = Vec::new();
    from.read_to_end(&mut bytes).unwrap();
    let mut d = Decoder::default();
    d.feed(&bytes);
    std::iter::from_fn(|| d.next().unwrap()).collect()
}

#[test]
fn it_says_ready_first_and_done_last() {
    let (mut to, mut from, end) = crawler(async |_start, out, mut stopping: Stopping, _| {
        stopping.wait().await;
        out.event(Event::WayOutLost).await.unwrap();
        out.count(Counter::PeersTried, 3).await.unwrap();
        // Of a task that outlives the crawl nothing may follow "done"
        tokio::spawn(async move {
            loop {
                tokio::task::yield_now().await;
                let _ = &out;
            }
        });
    });
    send_start(&mut to);
    to.write_all(stop().bytes()).unwrap();
    let want = [
        ToKeeper::Ready,
        ToKeeper::Event(Event::WayOutLost),
        ToKeeper::Count(Counter::PeersTried, 3),
        ToKeeper::Done,
    ];
    assert_eq!(hear(&mut from), want);
    assert!(end.join().unwrap().is_ok());
}

#[test]
fn a_stop_before_the_start_message_is_whole_ends_it_in_order() {
    let (mut to, mut from, end) = crawler(async |_, _, _, _| panic!("nothing to crawl with"));
    to.write_all(stop().bytes()).unwrap();
    assert_eq!(hear(&mut from), [ToKeeper::Done]);
    assert!(end.join().unwrap().is_ok());
}

#[test]
fn without_a_keeper_or_with_a_wrong_start_message_nothing_is_crawled() {
    let crawl = async |_, _, _, _| panic!("must not run");
    let (to, _from, end) = crawler(crawl);
    drop(to);
    let end = end.join().unwrap().unwrap_err();
    assert!(matches!(end, End::Gone), "{end}");

    let (mut to, _from, end) = crawler(crawl);
    to.write_all(&[9; 9]).unwrap();
    let end = end.join().unwrap().unwrap_err();
    assert!(matches!(end, End::Start(Bad::Kind)), "{end}");
}

#[test]
fn a_keeper_that_goes_or_repeats_itself_stops_the_crawl() {
    for repeat in [false, true] {
        let (mut to, from, end) = crawler(async |_, out: Outbox, mut stopping: Stopping, _| {
            stopping.wait().await;
            // Soon nobody takes it any longer, and this must not wait for ever
            while out.record(record(1)).await != Err(NotSent::Gone) {}
        });
        send_start(&mut to);
        if repeat {
            send_start(&mut to);
        }
        drop(from);
        let open = repeat.then_some(to);
        assert!(matches!(end.join().unwrap(), Err(End::Gone)));
        drop(open);
    }
}

/// Issue #14: the crawler waits when the pipe is full, and drops no accepted record.
#[test]
fn a_full_pipe_makes_the_crawl_wait_and_loses_nothing() {
    const ALL: u32 = 3 * QUEUE as u32;
    static SENT: AtomicU32 = AtomicU32::new(0);
    let (mut to, mut from, end) = crawler(async |_, out: Outbox, _, _| {
        for n in 0..ALL {
            out.record(record(n)).await.unwrap();
            SENT.fetch_add(1, Ordering::SeqCst);
        }
    });
    send_start(&mut to);
    // Until it stands still
    let mut before = u32::MAX;
    while before != SENT.load(Ordering::SeqCst) || before == 0 {
        before = SENT.load(Ordering::SeqCst);
        thread::sleep(SHORT);
    }
    assert!((QUEUE as u32..ALL).contains(&before), "{before}");

    let mut want: Vec<_> = (0..ALL).map(|n| ToKeeper::Record(record(n))).collect();
    want.insert(0, ToKeeper::Ready);
    want.push(ToKeeper::Done);
    assert!(hear(&mut from) == want);
    assert!(end.join().unwrap().is_ok());
}

fn block_on(future: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(future);
}

#[test]
fn the_queue_is_bounded_in_bytes_too() {
    block_on(queue_bounded_in_bytes());
}

async fn queue_bounded_in_bytes() {
    let len = ToKeeper::Record(record(1)).frame().unwrap().bytes().len();
    let (out, mut frames) = Outbox::new(QUEUE, 2 * len);
    out.record(record(1)).await.unwrap();
    out.record(record(2)).await.unwrap();
    let third = tokio::time::timeout(SHORT, out.record(record(3)));
    assert!(third.await.is_err());
    // Given up while it waited, so it is not in the queue; the next one is
    drop(frames.recv().await);
    out.record(record(4)).await.unwrap();
    let mut sizes = Vec::new();
    while let Ok((frame, _)) = frames.try_recv() {
        let mut d = Decoder::default();
        d.feed(frame.bytes());
        if let Ok(Some(ToKeeper::Record(r))) = d.next() {
            sizes.push(r.derived.total);
        }
    }
    assert_eq!(sizes, [2, 4]);
}

/// Else what waits in the pipe would come on top of what the queue may hold.
#[test]
fn room_is_given_back_only_once_it_is_written() {
    struct Looks(Arc<Semaphore>, usize);
    impl Write for Looks {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            assert_eq!(self.0.available_permits(), self.1 - bytes.len());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    const ALL: usize = 10_000;
    let (out, frames) = Outbox::new(1, ALL);
    let room = out.room.clone();
    block_on(async { out.record(record(1)).await.unwrap() });
    drop(out);
    assert!(write(Looks(room.clone(), ALL), frames).is_some());
    assert_eq!(room.available_permits(), ALL);
}

#[test]
fn a_record_that_is_too_long_is_given_back_as_such() {
    block_on(async {
        let (out, _frames) = Outbox::new(1, 10_000);
        let mut r = record(1);
        r.name = "x".repeat(5000);
        assert_eq!(out.record(r).await, Err(NotSent::TooLong));
        // One within every limit but that of the pipe. Nothing of it was queued
        let mut r = record(1);
        let path = "x".repeat(1024);
        r.files[0].path = [path.as_str(); 32].join("/");
        r.files = vec![r.files[0].clone(); 512];
        assert_eq!(out.record(r).await, Err(NotSent::TooLong));
        assert_eq!(out.room.available_permits(), 10_000);
    });
}

/// A pipe that a signal interrupts, and that breaks in the end.
struct Interrupted(u8);

impl Read for Interrupted {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0 += 1;
        Err(match self.0 {
            1 => io::ErrorKind::Interrupted.into(),
            _ => io::ErrorKind::ConnectionReset.into(),
        })
    }
}

#[test]
fn a_broken_pipe_counts_as_a_keeper_that_is_gone() {
    let (started, start) = oneshot::channel();
    let (stop, stopping) = watch::channel(false);
    listen(Interrupted(0), started, &stop, &mpsc::channel(1).0);
    assert!(start.blocking_recv().is_err());
    assert!(*stopping.borrow());
    let e = End::System(io::ErrorKind::OutOfMemory.into());
    assert!(e.to_string().contains("out of memory"));
}

/// One at a time, each handed to the crawl. A keeper of ours never asks twice before it was answered.
#[test]
fn wishes_reach_the_crawl_one_after_the_other() {
    let day = Day::new(9);
    let (mut to, mut from, end) = crawler(async |_, out, mut stopping, mut wishes| {
        let mut said = Err(Fetched::NotNewer);
        for _ in 0..2 {
            assert_eq!(wishes.next().await, Some((Wanted::Rules, Day::new(9))));
            out.fetched(said).await.unwrap();
            said = Ok(Unchecked::new(vec![7; 3]));
        }
        stopping.wait().await;
    });
    send_start(&mut to);
    let mut decoder = Decoder::default();
    let mut until = |last: ToKeeper| {
        let mut all = Vec::new();
        while all.last() != Some(&last) {
            match decoder.next().unwrap() {
                Some(message) => all.push(message),
                None => {
                    let mut bytes = [0; 9];
                    let n = from.read(&mut bytes).unwrap();
                    decoder.feed(&bytes[..n]);
                }
            }
        }
        all
    };
    to.write_all(fetch(Wanted::Rules, day).bytes()).unwrap();
    let none = ToKeeper::Fetched(Fetched::NotNewer);
    assert_eq!(until(none.clone()), [ToKeeper::Ready, none]);
    to.write_all(fetch(Wanted::Rules, day).bytes()).unwrap();
    let whole = ToKeeper::Fetched(Fetched::Whole);
    let piece = ToKeeper::Piece(Unchecked::new(vec![7; 3]));
    assert_eq!(until(whole.clone()), [piece, whole]);
    to.write_all(stop().bytes()).unwrap();
    until(ToKeeper::Done);
    end.join().unwrap().unwrap();
}

#[test]
fn a_second_wish_before_the_answer_ends_the_crawl() {
    let (mut to, _from, end) = crawler(async |_, _, mut stopping: Stopping, _wishes| {
        stopping.wait().await;
    });
    send_start(&mut to);
    for _ in 0..2 {
        to.write_all(fetch(Wanted::Rules, None).bytes()).unwrap();
    }
    // It ends without having been asked to
    end.join().unwrap().unwrap();
    drop(to);
}

impl Wishes {
    /// With what makes them.
    pub(crate) fn to_ask() -> (mpsc::Sender<Wish>, Wishes) {
        let (ask, wishes) = mpsc::channel(1);
        (ask, Wishes(wishes))
    }
}

impl Stopping {
    /// With what tells it.
    pub(crate) fn when_told() -> (watch::Sender<bool>, Stopping) {
        let (stop, stopping) = watch::channel(false);
        (stop, Stopping(stopping))
    }
}
