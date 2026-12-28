use super::*;
use sift_core::{
    pipe::{Settings, fetch, may_leave, stop},
    testkit,
};
use std::{
    io::{PipeReader, PipeWriter, pipe},
    sync::atomic::{AtomicU32, Ordering},
};

const MET: Met = Met { nodes: 1, peers: 2 };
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

/// A dict that takes for ever to read must not keep the keeper waiting (SPEC 8.2).
#[test]
fn a_thread_that_is_still_busy_is_not_waited_for() {
    let (go_on, busy) = std::sync::mpsc::channel::<()>();
    let (mut to, mut from, end) = crawler(async move |_, _, _, _| {
        let (begun, began) = oneshot::channel();
        drop(tokio::task::spawn_blocking(move || {
            begun.send(()).unwrap();
            let _ = busy.recv();
        }));
        began.await.unwrap();
    });
    send_start(&mut to);
    // Without an end if it is waited for
    assert_eq!(hear(&mut from), [ToKeeper::Ready, ToKeeper::Done]);
    assert!(end.join().unwrap().is_ok());
    drop(go_on);
}

/// The same word again is news too.
#[test]
fn the_crawl_hears_whether_packets_may_leave() {
    let (mut to, mut from, end) = crawler(async |_, out: Outbox, stopping: Stopping, _| {
        let mut leave = stopping.leave();
        for (n, want) in [5000, 5000, 0, 70].into_iter().enumerate() {
            leave.changed().await.unwrap();
            let said = *leave.borrow_and_update();
            assert_eq!(said.is_some(), want > 0);
            // Counted from when it came, and no longer than it said
            let end = Instant::now() + Duration::from_millis(want);
            assert!(said.is_none_or(|until| until <= end));
            out.count(Counter::PeersTried, n as u32).await.unwrap();
        }
    });
    send_start(&mut to);
    let mut decoder = Decoder::default();
    let mut next = || -> ToKeeper {
        let mut byte = [0];
        loop {
            if let Some(message) = decoder.next().unwrap() {
                return message;
            }
            from.read_exact(&mut byte).unwrap();
            decoder.feed(&byte);
        }
    };
    assert_eq!(next(), ToKeeper::Ready);
    for (n, left) in [5000, 5000, 0, 70].into_iter().enumerate() {
        to.write_all(may_leave(Duration::from_millis(left)).bytes())
            .unwrap();
        assert_eq!(next(), ToKeeper::Count(Counter::PeersTried, n as u32));
    }
    assert_eq!(next(), ToKeeper::Done);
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
            while out.record(record(1), MET).await != Err(NotSent::Gone) {}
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
            out.record(record(n), MET).await.unwrap();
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

    let mut want: Vec<_> = (0..ALL).map(|n| ToKeeper::Record(record(n), MET)).collect();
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
    let len = ToKeeper::Record(record(1), MET)
        .frame()
        .unwrap()
        .bytes()
        .len();
    let (out, mut frames) = Outbox::new(QUEUE, 2 * len);
    out.record(record(1), MET).await.unwrap();
    out.record(record(2), MET).await.unwrap();
    let third = tokio::time::timeout(SHORT, out.record(record(3), MET));
    assert!(third.await.is_err());
    // Given up while it waited, so it is not in the queue; the next one is
    drop(frames.recv().await);
    out.record(record(4), MET).await.unwrap();
    let mut sizes = Vec::new();
    while let Ok((frame, _)) = frames.try_recv() {
        let mut d = Decoder::default();
        d.feed(frame.bytes());
        if let Ok(Some(ToKeeper::Record(r, _))) = d.next() {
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
    block_on(async { out.record(record(1), MET).await.unwrap() });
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
        assert_eq!(out.record(r, MET).await, Err(NotSent::TooLong));
        // One within every limit but that of the pipe. Nothing of it was queued
        let mut r = record(1);
        let path = "x".repeat(1024);
        r.files[0].path = [path.as_str(); 32].join("/");
        r.files = vec![r.files[0].clone(); 512];
        assert_eq!(out.record(r, MET).await, Err(NotSent::TooLong));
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
    let (may, leave) = watch::channel(Some(Instant::now()));
    listen(Interrupted(0), started, &stop, &may, &mpsc::channel(1).0);
    assert!(leave.borrow().is_none());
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

/// One is worked on and one waits. The keeper never has more than one open, so a third ends the crawl.
#[test]
fn a_wish_too_many_ends_the_crawl() {
    let (mut to, mut from, end) = crawler(async |_, out, mut stopping: Stopping, mut wishes| {
        for said in 1..=2 {
            wishes.next().await.unwrap();
            out.count(Counter::PeersTried, said).await.unwrap();
        }
        stopping.wait().await;
    });
    send_start(&mut to);
    let mut ask = |n| {
        for _ in 0..n {
            to.write_all(fetch(Wanted::Rules, None).bytes()).unwrap();
        }
    };
    ask(1);
    let count = |n| ToKeeper::Count(Counter::PeersTried, n).frame().unwrap();
    let want = [ToKeeper::Ready.frame().unwrap(), count(1)];
    let mut bytes = vec![0; want.iter().map(|f| f.bytes().len()).sum()];
    from.read_exact(&mut bytes).unwrap();
    // The first was taken and has no answer yet
    ask(1);
    let mut bytes = vec![0; count(2).bytes().len()];
    from.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, count(2).bytes());
    // Nobody takes these: one waits, and the next is one too many. It ends without having been asked to
    ask(1);
    thread::sleep(SHORT);
    assert!(!end.is_finished());
    ask(1);
    end.join().unwrap().unwrap();
    drop(to);
}

/// The word on the way out does not wait behind a file: nobody reads what the crawler sends, and it still hears.
#[test]
fn a_file_on_its_way_does_not_hold_up_whether_packets_may_leave() {
    let (heard, hear_it) = std::sync::mpsc::channel();
    let (mut to, _from, _end) = crawler(async move |_, out, stopping, mut wishes| {
        wishes.next().await.unwrap();
        tokio::spawn(async move { out.fetched(Ok(Unchecked::new(vec![7; 4 << 20]))).await });
        let mut leave = stopping.leave();
        for _ in 0..2 {
            leave.changed().await.unwrap();
            let may = leave.borrow_and_update().is_some();
            heard.send(may).unwrap();
        }
    });
    send_start(&mut to);
    to.write_all(fetch(Wanted::Rules, None).bytes()).unwrap();
    thread::sleep(SHORT);
    for left in [Duration::from_secs(5), Duration::ZERO] {
        to.write_all(may_leave(left).bytes()).unwrap();
        let may = hear_it.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(may, !left.is_zero());
    }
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
        (stop, Stopping(stopping, watch::channel(None).1))
    }
}
