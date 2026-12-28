use super::*;
use std::sync::{Arc, Mutex};

/// Notes the name of each call.
#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<String>>>);

impl Calls {
    fn note(&self, what: impl Into<String>) {
        self.0.lock().unwrap().push(what.into());
    }
}

impl Sink for Calls {
    fn ready(&mut self) {
        self.note("ready");
    }
    fn record(&mut self, _: Record, met: Met) {
        self.note(format!("record {} {}", met.nodes, met.peers));
    }
    fn again(&mut self, again: Again) {
        self.note(format!("again {}", again.iter().count()));
    }
    fn nodes(&mut self, part: NodesPart) {
        self.note(format!("nodes {}", part.bytes().len()));
    }
    fn nodes_whole(&mut self) {
        self.note("nodes whole");
    }
    fn refused(&mut self, _: Mark) {
        self.note("refused");
    }
    fn count(&mut self, _: Counter, more: u32) {
        assert_ne!(more, 13, "a sink that breaks");
        self.note("count");
    }
    fn event(&mut self, _: Event) {
        self.note("event");
    }
    fn figures(&mut self, figures: Figures) {
        self.note(format!("figures of {} hours", figures.hours));
    }
    fn shape(&mut self, snapshot: Snapshot) {
        self.note(format!("{snapshot:?}"));
    }
    fn kinds(&mut self, kinds: Kinds) {
        self.note(format!("kinds {:?}", kinds.all()));
    }
    fn events_lost(&mut self, number: u64) {
        self.note(format!("lost {number}"));
    }
    fn fetched(&mut self, what: Wanted, file: Result<Unchecked, Fetched>) {
        assert_eq!(what, Wanted::Rules);
        self.note(format!("{file:?}"));
    }
    fn finish(&mut self, _: Duration) {
        self.note("finish");
    }
}

/// What comes of a crawler that sent these and then went away.
fn heard(messages: &[ToKeeper]) -> (Result<(), Fault>, Vec<String>) {
    heard_with(messages, Open::default())
}

fn heard_with(messages: &[ToKeeper], open: Open) -> (Result<(), Fault>, Vec<String>) {
    let bytes: Vec<u8> = messages
        .iter()
        .flat_map(|m| m.frame().unwrap().bytes().to_vec())
        .collect();
    let calls = Calls::default();
    let (notify, notices) = mpsc::channel();
    let desk = Desk::new(calls.clone(), open);
    read(&bytes[..], &desk, Over(notify, Err(Fault::Died)));
    desk.finish(Duration::ZERO);
    let over = notices.iter().find_map(|n| match n {
        Notice::Over(result) => Some(result),
        _ => None,
    });
    let calls = std::mem::take(&mut *calls.0.lock().unwrap());
    (over.unwrap(), calls)
}

const EVENT: ToKeeper = ToKeeper::Event(Event::WayOutLost);
const COUNT: ToKeeper = ToKeeper::Count(Counter::PeersTried, 1);
const ORDER: Result<(), Fault> = Err(Fault::Message(Bad::Order));

#[test]
fn messages_have_their_order() {
    use ToKeeper::{Done, NoSandbox, Ready};
    for (messages, want, calls) in [
        (
            &[Ready, COUNT, Done][..],
            Ok(()),
            &["ready", "count", "finish"][..],
        ),
        (&[Done], Ok(()), &["finish"]),
        // What follows the end is not heard
        (&[Ready, Done, COUNT], Ok(()), &["ready", "finish"]),
        (
            &[Ready, COUNT],
            Err(Fault::Died),
            &["ready", "count", "finish"],
        ),
        (&[], Err(Fault::Died), &["finish"]),
        (&[COUNT], ORDER, &["finish"]),
        (&[EVENT], ORDER, &["finish"]),
        (&[Ready, Ready], ORDER, &["ready", "finish"]),
        (&[NoSandbox, Ready], Err(Fault::NoSandbox), &["finish"]),
        (&[Ready, NoSandbox], ORDER, &["ready", "finish"]),
    ] {
        let (result, seen) = heard(messages);
        assert_eq!(result, want, "{messages:?}");
        assert_eq!(seen, calls, "{messages:?}");
    }
}

#[test]
fn events_beyond_the_limit_are_counted_and_said_once() {
    let mut messages = vec![EVENT; 11];
    messages.insert(0, ToKeeper::Ready);
    let (_, calls) = heard(&messages);
    assert_eq!(calls.iter().filter(|c| *c == "event").count(), 6);
    assert_eq!(calls[7..], ["lost 5", "finish"]);

    let mut meter = Meter::default();
    let at = Duration::from_secs;
    for _ in 0..Meter::A_MINUTE {
        assert_eq!(meter.take(at(59)), Some(0));
    }
    assert_eq!(meter.take(at(59)), None);
    assert_eq!(meter.take(at(59)), None);
    assert_eq!(meter.take(at(60)), Some(2));
    assert_eq!(meter.take(at(61)), Some(0));
}

#[test]
fn a_day_of_events_has_a_limit_too() {
    const DAY: u64 = 24 * 60 * 60;
    let mut meter = Meter::default();
    let mut lines = |day: u64| {
        let taken = (0..DAY).filter_map(|s| meter.take(Duration::from_secs(day * DAY + s)));
        taken.collect::<Vec<_>>()
    };
    assert_eq!(lines(0).len(), Meter::A_DAY as usize);
    // What was left out is one number in the next line, not a line a minute
    assert!(lines(1)[0] > 80_000);
}

/// A debug build unwinds: the keeper must hear of it and not wait for ever.
#[test]
fn a_sink_that_panics_still_ends_the_reader() {
    let (notify, notices) = mpsc::channel();
    let bytes = [ToKeeper::Ready, ToKeeper::Count(Counter::PeersTried, 13)]
        .iter()
        .flat_map(|m| m.frame().unwrap().bytes().to_vec())
        .collect::<Vec<_>>();
    let over = Over(notify, Err(Fault::Died));
    let desk = Desk::new(Calls::default(), Open::default());
    let at = desk.clone();
    let reader = thread::spawn(move || read(&bytes[..], &at, over));
    assert!(reader.join().is_err());
    desk.finish(Duration::ZERO);
    assert!(matches!(notices.recv(), Ok(Notice::Ready)));
    assert!(matches!(notices.recv(), Ok(Notice::Over(Err(Fault::Died)))));
}

#[test]
fn every_end_has_words_and_none_quotes_the_crawler() {
    for fault in [
        Fault::Left,
        Fault::Died,
        Fault::NoSandbox,
        Fault::Message(Bad::Kind),
        Fault::NotStarted,
        Fault::NotStopped,
    ] {
        assert!(fault.to_string().starts_with("the crawler "));
    }
    assert!(NotRun::StartTooLong.to_string().contains("too long"));
}

/// A killed crawler may keep the pipe open for a while. The commit does not wait for that, and nothing comes after it.
#[test]
fn a_finished_sink_gets_nothing_more() {
    let calls = Calls::default();
    let desk = Desk::new(calls.clone(), Open::default());
    assert_eq!(desk.take(COUNT, 1, Duration::ZERO), Ok(()));
    desk.finish(Duration::ZERO);
    desk.finish(Duration::ZERO);
    assert_eq!(desk.take(COUNT, 1, Duration::ZERO), Err(Fault::Died));
    assert_eq!(*calls.0.lock().unwrap(), ["count", "finish"]);
}

const SHORT: Duration = Duration::from_millis(100);
/// Never reached, unless a test fails.
const LONG: Duration = Duration::from_secs(60);

/// What `watch` makes of these notices, the last of which is followed by nothing, and how often it asked for the end.
fn watched(
    notices: &[Notice],
    limits: Limits,
    slack: &Slack,
    is_gone: impl FnMut(bool) -> bool,
) -> (Result<(), Fault>, usize) {
    let (notify, heard) = mpsc::channel();
    let (ask, asked) = mpsc::channel();
    notices.iter().for_each(|n| notify.send(*n).unwrap());
    // So that a watch without a limit fails its test and does not hold it for ever
    thread::spawn(move || {
        thread::sleep(LONG / 2);
        let _ = notify.send(Notice::Over(Err(Fault::Left)));
    });
    let mut watch = Watch {
        notices: &heard,
        ask: &ask,
        slack,
        limits,
        now: false,
    };
    let result = watch.run(is_gone);
    (result, asked.try_iter().count())
}

const ALL_LONG: Limits = Limits {
    start: LONG,
    stop: LONG,
    stop_now: LONG,
};

#[test]
fn each_end_is_named_for_what_it_was() {
    use Notice::{Over, Ready, Stop, StopNow};
    const DIED: Notice = Over(Err(Fault::Died));
    const NONSENSE: Notice = Over(Err(Fault::Message(Bad::Kind)));
    for (notices, want) in [
        (&[Ready, Stop, Over(Ok(()))][..], Ok(())),
        (&[Ready, StopNow, Over(Ok(()))], Ok(())),
        (&[Ready, Over(Ok(()))], Err(Fault::Left)),
        (&[Ready, DIED], Err(Fault::Died)),
        (&[Ready, Stop, DIED], Err(Fault::Died)),
        // Ctrl+C during the start: the crawler dies of it, and which of the two is heard of first is chance
        (&[Stop, DIED], Ok(())),
        (&[DIED, Stop], Ok(())),
        (&[DIED, StopNow], Ok(())),
        (&[DIED], Err(Fault::Died)),
        (&[Ready, DIED, Stop], Err(Fault::Died)),
        (&[Stop, NONSENSE], Err(Fault::Message(Bad::Kind))),
    ] {
        let (result, asked) = watched(notices, ALL_LONG, &Slack::default(), |_| false);
        assert_eq!(result, want, "{notices:?}");
        assert!(asked <= 1, "{notices:?}");
    }
}

/// What the crawler reads after its start message.
fn written(asked: &[Ask]) -> Vec<pipe::ToCrawler> {
    let all = frames(asked).into_iter();
    all.skip_while(|m| *m != pipe::ToCrawler::Go)
        .skip(1)
        .collect()
}

/// What the crawler reads, when all of this was asked before it read anything.
fn frames(asked: &[Ask]) -> Vec<pipe::ToCrawler> {
    let (ask, asks) = mpsc::channel();
    asked.iter().for_each(|a| ask.send(*a).unwrap());
    drop(ask);
    let mut bytes = Vec::new();
    write(&mut bytes, Start::default(), &asks);
    let mut decoder = Decoder::default();
    decoder.feed(&bytes);
    std::iter::from_fn(|| decoder.next().unwrap()).collect()
}

/// A yes that waited behind a no, or the other way round, is never sent.
#[test]
fn the_crawler_is_told_the_last_word_on_whether_packets_may_leave() {
    use pipe::ToCrawler::{Fetch, MayLeave, Stop};
    let whole = Duration::from_secs(5);
    let (yes, no) = (
        Ask::MayLeave(Some(Instant::now() + LONG)),
        Ask::MayLeave(None),
    );
    assert_eq!(written(&[]), []);
    assert_eq!(written(&[yes]), [MayLeave(whole)]);
    assert_eq!(written(&[no]), [MayLeave(Duration::ZERO)]);
    // However many of them were there while the start message was written
    for before in 1..12 {
        let asked = [vec![yes; before], vec![no]].concat();
        assert_eq!(written(&asked), [MayLeave(Duration::ZERO)], "{before}");
        let asked = [vec![no; before], vec![yes]].concat();
        assert_eq!(written(&asked), [MayLeave(whole)], "{before}");
        // A stop is never lost among them. During the start message it comes at once
        let asked = [vec![yes; before], vec![Ask::Stop]].concat();
        assert!(frames(&asked).contains(&Stop), "{before}");
        // Nor is a wish for a file, and it comes behind the last word, wherever it was among them
        for at in 0..=before {
            let mut asked = [vec![yes; before], vec![no]].concat();
            asked.insert(at, Ask::Fetch(Wanted::Rules, None));
            let want = [MayLeave(Duration::ZERO), Fetch(Wanted::Rules, None)];
            assert_eq!(written(&asked), want, "{before} {at}");
        }
    }
    let result = watched(
        &[Notice::MayLeave(None), Notice::Ready, Notice::Over(Ok(()))],
        ALL_LONG,
        &Slack::default(),
        |_| false,
    );
    assert_eq!(result, (Err(Fault::Left), 1));
}

/// It is as old as the look it comes from, however long it waited to be written.
#[test]
fn a_yes_that_waited_is_shorter_and_an_old_one_is_a_no() {
    let left = |ahead: Duration| match written(&[Ask::MayLeave(Some(Instant::now() + ahead))])[..] {
        [pipe::ToCrawler::MayLeave(left)] => left,
        _ => panic!("another word"),
    };
    let some = left(Duration::from_secs(3));
    assert!(!some.is_zero() && some <= Duration::from_secs(3));
    assert_eq!(left(Duration::ZERO), Duration::ZERO);
}

#[test]
fn a_crawler_that_does_not_end_meets_its_limit() {
    use Notice::{Ready, Stop, StopNow};
    let start = Limits {
        start: SHORT,
        ..ALL_LONG
    };
    let stop = Limits {
        stop: SHORT,
        ..ALL_LONG
    };
    let stop_now = Limits {
        stop_now: SHORT,
        ..ALL_LONG
    };
    for (notices, limits, want) in [
        (&[][..], start, Fault::NotStarted),
        (&[Ready, Stop], stop, Fault::NotStopped),
        // Neither a late "ready" nor asking again gives it more time
        (&[Stop, Ready], stop, Fault::NotStopped),
        (&[Stop, Stop, StopNow], stop, Fault::NotStopped),
        (&[Stop, StopNow, Stop], stop_now, Fault::NotStopped),
        (&[Ready, StopNow], stop_now, Fault::NotStopped),
        (&[StopNow, Ready], stop_now, Fault::NotStopped),
    ] {
        let begun = Instant::now();
        let (result, _) = watched(notices, limits, &Slack::default(), |_| false);
        assert_eq!(result, Err(want), "{notices:?}");
        assert!((SHORT..LONG).contains(&begun.elapsed()), "{notices:?}");
    }
    // Asked over and over
    let (notify, heard) = mpsc::channel();
    let (ask, _asked) = mpsc::channel();
    thread::spawn(move || while notify.send(Notice::Stop).is_ok() {});
    let mut watch = Watch {
        notices: &heard,
        ask: &ask,
        slack: &Slack::default(),
        limits: stop,
        now: false,
    };
    assert_eq!(watch.run(|_| false), Err(Fault::NotStopped));
}

/// A child of its own may hold the pipe open, so the reader hears nothing.
#[test]
fn a_crawler_that_is_gone_is_noticed_without_the_pipe() {
    let slack = Slack::default();
    let died = Err(Fault::Died);
    assert_eq!(
        watched(&[Notice::Ready], ALL_LONG, &slack, |_| true).0,
        died
    );
    let stopped = [Notice::Ready, Notice::Stop];
    assert_eq!(watched(&stopped, ALL_LONG, &slack, |_| true).0, died);
}

/// SPEC 8.2: what the crawler hands over at the end is not lost because the store is slow.
#[test]
fn time_in_the_sink_does_not_count_until_there_was_too_much_of_it() {
    let limits = Limits {
        stop: SHORT,
        ..ALL_LONG
    };
    // Four times as long as the limit, for one message or in ten parts
    let slowly = |slack: &Slack, bytes: usize, notices: &[Notice]| {
        let (notify, heard) = mpsc::channel();
        let (ask, _asked) = mpsc::channel();
        notices.iter().for_each(|n| notify.send(*n).unwrap());
        let sink = slack.clone();
        // Busy before the request comes
        sink.busy(bytes);
        let store = thread::spawn(move || {
            for _ in 0..10 {
                thread::sleep(SHORT * 4 / 10);
                sink.idle();
                sink.busy(bytes);
            }
            sink.idle();
            let _ = notify.send(Notice::Over(Ok(())));
        });
        let mut watch = Watch {
            notices: &heard,
            ask: &ask,
            slack,
            limits,
            now: false,
        };
        let result = watch.run(|_| false);
        store.join().unwrap();
        result
    };
    let stop = [Notice::Ready, Notice::Stop];
    let late = Err(Fault::NotStopped);
    assert_eq!(slowly(&Slack::default(), 1, &stop), Ok(()));

    // One that floods has used it up
    let spent = Slack::default();
    spent.begin();
    for _ in 0..Slack::MESSAGES {
        spent.busy(1);
        spent.idle();
    }
    spent.begin();
    assert_eq!(slowly(&spent, 1, &stop), late);
    let spent = Slack::default();
    spent.begin();
    spent.busy(Slack::BYTES);
    spent.idle();
    assert_eq!(slowly(&spent, 1, &stop), late);

    // Windows does not wait for the store either
    let now = [Notice::Ready, Notice::Stop, Notice::StopNow];
    assert_eq!(slowly(&Slack::default(), 1, &now), late);
}

/// Ctrl+Z may come at any moment, and what it takes from the crawler's time is given back.
#[test]
fn time_that_was_halted_does_not_count() {
    let limits = Limits {
        start: SHORT,
        ..ALL_LONG
    };
    let mut halted = 0;
    let begun = Instant::now();
    let (result, _) = watched(&[Notice::Halt], limits, &Slack::default(), |halt| {
        if halt {
            halted += 1;
            thread::sleep(SHORT * 3);
        }
        false
    });
    assert_eq!((result, halted), (Err(Fault::NotStarted), 1));
    assert!(begun.elapsed() >= SHORT * 7 / 2, "{:?}", begun.elapsed());
}

/// The sink was at work when both were halted: that time is excused already, and is not given back a second time.
#[test]
fn time_that_was_halted_while_the_sink_was_busy_counts_once() {
    let limits = Limits {
        stop: SHORT,
        ..ALL_LONG
    };
    let took = || {
        let slack = Slack::default();
        slack.busy(1);
        let begun = Instant::now();
        let notices = [Notice::Ready, Notice::Stop, Notice::Halt];
        let (result, _) = watched(&notices, limits, &slack, |halt| {
            if halt {
                thread::sleep(SHORT * 10);
                slack.idle();
            }
            false
        });
        assert_eq!(result, Err(Fault::NotStopped));
        begun.elapsed()
    };
    // Given back twice it is never less than 21. A machine that stands still may take longer than 11 now and then
    let took: Vec<_> = (0..3).map(|_| took()).collect();
    assert!(took.iter().all(|t| *t >= SHORT * 21 / 2), "{took:?}");
    assert!(took.iter().any(|t| *t < SHORT * 16), "{took:?}");
}

/// A crash that Windows holds on to. A moment in which both processes were halted, as when a computer sleeps, is none.
#[test]
fn only_a_crawler_that_stays_frozen_has_crashed() {
    let begun = Instant::now();
    let look = |frozen: &mut Frozen, n: u32| frozen.for_long(true, begun + LOOK * n);
    let mut frozen = Frozen::default();
    assert!((0..FROZEN).all(|n| !look(&mut frozen, n)));
    assert!(look(&mut frozen, FROZEN));
    // It moved in between
    assert!(!frozen.for_long(false, begun + LOOK * FROZEN));
    assert!(!look(&mut frozen, FROZEN + 1));
    // The next look comes after a night, or the looks come faster than they should
    let mut frozen = Frozen::default();
    assert!(!look(&mut frozen, 0));
    assert!((0..100).all(|_| !look(&mut frozen, 100_000)));
}

fn piece(length: usize) -> ToKeeper {
    ToKeeper::Piece(Unchecked::new(vec![7; length]))
}

/// The crawler may be taken over. Nothing it sends is held that was not asked for, or beyond its longest length.
#[test]
fn a_file_is_taken_only_when_it_was_asked_for() {
    use ToKeeper::{Done, Fetched as Came, Ready};
    let asked = |dated: bool, messages: &[ToKeeper]| {
        let open = Open::default();
        assert!(open.begin(Wanted::Rules, dated));
        // One at a time
        assert!(!open.begin(Wanted::Rules, dated));
        heard_with(messages, open)
    };
    let mib = 1 << 20;
    let longest = [
        Ready,
        piece(mib),
        piece(mib),
        piece(mib),
        piece(mib),
        piece(64),
    ];
    let whole = [&longest[..], &[Came(Fetched::Whole), Done]].concat();
    let (result, calls) = asked(false, &whole);
    assert_eq!(result, Ok(()));
    assert_eq!(calls, ["ready", "Ok(4194368 bytes)", "finish"]);
    let (result, calls) = asked(false, &[&longest[..], &[piece(1)]].concat());
    assert_eq!(result, Err(Fault::Message(Bad::Long)));
    assert_eq!(calls, ["ready", "finish"]);

    // What came of one that failed is not handed on
    let (_, calls) = asked(true, &[Ready, piece(9), Came(Fetched::Cut), Done]);
    assert_eq!(calls, ["ready", "Err(Cut)", "finish"]);
    let (_, calls) = asked(true, &[Ready, Came(Fetched::NotNewer), Done]);
    assert_eq!(calls, ["ready", "Err(NotNewer)", "finish"]);
    let (result, _) = asked(false, &[Ready, Came(Fetched::NotNewer), Done]);
    assert_eq!(result, ORDER);
    let whole = [piece(1), Came(Fetched::Whole)];
    // Not asked for, twice, and before it has started
    for message in &whole {
        assert_eq!(heard(&[Ready, message.clone()]).0, ORDER);
        assert_eq!(asked(false, std::slice::from_ref(message)).0, ORDER);
        let twice = [Ready, Came(Fetched::Whole), message.clone()];
        assert_eq!(asked(false, &twice).0, ORDER);
    }
}

#[test]
fn a_wish_for_a_file_waits_for_the_start_message_and_not_for_the_end() {
    let crawler = Crawler::default();
    let fetcher = crawler.fetcher();
    assert!(fetcher.fetch(Wanted::Rules, Day::new(9)));
    assert!(!fetcher.fetch(Wanted::Rules, None));
    let sent = |asks: Vec<Ask>| {
        let (ask, asked) = mpsc::channel();
        asks.into_iter().for_each(|a| ask.send(a).unwrap());
        drop(ask);
        let mut bytes = Vec::new();
        write(&mut bytes, Start::default(), &asked);
        bytes
    };
    let start: Vec<_> = sent(vec![]);
    let wish = pipe::fetch(Wanted::Rules, Day::new(9));
    let fetch = || Ask::Fetch(Wanted::Rules, Day::new(9));
    assert_eq!(sent(vec![fetch()]), [&start[..], wish.bytes()].concat());
    // Told to stop within the start message, it is not asked any more
    let cut = sent(vec![fetch(), Ask::Stop]);
    assert!(cut.ends_with(pipe::stop().bytes()));
    assert!(cut.len() < start.len() + wish.bytes().len());

    // One that is ending is not asked
    let (ask, asked) = mpsc::channel();
    let (notify, heard) = mpsc::channel();
    for notice in [
        Notice::Fetch(Wanted::Rules, None),
        Notice::Ready,
        Notice::Stop,
        Notice::Fetch(Wanted::Rules, None),
        Notice::Over(Ok(())),
    ] {
        notify.send(notice).unwrap();
    }
    let mut watch = Watch {
        notices: &heard,
        ask: &ask,
        slack: &Slack::default(),
        limits: ALL_LONG,
        now: false,
    };
    assert_eq!(watch.run(|_| false), Ok(()));
    let asks: Vec<_> = asked.try_iter().collect();
    assert!(matches!(asks[..], [Ask::Fetch(..), Ask::Stop]));
}

impl Crawler {
    /// What it was told since the last time on whether packets may leave.
    pub(crate) fn told(&self) -> Vec<bool> {
        let word = |notice| match notice {
            Notice::MayLeave(until) => Some(until.is_some()),
            _ => None,
        };
        self.notices.try_iter().filter_map(word).collect()
    }
}

#[test]
fn a_crawler_has_crashed_after_two_seconds_without_a_move() {
    assert_eq!(LOOK * FROZEN, Duration::from_secs(2));
}

/// A process that notes what happens to it.
struct Fake {
    calls: Calls,
    /// It leaves by itself then.
    leaves: Option<Instant>,
    killed: bool,
    /// How long the call that kills it blocks.
    blocks: Duration,
}

impl Process for Fake {
    fn is_gone(&mut self) -> bool {
        self.killed || self.leaves.is_some_and(|at| Instant::now() >= at)
    }
    fn kill(&mut self) {
        if self.is_gone() {
            return self.calls.note("gone");
        }
        thread::sleep(self.blocks);
        self.killed = true;
        self.calls.note("killed");
    }
}

/// What happened up to the commit and with it, and how long that took.
fn closed(
    result: Result<(), Fault>,
    leave: Duration,
    leaves: Option<Duration>,
    blocks: Duration,
) -> (Vec<String>, Duration) {
    let calls = Calls::default();
    let begun = Instant::now();
    let child = Fake {
        calls: calls.clone(),
        leaves: leaves.map(|after| begun + after),
        killed: false,
        blocks,
    };
    let (rest, commit) = (|_| calls.note("rest"), || calls.note("commit"));
    close(child, Ending::ready().unwrap(), result, leave, rest, commit);
    let took = begun.elapsed();
    (std::mem::take(&mut *calls.0.lock().unwrap()), took)
}

#[test]
fn the_commit_comes_after_the_crawler() {
    for (fault, want) in [
        (Fault::Died, &["killed", "commit"][..]),
        (Fault::Message(Bad::Kind), &["killed", "commit"]),
        // It said it was done and stays
        (Fault::Left, &["killed", "commit"]),
        // What it wrote before is still read
        (Fault::NotStopped, &["killed", "rest", "commit"]),
        (Fault::NotStarted, &["killed", "rest", "commit"]),
    ] {
        let leave = if fault == Fault::Left {
            SHORT * 20
        } else {
            LONG
        };
        // Longer than a machine takes to start a thread
        let blocks = if fault == Fault::Left {
            Duration::ZERO
        } else {
            SHORT
        };
        let (calls, took) = closed(Err(fault), leave, None, blocks);
        assert_eq!(calls, want, "{fault:?}");
        assert!(took < LONG / 2, "{fault:?}: {took:?}");
    }
}

#[test]
fn a_crawler_that_is_done_may_leave_by_itself() {
    let (calls, _) = closed(Ok(()), LONG, Some(SHORT), Duration::ZERO);
    assert_eq!(calls, ["gone", "commit"]);
}

/// Windows can take most of a minute to end a process.
#[test]
fn the_commit_does_not_wait_for_ever() {
    let (calls, took) = closed(Err(Fault::Died), SHORT, None, LONG);
    assert_eq!(calls, ["commit"]);
    assert!((SHORT..LONG / 2).contains(&took), "{took:?}");
}

#[test]
fn what_is_left_in_the_pipe_has_its_time() {
    let crawler = Crawler::default();
    let notify = crawler.notify.clone();
    let begun = Instant::now();
    thread::spawn(move || {
        let _ = notify.send(Notice::Ready);
        thread::sleep(SHORT);
        let _ = notify.send(Notice::Over(Ok(())));
    });
    crawler.over_within(LONG);
    assert!((SHORT..LONG / 2).contains(&begun.elapsed()));
    crawler.over_within(SHORT);
}
