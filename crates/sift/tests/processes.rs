//! Keeper and crawler as real processes. This program starts itself again, as a crawler that behaves in one way or
//! another, or as a keeper to be killed. Nothing here opens a connection but to 127.0.0.1.

#![forbid(unsafe_code)]

use sift_core::{
    mark::{InstallKey, Mark},
    pipe::{
        Budget, Counter, Event, Part, Settings, Start, ToKeeper,
        frame::{Bad, Frame},
    },
    record::Record,
};
use sift_crawler::pipe::{Outbox, Stopping};
use sift_keeper::crawler::{Crawler, Fault, Limits, NotRun, Sink, Stopper};
use sift_wire::id::InfoHash;
use std::{
    env,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    panic,
    path::{Path, PathBuf},
    process::{self, Command, ExitCode, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const ROLE: &str = "role:";
/// Stands for what a stranger sent, or for a key.
const INVENTED: &str = "zanzibar-marmalade";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(role) = args.first().and_then(|a| a.strip_prefix(ROLE)) {
        play(role);
        return ExitCode::SUCCESS;
    }
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(300));
        eprintln!("the tests hang");
        process::exit(3);
    });
    let mut failed = 0;
    for (name, test) in TESTS {
        // As the usual harness does: words select, options are not for us
        let words: Vec<_> = args.iter().filter(|a| !a.starts_with('-')).collect();
        if !words.is_empty() && !words.iter().any(|w| name.contains(*w)) {
            continue;
        }
        let begun = Instant::now();
        let ok = panic::catch_unwind(test).is_ok();
        failed += u32::from(!ok);
        let word = if ok { "ok" } else { "FAILED" };
        println!("test {name} ... {word} ({:.1?})", begun.elapsed());
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

const TESTS: [(&str, fn()); 17] = [
    ("everything_arrives_and_both_end", everything_arrives),
    ("a_slow_keeper_loses_no_record", slow_keeper),
    ("a_crash_of_the_crawler_ends_the_keeper", crash),
    ("a_crawler_that_leaves_ends_the_keeper", leaves),
    ("a_message_that_is_none_ends_the_crawler", nonsense),
    ("a_flood_does_not_keep_the_keeper", flood),
    ("half_a_message_does_not_keep_the_keeper", half),
    ("a_crawler_that_reads_nothing_is_ended", deaf),
    ("a_slow_sink_loses_nothing_at_the_end", slow_end),
    ("a_crawler_that_stays_is_gone_before_the_commit", stays),
    ("a_child_of_the_crawler_cannot_hold_the_keeper", child_holds),
    ("a_panic_ends_the_crawler_without_a_word", panics),
    (
        "nothing_of_the_keepers_surroundings_is_handed_on",
        surroundings,
    ),
    ("no_text_of_the_crawler_reaches_the_terminal", no_text),
    ("the_keys_go_through_the_pipe_only", keys),
    ("a_killed_keeper_takes_its_crawler_along", keeper_killed),
    (
        "without_a_program_or_with_too_much_there_is_no_crawler",
        not_run,
    ),
];

// The crawler's side

fn record(size: u64) -> Record {
    Record {
        hash: InfoHash([1; 20]),
        name: "Glass Harbour".to_owned(),
        size,
    }
}

fn frame(m: ToKeeper) -> Frame {
    m.frame().unwrap()
}

/// Writes past everything the real crawler does.
fn raw(bytes: &[u8]) {
    let mut out = io::stdout();
    if out.write_all(bytes).and_then(|()| out.flush()).is_err() {
        process::exit(1);
    }
}

/// As good as for ever: far longer than any test waits for its end. Not longer, so that a test that fails leaves nothing
/// behind.
fn sleep() -> ! {
    thread::sleep(Duration::from_secs(120));
    process::exit(1);
}

fn real<F: Future<Output = ()>>(crawl: impl FnOnce(Start, Outbox, Stopping) -> F) {
    let _ = sift_crawler::pipe::process(crawl);
}

/// In a thread, where a panic would leave the rest of the process running.
fn silent_panic() {
    real(async |_, _, _| {
        thread::spawn(|| panic!("{INVENTED}"));
        sleep();
    });
}

/// Open for as long as this process lives, so the test sees when it is gone.
fn connect(address: &str) -> TcpStream {
    TcpStream::connect(address).unwrap()
}

/// It has the pipe too, and is still there when this process is gone.
#[expect(clippy::zombie_processes, reason = "that is what it is for")]
fn leave_a_child(address: &str) {
    let role = format!("{ROLE}holds@{address}");
    Command::new(myself()).arg(role).spawn().unwrap();
}

/// A role may have the address of the test after an `@`.
fn play(role: &str) {
    let (name, address) = role.split_once('@').unwrap_or((role, ""));
    match name {
        "good" => real(async |_, out, mut stopping| {
            for n in 0..5 {
                out.record(record(n)).await.unwrap();
            }
            let mark = Mark::of(&InstallKey::new([1; 32]), &InfoHash([2; 20]));
            out.refused(mark).await.unwrap();
            out.count(Counter::PeersTried, 7).await.unwrap();
            out.event(Event::WayOutLost).await.unwrap();
            stopping.wait().await;
            for n in 5..5000 {
                out.record(record(n)).await.unwrap();
            }
        }),
        "leaves" => real(async |_, _, _| {}),
        "crash" => {
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Record(record(1))).bytes());
            process::abort();
        }
        "long" => {
            raw(frame(ToKeeper::Ready).bytes());
            raw(&[0xff, 0xff, 0xff, 0xff, 2]);
            sleep();
        }
        "prints" => {
            raw(frame(ToKeeper::Ready).bytes());
            println!("{INVENTED}");
            sleep();
        }
        "early" => {
            raw(frame(ToKeeper::Record(record(1))).bytes());
            sleep();
        }
        "flood" => {
            raw(frame(ToKeeper::Ready).bytes());
            let event = frame(ToKeeper::Event(Event::WayOutLost));
            let count = frame(ToKeeper::Count(Counter::PeersTried, u32::MAX));
            let many = [event.bytes(), count.bytes()].concat().repeat(1000);
            loop {
                raw(&many);
            }
        }
        "half" => {
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Count(Counter::PeersTried, 1)).bytes());
            raw(&[0, 0, 0, 1, 2, 7, 7, 7]);
            sleep();
        }
        "deaf" => sleep(),
        "keys" => real(async |start: Start, out: Outbox, _| {
            let secret = start.settings.tunnel.unwrap();
            let secret = String::from_utf8(secret.to_vec()).unwrap();
            let seen = env::args().any(|a| a.contains(&secret))
                || env::vars().any(|(k, v)| (k + &v).contains(&secret));
            out.count(Counter::PeersTried, u32::from(seen) + 1)
                .await
                .unwrap();
        }),
        "panics" => {
            eprintln!("{INVENTED}");
            silent_panic();
        }
        "silent-panic" => silent_panic(),
        "connected" => {
            let mut alive = connect(address);
            real(async |_, _, mut stopping: Stopping| {
                stopping.wait().await;
                // It has time to end in order
                thread::sleep(Duration::from_millis(500));
                alive.write_all(b"x").unwrap();
            });
        }
        "stuck" => {
            let _alive = connect(address);
            real(async |_, _, _| sleep());
        }
        "backlog" => real(async |_, out, mut stopping| {
            out.count(Counter::PeersTried, 1).await.unwrap();
            stopping.wait().await;
            for n in 0..1000 {
                out.record(record(n)).await.unwrap();
            }
        }),
        "stays" => {
            let _alive = connect(address);
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Done).bytes());
            sleep();
        }
        "babbles" => {
            let _alive = connect(address);
            raw(INVENTED.as_bytes());
            sleep();
        }
        "parent" => {
            raw(frame(ToKeeper::Ready).bytes());
            leave_a_child(address);
        }
        "holds" => {
            let _ = connect(address).read(&mut [0]);
        }
        "surroundings" => real(async |_, out: Outbox, _| {
            let names = env::vars_os().map(|(name, _)| name);
            let strange = names.filter(|n| {
                // macOS and the coverage build each put one of their own there, in every process
                !(cfg!(windows) && n == "SystemRoot" || n.to_string_lossy().starts_with("__"))
            });
            let strange = u32::try_from(strange.count()).unwrap();
            // Where cargo starts the tests
            let here = Path::new("Cargo.toml").exists();
            out.count(Counter::QueriesSent, strange).await.unwrap();
            out.count(Counter::QueriesSent, u32::from(here) * 1000)
                .await
                .unwrap();
        }),
        _ => {
            // With the address, for the crawler
            let role = role.strip_prefix("keeper-").expect("a role");
            let (result, _) = keep(role, Start::default(), limits(), |_, _| {});
            println!("{result:?}");
        }
    }
}

// The keeper's side

#[derive(Default)]
struct Seen {
    sizes: Vec<u64>,
    refused: u32,
    counted: u64,
    events: u32,
    lost: u64,
    finished: u32,
}

/// Writes down what comes and calls `then` after each message.
struct Notes<F>(Arc<Mutex<Seen>>, Stopper, F);

impl<F: FnMut(&Seen, &Stopper) + Send + 'static> Notes<F> {
    fn note(&mut self, change: impl FnOnce(&mut Seen)) {
        let mut seen = self.0.lock().unwrap();
        assert_eq!(seen.finished, 0);
        change(&mut seen);
        (self.2)(&seen, &self.1);
    }
}

impl<F: FnMut(&Seen, &Stopper) + Send + 'static> Sink for Notes<F> {
    fn record(&mut self, record: Record) {
        self.note(|s| s.sizes.push(record.size));
    }
    fn refused(&mut self, _: Mark) {
        self.note(|s| s.refused += 1);
    }
    fn count(&mut self, _: Counter, more: u32) {
        self.note(|s| s.counted = s.counted.saturating_add(more.into()));
    }
    fn event(&mut self, _: Event) {
        self.note(|s| s.events += 1);
    }
    fn events_lost(&mut self, number: u64) {
        self.note(|s| s.lost += number);
    }
    fn finish(&mut self, _: Duration) {
        self.note(|s| s.finished += 1);
    }
}

fn limits() -> Limits {
    Limits {
        // Windows was seen to take over 30 s for a program that had just been built
        start: Duration::from_secs(90),
        stop: Duration::from_secs(20),
        stop_now: Duration::from_secs(20),
    }
}

fn myself() -> PathBuf {
    env::current_exe().unwrap()
}

fn keeper(role: &str) -> Command {
    let mut program = Command::new(myself());
    program.arg(format!("{ROLE}keeper-{role}"));
    program
}

fn crawl(
    crawler: Crawler,
    role: &str,
    start: Start,
    sink: impl Sink,
    limits: Limits,
) -> Result<(), Fault> {
    let role = format!("{ROLE}{role}");
    crawler.run(&myself(), &role, start, sink, limits).unwrap()
}

fn keep(
    role: &str,
    start: Start,
    limits: Limits,
    then: impl FnMut(&Seen, &Stopper) + Send + 'static,
) -> (Result<(), Fault>, Seen) {
    let crawler = Crawler::default();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let notes = Notes(seen.clone(), crawler.stopper(), then);
    let result = crawl(crawler, role, start, notes, limits);
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(seen.finished, 1, "the sink commits, however it ended");
    (result, seen)
}

fn everything_arrives() {
    let (result, seen) = keep("good", Start::default(), limits(), |seen, stopper| {
        if seen.events == 1 {
            stopper.stop();
        }
    });
    assert_eq!(result, Ok(()));
    assert_eq!(seen.sizes, (0..5000).collect::<Vec<_>>());
    let rest = (seen.refused, seen.counted, seen.events, seen.lost);
    assert_eq!(rest, (1, 7, 1, 0));
}

fn slow_keeper() {
    let (result, seen) = keep("good", Start::default(), limits(), |seen, stopper| {
        if seen.events == 1 {
            stopper.stop();
        }
        // By now the queue and the pipe behind it are full
        if seen.sizes.len() == 10 {
            thread::sleep(Duration::from_secs(1));
        }
    });
    assert_eq!(result, Ok(()));
    assert_eq!(seen.sizes, (0..5000).collect::<Vec<_>>());
}

fn crash() {
    let (result, seen) = keep("crash", Start::default(), limits(), |_, _| {});
    assert_eq!(result, Err(Fault::Died));
    assert_eq!(seen.sizes, [1]);
}

fn leaves() {
    let (result, _) = keep("leaves", Start::default(), limits(), |_, _| {});
    assert_eq!(result, Err(Fault::Left));
}

fn nonsense() {
    // Each would stay for ever, so that these return at all shows that it was killed
    for (role, bad) in [
        ("long", Bad::Long),
        ("prints", Bad::Kind),
        ("early", Bad::Order),
    ] {
        let (result, seen) = keep(role, Start::default(), limits(), |_, _| {});
        assert_eq!(result, Err(Fault::Message(bad)), "{role}");
        assert!(seen.sizes.is_empty());
    }
}

/// Asks to stop once `when` says so and expects the crawler to be ended for not listening.
fn not_stopped(role: &str, when: impl Fn(&Seen) -> bool + Send + 'static) -> Seen {
    let limits = Limits {
        stop: Duration::from_millis(500),
        ..limits()
    };
    let (result, seen) = keep(role, Start::default(), limits, move |seen, stopper| {
        if when(seen) {
            stopper.stop();
        }
    });
    assert_eq!(result, Err(Fault::NotStopped), "{role}");
    seen
}

fn flood() {
    let begun = Instant::now();
    // Asked again with every message that follows: that must not give it more time
    let seen = not_stopped("flood", |seen| seen.counted > 100 * u64::from(u32::MAX));
    let minutes = u32::try_from(begun.elapsed().as_secs() / 60).unwrap() + 2;
    assert!((1..=6 * minutes).contains(&seen.events), "{}", seen.events);
    assert!(seen.lost > 0);
}

fn half() {
    let seen = not_stopped("half", |seen| seen.counted == 1);
    assert!(seen.sizes.is_empty());
}

fn deaf() {
    // Asked before it runs, since it never says anything
    let crawler = Crawler::default();
    crawler.stopper().stop();
    let notes = Notes(
        Arc::default(),
        crawler.stopper(),
        |_: &Seen, _: &Stopper| {},
    );
    let short = Limits {
        stop: Duration::from_millis(500),
        ..limits()
    };
    let result = crawl(crawler, "deaf", Start::default(), notes, short);
    assert_eq!(result, Err(Fault::NotStopped));

    // More than any pipe holds, so that the keeper is stuck writing it
    let mut start = Start::default();
    start.set(Part::Denied, vec![0; 8 << 20].into());
    let limits = Limits {
        start: Duration::from_secs(1),
        ..limits()
    };
    let (result, _) = keep("deaf", start, limits, |_, _| {});
    assert_eq!(result, Err(Fault::NotStarted));
}

/// The sink takes twice as long for what is handed over as the crawler has to end.
fn slow_end() {
    let limits = Limits {
        stop: Duration::from_secs(5),
        ..limits()
    };
    let (result, seen) = keep("backlog", Start::default(), limits, |seen, stopper| {
        stopper.stop();
        if seen.finished == 0 && !seen.sizes.is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
    });
    assert_eq!(result, Ok(()));
    assert_eq!(seen.sizes, (0..1000).collect::<Vec<_>>());
}

fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

/// Whether the process at the other end is gone within the time that Windows was seen to need, and more.
fn is_gone(end: &mut TcpStream) -> bool {
    end.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    match end.read(&mut [0]) {
        Ok(n) => n == 0,
        Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
    }
}

/// It must not hold its sockets while the store writes.
fn stays() {
    for (role, want) in [
        ("stays", Fault::Left),
        ("babbles", Fault::Message(Bad::Kind)),
    ] {
        let (listener, address) = listener();
        let (result, _) = keep(
            &format!("{role}@{address}"),
            Start::default(),
            limits(),
            move |seen, _| {
                if seen.finished == 1 {
                    let (mut crawler, _) = listener.accept().unwrap();
                    assert!(is_gone(&mut crawler), "still there at the commit");
                }
            },
        );
        assert_eq!(result, Err(want), "{role}");
    }
}

fn child_holds() {
    let (listener, address) = listener();
    let role = format!("parent@{address}");
    let (result, _) = keep(&role, Start::default(), limits(), |_, _| {});
    assert_eq!(result, Err(Fault::Died));
    // The child was there all the time, and ends with this connection
    let (mut child, _) = listener.accept().unwrap();
    child
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(child.read(&mut [0]).is_err());
}

/// What the keeper sends to the null device is looked at here.
fn panics() {
    let mut crawler = Command::new(myself())
        .arg(format!("{ROLE}silent-panic"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = crawler.stdin.take().unwrap();
    for frame in Start::default().frames().unwrap() {
        to.write_all(frame.bytes()).unwrap();
    }
    // `to` stays open, so that it is not the missing keeper that ends it
    let out = crawler.wait_with_output().unwrap();
    drop(to);
    assert_eq!(out.status.code(), Some(101));
    // Nothing but "ready", if it came to that
    assert!(frame(ToKeeper::Ready).bytes().starts_with(&out.stdout));
    assert!(out.stderr.is_empty());
}

fn surroundings() {
    let (_, seen) = keep("surroundings", Start::default(), limits(), |_, _| {});
    assert_eq!(seen.counted, 0, "variables, and 1000 for the directory");
}

fn no_text() {
    let out = keeper("panics").output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("Died"), "{text}");
    assert!(!text.contains(INVENTED), "{text}");
}

fn keys() {
    let start = Start::new(Settings {
        install_key: Some(InstallKey::new([1; 32])),
        tunnel: Some(INVENTED.as_bytes().to_vec().into()),
        budget: Budget::default(),
    });
    let (_, seen) = keep("keys", start, limits(), |_, _| {});
    assert_eq!(seen.counted, 1, "1 is not seen, 2 is seen");
}

fn keeper_killed() {
    // One that ends when it is told, and one that does not and has to be ended after its grace
    for (role, says) in [("connected", 1), ("stuck", 0)] {
        let (listener, address) = listener();
        let mut keeper = keeper(&format!("{role}@{address}"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (mut crawler, _) = listener.accept().unwrap();
        // Still there while the keeper is
        crawler
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let e = crawler.read(&mut [0]).unwrap_err().kind();
        assert!(matches!(
            e,
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));

        keeper.kill().unwrap();
        keeper.wait().unwrap();
        // Half as long as the stuck one would stay if nothing ended it
        crawler
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut said = Vec::new();
        if let Err(e) = crawler.read_to_end(&mut said) {
            assert_eq!(e.kind(), io::ErrorKind::ConnectionReset, "{role}");
        }
        assert_eq!(said.len(), says, "{role}");
    }
}

fn not_run() {
    let run = |program: &Path, start| {
        let crawler = Crawler::default();
        let notes = Notes(
            Arc::default(),
            crawler.stopper(),
            |_: &Seen, _: &Stopper| {},
        );
        crawler
            .run(program, "role:deaf", start, notes, limits())
            .unwrap_err()
    };
    let none = run(Path::new("./no-such-program"), Start::default());
    assert!(matches!(none, NotRun::System(_)), "{none}");
    let mut start = Start::default();
    start.set(Part::Rules, vec![0; Part::Rules.cap() + 1].into());
    let long = run(&myself(), start);
    assert!(matches!(long, NotRun::StartTooLong), "{long}");
}
