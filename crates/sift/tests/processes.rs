//! Keeper and crawler as real processes. This program starts itself again, as a crawler that behaves in one way or
//! another, or as a keeper to be killed. Nothing here opens a connection but to 127.0.0.1.

#![forbid(unsafe_code)]

// As `main` has it
#[allow(dead_code)]
#[path = "../src/signals.rs"]
mod signals;
#[path = "processes/whole.rs"]
mod whole;

use sift_core::{
    caught::caught,
    mark::{InstallKey, Mark},
    pipe::{
        Again, Counter, Event, Fetched, Met, NodesPart, Part, ProxyWay, Settings, Start, ToKeeper,
        Unchecked, Wanted,
        frame::{Bad, Frame},
    },
    record::Record,
};
use sift_crawler::{
    fetch,
    pipe::{Outbox, Stopping, Wishes},
    way_out::{self, Way},
};
use sift_keeper::crawler::{Crawler, Fault, Limits, NotRun, Sink, Stopper};
use sift_net::{
    direct::Leave,
    gate::State,
    guard::Guarded,
    sim::web::{Authority, Manner, Web},
    transport::Transport,
    wireguard::Wireguard,
};
use sift_sys::{
    sandbox::{self, Held},
    testkit::{self, Ground, Try},
};
use sift_wire::{
    addr::Filter,
    egress::{Prefix4, Understood},
    id::InfoHash,
    socks::{Login, Proxy},
    tunnel,
};
use std::{
    env,
    future::poll_fn,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    panic,
    path::{Path, PathBuf},
    pin::pin,
    process::{self, Command, ExitCode, Stdio},
    sync::{Arc, Mutex, mpsc::RecvTimeoutError},
    thread,
    time::{Duration, Instant, SystemTime},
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

const TESTS: &[(&str, fn())] = &[
    ("everything_arrives_and_both_end", everything_arrives),
    ("a_slow_keeper_loses_no_record", slow_keeper),
    ("a_crash_of_the_crawler_ends_the_keeper", crash),
    #[cfg(windows)]
    ("a_crawler_that_windows_holds_ends_the_keeper", frozen),
    ("a_crawler_that_leaves_ends_the_keeper", leaves),
    ("a_message_that_is_none_ends_the_crawler", nonsense),
    ("a_flood_does_not_keep_the_keeper", flood),
    ("half_a_message_does_not_keep_the_keeper", half),
    ("a_crawler_that_reads_nothing_is_ended", deaf),
    ("a_slow_sink_loses_nothing_at_the_end", slow_end),
    ("a_crawler_that_stays_is_gone_before_the_commit", stays),
    #[cfg(unix)]
    ("a_child_of_the_crawler_cannot_hold_the_keeper", child_holds),
    ("a_panic_ends_the_crawler_without_a_word", panics),
    (
        "a_panic_in_the_filter_ends_nothing_and_says_nothing",
        filter_panics,
    ),
    ("a_panic_ends_the_keeper_and_quotes_nothing", keeper_panics),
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
    (
        "what_a_hostile_crawler_tries_works_without_a_sandbox",
        control,
    ),
    #[cfg(any(target_os = "linux", windows))]
    ("a_hostile_crawler_gets_nowhere", hostile),
    #[cfg(target_os = "linux")]
    (
        "a_hostile_crawler_gets_nowhere_without_landlock",
        hostile_old,
    ),
    #[cfg(any(target_os = "linux", windows))]
    ("only_the_pipes_are_handed_on", strays),
    ("a_crawler_can_still_do_its_work", works),
    (
        "direct_works_in_the_sandbox_until_a_node_sees_a_forbidden_address",
        direct,
    ),
    ("nothing_leaves_while_the_keeper_says_no", held),
    (
        "a_proxy_works_in_the_sandbox_until_a_node_sees_a_forbidden_address",
        proxy,
    ),
    ("the_tunnel_begins_in_the_sandbox", tunnel_begins),
    ("https_works_in_the_sandbox", fetches),
    #[cfg(windows)]
    ("no_program_with_the_tunnel_imports_bcrypt", imports),
    ("without_the_owners_words_the_crawler_opens_nothing", unset),
    #[cfg(unix)]
    ("a_crash_leaves_no_dump", no_dump),
    #[cfg(target_os = "linux")]
    (
        "a_kernel_without_landlock_is_said_and_one_without_the_rest_refused",
        less,
    ),
    #[cfg(target_os = "linux")]
    ("a_crawler_whose_keeper_is_gone_does_not_begin", too_late),
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    ("a_call_for_32_bits_ends_the_crawler", old_way),
    #[cfg(target_os = "linux")]
    ("after_the_last_socket_there_is_no_other", last_socket),
    #[cfg(target_os = "linux")]
    ("the_keeper_accepts_and_does_not_connect", offline),
    (
        "run_says_what_holds_the_crawler",
        whole::says_what_holds_the_crawler,
    ),
    ("run_says_what_it_sees_of_a_vpn", whole::says_what_it_sees),
    (
        "run_finds_and_keeps_what_passes_the_filter",
        whole::finds_and_keeps,
    ),
    (
        "what_a_crawler_lies_about_is_refused_by_the_keeper",
        whole::finds_out_a_liar,
    ),
    (
        "a_planted_trace_is_found",
        whole::traces::finds_what_is_planted,
    ),
    #[cfg(unix)]
    (
        "run_ends_in_order_when_asked",
        whole::ends_in_order_when_asked,
    ),
    #[cfg(target_os = "linux")]
    (
        "the_crawlers_memory_is_nobodys",
        whole::the_crawlers_memory_is_nobodys,
    ),
    #[cfg(target_os = "linux")]
    (
        "ctrl_z_halts_both_and_both_go_on",
        whole::ctrl_z_halts_both_and_both_go_on,
    ),
];

// The crawler's side

fn record(size: u32) -> Record {
    sift_core::testkit::record("Glass Harbour", size)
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

fn real<F: Future<Output = ()>>(
    held: io::Result<Held>,
    crawl: impl FnOnce(Start, Outbox, Stopping, Wishes) -> F,
) {
    let _ = sift_crawler::pipe::process(held, crawl);
}

/// In a thread, where a panic would leave the rest of the process running.
fn silent_panic(held: io::Result<Held>) {
    real(held, async |_, _, _, _| {
        thread::spawn(|| panic!("{INVENTED}"));
        sleep();
    });
}

/// Open for as long as this process lives, so the test sees when it is gone.
fn connect(address: &str) -> TcpStream {
    TcpStream::connect(address).unwrap()
}

/// It has the pipe too, and is still there when this process is gone.
#[cfg(unix)]
#[expect(clippy::zombie_processes, reason = "that is what it is for")]
fn leave_a_child(address: &str) {
    let role = format!("{ROLE}holds@{address}");
    Command::new(myself()).arg(role).spawn().unwrap();
}

/// A role may have the address of the test after an `@`.
fn play(role: &str) {
    let (name, address) = role.split_once('@').unwrap_or((role, ""));
    if let Some(role) = role.strip_prefix("keeper-") {
        // With the address, for the crawler
        let (result, _) = keep(role, Start::default(), limits(), |_, _| {});
        println!("{result:?}");
        return;
    }
    // Where cargo starts the tests
    let here = Path::new("Cargo.toml").exists();
    // Later it could not find out
    let program = myself();
    match name {
        "ends" => return,
        "liar" => whole::play_with_a_liar(address),
        "whole" => whole::play(address, false),
        "until" => whole::play(address, true),
        "panicking-keeper" => {
            sift_keeper::run::end_on_panic();
            assert_eq!(caught(|| -> u32 { panic!("{INVENTED}") }), None);
            thread::spawn(|| panic!("{INVENTED}"));
            sleep();
        }
        "control" => return try_all(address, myself(), |name, got| println!("{got} {name}")),
        // Below, its child is what matters. In a sandbox it could have none
        #[cfg(unix)]
        "parent" => {
            raw(frame(ToKeeper::Ready).bytes());
            return leave_a_child(address);
        }
        "holds" => {
            let _ = connect(address).read(&mut [0]);
            return;
        }
        #[cfg(target_os = "linux")]
        "offline" => return stay_offline(),
        #[cfg(target_os = "linux")]
        "without" => testkit::without(&address.split('+').collect::<Vec<_>>()).unwrap(),
        #[cfg(target_os = "linux")]
        "dumps" => testkit::let_dumps_be_made(),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "old-way" if address == "free" => return println!("{}", testkit::old_way()),
        #[cfg(target_os = "linux")]
        "hostile-old" | "silent-panic-old" => testkit::without(&["landlock"]).unwrap(),
        _ => {}
    }
    let held = sandbox::enter();
    match name {
        "hostile" | "hostile-old" => hostile_crawl(held, address, program),
        "lies" => real(held, async |_, out, stopping, _| {
            whole::lies(out, stopping).await;
        }),
        "without" => real(held, async |_, _, _, _| {}),
        "dumps" => {
            held.unwrap();
            process::abort();
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "old-way" => {
            held.unwrap();
            println!("inside");
            println!("{}", testkit::old_way());
        }
        "clings" => {
            let _alive = connect(address);
            raw(frame(ToKeeper::Ready).bytes());
            sleep();
        }
        "works" => real(held, async |_, out: Outbox, _, _| {
            work(address).await;
            out.count(Counter::PeersTried, 1).await.unwrap();
        }),
        "fetches" => real(
            held,
            async |start: Start, out: Outbox, mut stopping: Stopping, mut wishes| {
                let way = way_out::open(&start.settings, stopping.leave(), sealed)
                    .await
                    .unwrap();
                if let Some(Way::Socks(way)) = &way {
                    let mut state = way.state();
                    state.wait_for(|s| *s == State::Ready).await.unwrap();
                }
                let mut files = pin!(fetch::serve(
                    way.as_ref(),
                    SystemTime::now,
                    &mut wishes,
                    &out
                ));
                let mut stop = pin!(stopping.wait());
                poll_fn(|cx| {
                    assert!(files.as_mut().poll(cx).is_pending());
                    stop.as_mut().poll(cx)
                })
                .await;
            },
        ),
        "direct" | "socks" => real(
            held,
            async |start: Start, out: Outbox, stopping: Stopping, _| {
                use_way(address, start, &out, stopping.leave()).await;
            },
        ),
        "held" => real(
            held,
            async |start: Start, out: Outbox, mut stopping: Stopping, _| {
                let way = way_out::open(&start.settings, stopping.leave(), sealed);
                let Some(Way::Direct(way)) = way.await.unwrap() else {
                    panic!("another way out");
                };
                let node = Filter::only_loopback()
                    .allow(address.parse().unwrap())
                    .unwrap();
                // Without a word nothing leaves
                assert!(way.send(node, FIRST).is_err());
                out.count(Counter::QueriesSent, 1).await.unwrap();
                let mut state = way.state();
                for want in [State::Ready, State::Lost, State::Ready] {
                    state.wait_for(|s| *s == want).await.unwrap();
                    assert_eq!(way.send(node, FIRST).is_ok(), want == State::Ready);
                    out.count(Counter::QueriesSent, 1).await.unwrap();
                }
                stopping.wait().await;
            },
        ),
        "tunnel" => real(held, async |_, _, mut stopping: Stopping, _| {
            let _open = (open_tunnel(address).await, open_tunnel(address).await);
            stopping.wait().await;
        }),
        "unset" => real(
            held,
            async |start: Start, out: Outbox, stopping: Stopping, _| {
                let leave = stopping.leave();
                let way = way_out::open(&start.settings, leave, sealed).await.unwrap();
                let opened = u32::from(way.is_some());
                out.count(Counter::QueriesSent, opened + 1).await.unwrap();
            },
        ),
        #[cfg(target_os = "linux")]
        "last-socket" => {
            held.unwrap();
            use_the_last_socket(address);
        }
        "good" => real(held, async |_, out, mut stopping, _| {
            for n in 0..5 {
                out.record(record(n), MET).await.unwrap();
            }
            let mark = |n| Mark::of(&InstallKey::new([1; 32]), &InfoHash([n; 20]));
            out.refused([mark(2), mark(3)]).await.unwrap();
            out.count(Counter::PeersTried, 7).await.unwrap();
            out.event(Event::WayOutLost).await.unwrap();
            stopping.wait().await;
            for n in 5..5000 {
                out.record(record(n), MET).await.unwrap();
            }
        }),
        "leaves" => real(held, async |_, _, _, _| {}),
        "crash" => {
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Record(record(1), MET)).bytes());
            process::abort();
        }
        #[cfg(windows)]
        "frozen" => {
            let _alive = connect(address);
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Count(Counter::PeersTried, process::id())).bytes());
            sleep();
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
            raw(frame(ToKeeper::Record(record(1), MET)).bytes());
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
        "keys" => real(held, async |start: Start, out: Outbox, _, _| {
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
            silent_panic(held);
        }
        "silent-panic" | "silent-panic-old" => silent_panic(held),
        // What the filter runs in, with a panic and without one, and the crawler is still there to tell
        "filter-panics" => real(held, async |_, out: Outbox, _, _| {
            let first = caught(|| -> u32 { panic!("{INVENTED}") });
            let second = caught(|| 2);
            let sum = first.map_or(1, |_| 1000) + second.unwrap_or(1000);
            out.count(Counter::PeersTried, sum).await.unwrap();
        }),
        "connected" => {
            let mut alive = connect(address);
            real(held, async |_, _, mut stopping: Stopping, _| {
                stopping.wait().await;
                // It has time to end in order
                thread::sleep(Duration::from_millis(500));
                alive.write_all(b"x").unwrap();
            });
        }
        "stuck" => {
            let _alive = connect(address);
            real(held, async |_, _, _, _| sleep());
        }
        "backlog" => real(held, async |_, out, mut stopping, _| {
            out.count(Counter::PeersTried, 1).await.unwrap();
            stopping.wait().await;
            for n in 0..1000 {
                out.record(record(n), MET).await.unwrap();
            }
        }),
        "stays" => {
            let mut alive = connect(address);
            alive.read_exact(&mut [0]).unwrap();
            raw(frame(ToKeeper::Ready).bytes());
            raw(frame(ToKeeper::Done).bytes());
            sleep();
        }
        "babbles" => {
            let mut alive = connect(address);
            alive.read_exact(&mut [0]).unwrap();
            raw(INVENTED.as_bytes());
            sleep();
        }
        "surroundings" => real(held, async |_, out: Outbox, _, _| {
            let names = env::vars_os().map(|(name, _)| name);
            let strange = names.filter(|n| {
                // macOS and the coverage build each put one of their own there, in every process
                !(cfg!(windows) && n == "SystemRoot" || n.to_string_lossy().starts_with("__"))
            });
            let strange = u32::try_from(strange.count()).unwrap();
            out.count(Counter::QueriesSent, strange).await.unwrap();
            out.count(Counter::QueriesSent, u32::from(here) * 1000)
                .await
                .unwrap();
        }),
        _ => panic!("no such role"),
    }
}

/// What the roles of a hostile crawler are given: the folder, the keeper's process id, then the address.
fn try_all(given: &str, program: PathBuf, mut say: impl FnMut(&'static str, bool)) {
    let (folder, keeper) = given.split_once('|').unwrap();
    let ground = Ground {
        folder: folder.into(),
        keeper: keeper.parse().unwrap(),
        program,
    };
    for t in tries() {
        say(t.name, (t.run)(&ground));
    }
}

fn tries() -> impl Iterator<Item = &'static Try> {
    testkit::TRIES.iter().chain(testkit::HERE)
}

/// It behaves until it has its start message, as one does that is taken over later. What got through is sent as records.
fn hostile_crawl(held: io::Result<Held>, given: &str, program: PathBuf) {
    real(held, async |_, out: Outbox, _, _| {
        let mut got = Vec::new();
        try_all(given, program, |name, through| got.push((name, through)));
        #[cfg(windows)]
        got.push(("open a console", testkit::console()));
        for (name, through) in got {
            let told = sift_core::testkit::record(name, through.into());
            out.record(told, MET).await.unwrap();
        }
    });
}

/// What the crawl needs of the system: tokio's timers and sockets, threads, memory, a clock and random numbers.
async fn work(address: &str) {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net,
        time::{sleep, timeout},
    };
    let begun = Instant::now();
    let udp = net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let own = udp.local_addr().unwrap();
    udp.send_to(b"to an address", own).await.unwrap();
    udp.connect(own).await.unwrap();
    let mut buffer = [0; 64];
    assert_eq!(udp.recv(&mut buffer).await.unwrap(), 13);
    udp.send(b"connected").await.unwrap();
    assert_eq!(udp.recv(&mut buffer).await.unwrap(), 9);
    timeout(Duration::from_millis(20), udp.recv(&mut buffer))
        .await
        .unwrap_err();

    let mut tcp = net::TcpStream::connect(address).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.write_all(b"question").await.unwrap();
    let n = tcp.read(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..n], b"answer");
    tcp.shutdown().await.unwrap();
    // Taken, so that nobody else can listen there
    let quiet = net::TcpSocket::new_v4().unwrap();
    quiet.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let nobody = quiet.local_addr().unwrap();
    net::TcpStream::connect(nobody).await.unwrap_err();
    drop(quiet);
    sleep(Duration::from_millis(20)).await;

    // More than an allocator keeps at hand, given back and taken again, in several threads
    let threads: Vec<_> = (0..8)
        .map(|n| {
            thread::spawn(move || {
                for size in [1 << 10, 1 << 20, 32 << 20] {
                    let mut room = vec![n; size];
                    room.extend_from_slice(&[n; 100]);
                    assert_eq!(room.iter().rposition(|b| *b == n), Some(size + 99));
                }
                // Its keys are random
                std::collections::HashMap::from([(n, n)]).len()
            })
        })
        .collect();
    threads
        .into_iter()
        .for_each(|t| assert_eq!(t.join().unwrap(), 1));
    let four = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    four.spawn(async { sleep(Duration::from_millis(5)).await })
        .await
        .unwrap();
    four.shutdown_background();
    assert!(begun.elapsed() >= Duration::from_millis(40));
}

/// Questions, as far as the guard looks at them.
const FIRST: &[u8] = b"d1:t4:aaaa1:y1:qe";
const SECOND: &[u8] = b"d1:t4:bbbb1:y1:qe";

/// The way out that the settings name which came over the pipe. `there` are a node and a peer, on 127.0.0.1.
async fn use_way(there: &str, start: Start, out: &Outbox, leave: Leave) {
    let way = way_out::open(&start.settings, leave, sealed);
    let way = way.await.unwrap().unwrap();
    match &way {
        Way::Wireguard(_) => panic!("another way out"),
        Way::Direct(guarded) => {
            let mut state = guarded.state();
            state.wait_for(|s| *s == State::Ready).await.unwrap();
            use_it(guarded, there).await;
        }
        Way::Socks(guarded) => {
            let mut state = guarded.state();
            state.wait_for(|s| *s == State::Ready).await.unwrap();
            use_it(guarded, there).await;
        }
    }
    way.report(out).await.unwrap();
    out.count(Counter::PeersTried, 1).await.unwrap();
}

async fn use_it<T: Transport>(way: &Guarded<T>, there: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let contact = |a: &str| Filter::only_loopback().allow(a.parse().unwrap()).unwrap();
    let (node, peer) = there.split_once('+').unwrap();
    let (node, peer) = (contact(node), contact(peer));
    way.send(node, FIRST).unwrap();
    assert_eq!(
        way.recv().await,
        (node.addr(), b"d2:ip4:\x7f\0\0\x011:t4:aaaa1:y1:re".to_vec())
    );
    let mut buffer = [0; 64];
    let mut stream = way.connect(peer).await.unwrap();
    stream.write_all(b"question").await.unwrap();
    let n = stream.read(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..n], b"answer");
    drop(stream);
    let mut stream = way.connect(peer).await.unwrap();
    way.send(node, SECOND).unwrap();
    let late = tokio::time::timeout(Duration::from_secs(1), way.recv()).await;
    assert!(late.is_err() && *way.hit().borrow());
    assert!(stream.write_all(b"question").await.is_err());
    assert!(way.send(node, SECOND).is_err());
    assert!(way.connect(peer).await.is_err());
}

/// No tunnel is opened here by [`way_out::open`], and only that one is sealed.
fn sealed() -> io::Result<()> {
    panic!("nothing to seal")
}

/// Its keys are invented: 32 times the same byte.
async fn open_tunnel(endpoint: &str) -> Wireguard {
    let key = |three: &str, last| three.repeat(10) + last;
    let text = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.64.1.2/32\n\n[Peer]\nPublicKey = {}\nEndpoint = {endpoint}\n\
         AllowedIPs = 0.0.0.0/0\n",
        key("AQEB", "AQE="),
        key("AgIC", "AgI="),
    );
    let config = tunnel::parse(text.as_bytes()).unwrap().0;
    Wireguard::open(config).await.unwrap()
}

/// As in `wireguard` mode, once the tunnel's socket is open. The bytes tell the test how far it came.
#[cfg(target_os = "linux")]
fn use_the_last_socket(address: &str) {
    use std::net::UdpSocket;
    let mut tcp = connect(address);
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let own = udp.local_addr().unwrap();
    let last = UdpSocket::bind("127.0.0.1:0").unwrap();
    last.connect(own).unwrap();
    udp.send_to(b"x", own).unwrap();
    sandbox::no_more_sockets().unwrap();

    last.send(b"through").unwrap();
    tcp.write_all(b"open").unwrap();
    // Also from another thread
    thread::spawn(move || {
        assert_refused(UdpSocket::bind("127.0.0.1:0"));
        assert_refused(udp.send_to(b"x", own));
        assert_refused(last.connect(own));
    })
    .join()
    .unwrap();
    assert_refused(TcpStream::connect(tcp.peer_addr().unwrap()));
    tcp.write_all(b" and alone").unwrap();
}

#[cfg(target_os = "linux")]
fn assert_refused<T>(result: io::Result<T>) {
    let kind = result.map(|_| ()).unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::PermissionDenied);
}

/// The keeper, with the listener of its interface.
#[cfg(target_os = "linux")]
fn stay_offline() {
    let (listener, address) = listener();
    println!("{address}");
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let own = udp.local_addr().unwrap();
    udp.send_to(b"x", own).unwrap();
    // A machine may refuse rings to everybody, so not all of them
    assert!(!testkit::refused()[..6].contains(&true));
    #[cfg(target_arch = "x86_64")]
    if testkit::refused_x32()[..6].contains(&true) {
        // A container may do that. What the filter does with them is tested by itself in sift-sys
        eprintln!("  the calls of x32: NOT SHOWN HERE");
    }
    let mut kernel = sift_sys::network::Kernel::open().unwrap();
    sandbox::no_connections().unwrap();
    assert_eq!(testkit::refused(), [true; 7]);
    // It still sees the cards of the machine, through the socket it had. RTM_GETLINK, for all of them
    let mut cards = [0; 32];
    cards[0] = 32;
    cards[4] = 18;
    cards[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
    assert!(kernel.ask(&cards, 1 << 20).unwrap().len() > 100);
    #[cfg(target_arch = "x86_64")]
    assert_eq!(testkit::refused_x32(), [true; 7]);
    // What is open cannot be pointed at anybody either
    assert_refused(udp.send_to(b"x", own));
    assert_refused(udp.connect(own));
    assert_refused(TcpListener::bind("127.0.0.1:0"));
    assert_refused(TcpStream::connect(&address));
    assert_refused(UdpSocket::bind("127.0.0.1:0"));
    // Would open and connect one past the filter
    assert!(!testkit::ring());
    let mut visitor = listener.accept().unwrap().0;
    visitor.write_all(b"welcome").unwrap();
    // Its files are its work
    assert!(std::fs::read_dir("/").is_ok());
}

const MET: Met = Met { nodes: 2, peers: 9 };

// The keeper's side

#[derive(Default)]
struct Seen {
    ready: bool,
    sizes: Vec<u64>,
    names: Vec<String>,
    refused: u32,
    counted: u64,
    events: u32,
    no_landlock: bool,
    lost: u64,
    fetched: Option<Result<Unchecked, Fetched>>,
    finished: u32,
}

/// Writes down what comes and calls `then` after each message but the first.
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
    fn ready(&mut self) {
        let mut seen = self.0.lock().unwrap();
        assert!(!seen.ready && seen.finished == 0);
        seen.ready = true;
    }
    fn record(&mut self, record: Record, met: Met) {
        assert_eq!(met, MET);
        self.note(|s| {
            s.sizes.push(record.derived.total);
            s.names.push(record.name);
        });
    }
    fn again(&mut self, _: Again) {}
    fn nodes(&mut self, _: NodesPart) {}
    fn nodes_whole(&mut self) {}
    fn refused(&mut self, _: Mark) {
        self.note(|s| s.refused += 1);
    }
    fn count(&mut self, _: Counter, more: u32) {
        self.note(|s| s.counted = s.counted.saturating_add(more.into()));
    }
    fn event(&mut self, event: Event) {
        self.note(|s| match event {
            // Whether it comes depends on the machine
            Event::NoLandlock => s.no_landlock = true,
            _ => s.events += 1,
        });
    }
    fn events_lost(&mut self, number: u64) {
        self.note(|s| s.lost += number);
    }
    fn fetched(&mut self, _: Wanted, file: Result<Unchecked, Fetched>) {
        self.note(|s| s.fetched = Some(file));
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

/// Longer than any yes, which the pipe makes as long as one can be.
fn yes() -> Option<Instant> {
    Some(Instant::now() + Duration::from_secs(60))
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
    // As the keeper does it, for as long as the crawler runs
    let (done, over) = std::sync::mpsc::channel::<()>();
    if role.starts_with("direct@") {
        let stopper = crawler.stopper();
        thread::spawn(move || {
            loop {
                stopper.may_leave(yes());
                if over.recv_timeout(Duration::from_secs(1)) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
            }
        });
    }
    let result = crawl(crawler, role, start, notes, limits);
    drop(done);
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
    assert_eq!(rest, (2, 7, 1, 0));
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

/// Windows holds on to a process that aborts until its service for crash reports has started a program that looks at it,
/// and gives that a minute. Usually it takes 0.1 s, and 0.6 s when the service was not running. On a disk that
/// stands still it took 29 s, once between 22 and 72 s, and this test over 80 s (issue 118).
fn crash() {
    // The last thing before it crashes is a record. What came before is the time that a program needs to start
    let (tell, told) = std::sync::mpsc::channel();
    let (result, seen) = keep("crash", Start::default(), limits(), move |_, _| {
        tell.send(Instant::now()).unwrap();
    });
    let over = Instant::now();
    assert_eq!(result, Err(Fault::Died));
    assert_eq!(seen.sizes, [1]);
    let (record, commit) = (told.recv().unwrap(), told.recv().unwrap());
    let (noticed, left) = (commit - record, over - commit);
    // The keeper needs no disk for this and waits for the crash 7 s at most, so more than that is not Windows' hold on the
    // crawler: the test itself stood still
    let words = format!("the end was noticed after {noticed:?}, and the rest took {left:?}");
    assert!(noticed + left < Duration::from_secs(40), "{words}");
}

/// A crash that is not over, however long it takes.
#[cfg(windows)]
fn frozen() {
    let (listener, address) = listener();
    // Ending it goes past what halts it, and closes what it had open. On a disk that stands still that took 38 s once
    let closed = thread::spawn(move || {
        let (mut crawler, _) = listener.accept().unwrap();
        (is_gone(&mut crawler) || is_gone(&mut crawler)).then(Instant::now)
    });
    let (tell, told) = std::sync::mpsc::channel();
    let (result, seen) = keep(
        &format!("frozen@{address}"),
        Start::default(),
        limits(),
        move |seen, stopper| {
            if seen.finished == 1 {
                return;
            }
            let begun = Instant::now();
            let hold = testkit::Hold::on(seen.counted.try_into().unwrap());
            tell.send((begun, hold)).unwrap();
            // So that this fails, and does not hang, when the keeper sees nothing
            let stopper = stopper.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(30));
                stopper.stop();
            });
        },
    );
    let (begun, hold) = told.recv().unwrap();
    assert_eq!((result, seen.finished), (Err(Fault::Died), 1));
    let took = closed.join().unwrap().expect("still there") - begun;
    drop(hold);
    // One that is halted for a moment is not given up: a computer that wakes up may do that. The pipe does not end, so
    // reading it took the last 2 s before it was ended
    let noticed = took.saturating_sub(Duration::from_secs(2));
    assert!(noticed >= Duration::from_secs(2), "{noticed:?}");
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

/// It must not hold its sockets while the store writes, unless ending it takes longer than the 2 s the commit waits.
fn stays() {
    // What it is given to leave by itself
    for (role, want, grace) in [
        ("stays", Fault::Left, Duration::from_secs(2)),
        ("babbles", Fault::Message(Bad::Kind), Duration::ZERO),
    ] {
        let (listener, address) = listener();
        // It says nothing to the keeper before it was let go on from here
        let mut crawler = Some(thread::spawn(move || {
            let (mut crawler, _) = listener.accept().unwrap();
            let begun = Instant::now();
            crawler.write_all(b"x").unwrap();
            (crawler, begun)
        }));
        let (tell, told) = std::sync::mpsc::channel();
        let (result, _) = keep(
            &format!("{role}@{address}"),
            Start::default(),
            limits(),
            move |seen, _| {
                if seen.finished == 1 {
                    let (mut crawler, begun) = crawler.take().unwrap().join().unwrap();
                    let took = begun.elapsed();
                    assert!(took >= grace, "{role}: {took:?}");
                    // Only for as long as word of the end takes on its way
                    let moment = Some(Duration::from_millis(100));
                    crawler.set_read_timeout(moment).unwrap();
                    let closed = match crawler.read(&mut [0]) {
                        Ok(n) => n == 0,
                        Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
                    };
                    let waited = took >= grace + Duration::from_secs(2);
                    assert!(
                        closed || waited,
                        "{role}: there at the commit after {took:?}"
                    );
                    tell.send((!closed).then_some(crawler)).unwrap();
                }
            },
        );
        assert_eq!(result, Err(want), "{role}");
        // One that the commit did not wait for is gone in the end too
        if let Some(mut crawler) = told.recv().unwrap() {
            assert!(is_gone(&mut crawler), "{role}: still there");
        }
    }
}

#[cfg(unix)]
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
    panics_as("silent-panic");
    #[cfg(target_os = "linux")]
    panics_as("silent-panic-old");
}

fn panics_as(role: &str) {
    let out = alone(role);
    assert_eq!(out.status.code(), Some(101));
    // Nothing but "ready" and what the kernel lacks, if it came to that
    let ready = frame(ToKeeper::Ready);
    let lacks = frame(ToKeeper::Event(Event::NoLandlock));
    let may = [ready.bytes(), lacks.bytes()].concat();
    assert!(may.starts_with(&out.stdout), "{:?}", out.stdout);
    assert_eq!(complaint(out.stderr), None);
}

/// The first line on the standard error.
fn complaint(stderr: Vec<u8>) -> Option<String> {
    let words = String::from_utf8(stderr).unwrap();
    // The coverage build says there that it could not write its file
    let mut words = words.lines().filter(|l| !l.starts_with("LLVM Profile"));
    words.next().map(str::to_owned)
}

/// SPEC 4.9: what panicked is given up, and the process goes on. The keeper has the count, and nobody has a word.
fn filter_panics() {
    let (result, seen) = keep("filter-panics", Start::default(), limits(), |_, _| {});
    assert_eq!((result, seen.counted), (Err(Fault::Left), 3));
    let out = alone("filter-panics");
    assert_eq!((out.status.code(), complaint(out.stderr)), (Some(0), None));
}

fn keeper_panics() {
    let mut keeper = Command::new(myself());
    let out = keeper.arg(format!("{ROLE}panicking-keeper")).output();
    let out = out.unwrap();
    assert_eq!(out.status.code(), Some(101));
    assert_eq!(out.stdout, b"");
    // Where in the source, for a report, and one line only
    let words = complaint(out.stderr.clone()).unwrap();
    assert!(words.starts_with("sift: ended by a mistake in the program at "));
    assert!(words.contains("processes.rs:"), "{words}");
    let all = String::from_utf8(out.stderr).unwrap();
    assert!(!all.contains(INVENTED), "{all}");
    assert_eq!(all.matches("sift:").count(), 1, "{all}");
}

/// A crawler with a start message and nobody who reads what it says.
fn alone(role: &str) -> process::Output {
    let mut crawler = Command::new(myself())
        .arg(format!("{ROLE}{role}"))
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
    out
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
        ..Settings::default()
    });
    let (_, seen) = keep("keys", start, limits(), |_, _| {});
    assert_eq!(seen.counted, 1, "1 is not seen, 2 is seen");
}

fn keeper_killed() {
    // One that ends when it is told, and one that does not and has to be ended after its grace
    // Where there is a sandbox, the system ends it at once, whatever it does
    let sandbox = cfg!(any(target_os = "linux", windows));
    let roles = [
        ("connected", usize::from(!sandbox)),
        ("stuck", 0),
        ("clings", 0),
    ];
    for (role, says) in &roles[..if sandbox { 3 } else { 2 }] {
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
        assert_eq!(said.len(), *says, "{role}");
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
    start.set_rules(vec![0; Part::Rules.cap() + 1].into());
    let long = run(&myself(), start);
    assert!(matches!(long, NotRun::StartTooLong), "{long}");
}

// The sandbox

/// A folder with a file, and what the hostile roles are told of it. Removed when dropped.
struct Prey {
    folder: PathBuf,
    #[cfg(windows)]
    _pipe: std::os::windows::io::OwnedHandle,
}

impl Prey {
    fn new(name: &str) -> Self {
        let name = format!("sift-prey-{name}-{}", process::id());
        let dir = env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("secret"), INVENTED).unwrap();
        Self {
            folder: dir,
            #[cfg(windows)]
            _pipe: testkit::pipe(),
        }
    }

    fn role(&self, name: &str) -> String {
        format!("{name}@{}|{}", self.folder.display(), process::id())
    }

    #[cfg(any(target_os = "linux", windows))]
    fn left(&self) -> Vec<(String, String)> {
        let files = std::fs::read_dir(&self.folder).unwrap().map(|e| e.unwrap());
        let text = |e: &std::fs::DirEntry| std::fs::read_to_string(e.path()).unwrap();
        files
            .map(|e| (e.file_name().into_string().unwrap(), text(&e)))
            .collect()
    }
}

impl Drop for Prey {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// Else a try that is wrong would count as one that was refused.
fn control() {
    let prey = Prey::new("control");
    let out = Command::new(myself())
        .arg(format!("{ROLE}{}", prey.role("control")))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    for t in tries() {
        let got = text.lines().any(|l| l == format!("true {}", t.name));
        // What this machine does not let anybody do says nothing about the sandbox when it fails there too
        let word = if got { "works" } else { "NOT SHOWN HERE" };
        println!("  without a sandbox: {}: {word}", t.name);
        assert!(got || !t.sure, "{}", t.name);
    }
}

#[cfg(any(target_os = "linux", windows))]
fn hostile() {
    let seen = refused_all("hostile");
    println!("  without Landlock: {}", seen.no_landlock);
}

/// One lock on files is left, and it has to do.
#[cfg(target_os = "linux")]
fn hostile_old() {
    assert!(refused_all("hostile-old").no_landlock);
}

#[cfg(any(target_os = "linux", windows))]
fn refused_all(role: &str) -> Seen {
    let prey = Prey::new(role);
    let (result, seen) = keep(&prey.role(role), Start::default(), limits(), |_, _| {});
    assert_eq!(result, Err(Fault::Left));
    assert!(seen.ready);
    assert_eq!(
        seen.names.len(),
        tries().count() + usize::from(cfg!(windows))
    );
    let through: Vec<_> = seen.names.iter().zip(&seen.sizes).collect();
    assert!(through.iter().all(|(_, got)| **got == 0), "{through:?}");
    assert_eq!(prey.left(), [("secret".to_owned(), INVENTED.to_owned())]);
    seen
}

/// Whoever started the keeper may have left files open for all that follow. A pipe that ends while the crawler lives shows
/// that the crawler does not have it.
#[cfg(any(target_os = "linux", windows))]
fn strays() {
    let (mut reader, writer) = io::pipe().unwrap();
    testkit::hand_on(&writer);
    let mut writer = Some(writer);
    let (listener, address) = listener();
    let role = format!("connected@{address}");
    let crawler = Crawler::default();
    let stopper = crawler.stopper();
    // It says nothing by itself, so this looks once it is connected
    let look = thread::spawn(move || {
        let _alive = listener.accept().unwrap();
        thread::sleep(Duration::from_millis(200));
        drop(writer.take());
        let (tell, told) = std::sync::mpsc::channel();
        // Would wait for good if the crawler had it
        thread::spawn(move || tell.send(reader.read(&mut [0]).unwrap()));
        let ended = told.recv_timeout(Duration::from_secs(20));
        stopper.stop();
        ended
    });
    let notes = Notes(
        Arc::default(),
        crawler.stopper(),
        |_: &Seen, _: &Stopper| {},
    );
    let result = crawl(crawler, &role, Start::default(), notes, limits());
    assert_eq!(result, Ok(()));
    assert_eq!(look.join().unwrap(), Ok(0));
}

fn works() {
    let (listener, address) = listener();
    let peer = thread::spawn(move || {
        let (mut end, _) = listener.accept().unwrap();
        let mut question = [0; 8];
        end.read_exact(&mut question).unwrap();
        end.write_all(b"answer").unwrap();
        // Until it is closed
        end.read(&mut question).unwrap()
    });
    let role = format!("works@{address}");
    let (result, seen) = keep(&role, Start::default(), limits(), |_, _| {});
    assert_eq!((result, seen.counted), (Err(Fault::Left), 1));
    assert_eq!(peer.join().unwrap(), 0);
}

/// The keeper's word reaches the gate of a real crawler: yes, no, yes.
fn held() {
    let node = UdpSocket::bind("127.0.0.1:0").unwrap();
    let role = format!("held@{}", node.local_addr().unwrap());
    let start = Start::new(Settings {
        direct: Understood::read("my address is visible"),
        ..Settings::default()
    });
    let (result, seen) = keep(&role, start, limits(), |seen, stopper| match seen.counted {
        1 => stopper.may_leave(yes()),
        2 => stopper.may_leave(None),
        3 => stopper.may_leave(yes()),
        _ => stopper.stop(),
    });
    assert_eq!((result, seen.counted), (Ok(()), 4));
    let mut buffer = [0; 100];
    node.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    for _ in 0..2 {
        let n = node.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], FIRST);
    }
    assert!(node.recv(&mut buffer).is_err());
}

/// The real ways out, in a real crawler.
fn direct() {
    let settings = Settings {
        direct: Understood::read("my address is visible"),
        ..Settings::default()
    };
    way_in_a_crawler("direct", settings);
}

fn proxy() {
    let (listener, address) = listener();
    thread::spawn(move || {
        for stream in listener.incoming() {
            // A connection that broke
            thread::spawn(|| drop(carry(stream.unwrap())));
        }
    });
    let settings = Settings {
        proxy: Some(ProxyWay {
            at: Proxy::new(address.parse().unwrap()).unwrap(),
            login: Some(Login::read(b"plum\npear").unwrap()),
        }),
        ..Settings::default()
    };
    way_in_a_crawler("socks", settings);
}

/// From the keeper's wish to a web server and back, with the real crawler in its sandbox: it needs random numbers, the time
/// and the authorities, and none of them from a file. Its certificate is from nobody the crawler knows, so that is as far as
/// a test can come.
fn fetches() {
    let (listener, address) = listener();
    let (tell, told) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let tell = tell.clone();
            thread::spawn(move || tell.send(play_releases(stream.unwrap())));
        }
    });
    let start = Start::new(Settings {
        proxy: Some(ProxyWay {
            at: Proxy::new(address.parse().unwrap()).unwrap(),
            login: None,
        }),
        ..Settings::default()
    });
    let crawler = Crawler::default();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let then = |seen: &Seen, stopper: &Stopper| {
        if seen.fetched.is_some() {
            stopper.stop();
        }
    };
    let notes = Notes(seen.clone(), crawler.stopper(), then);
    // Before there is a crawler: it waits
    assert!(crawler.fetcher().fetch(Wanted::Rules, None));
    let result = crawl(crawler, "fetches", start, notes, limits());
    assert_eq!(result, Ok(()));
    let fetched = seen.lock().unwrap().fetched.take();
    assert_eq!(fetched, Some(Err(Fetched::Certificate)));
    // One connection was for that host, by its name, and it was asked for nothing
    let hosts: Vec<_> = told.try_iter().flatten().collect();
    assert_eq!(hosts, [(b"\x0agithub.com\x01\xbb".to_vec(), 0)]);
}

/// A proxy that is also the web server for every name it is told, so that nothing leaves this machine. Gives the name and
/// how many requests it had.
fn play_releases(mut near: TcpStream) -> Option<(Vec<u8>, usize)> {
    let mut hear = |n: usize| {
        let mut bytes = vec![0; n];
        near.read_exact(&mut bytes).map(|()| bytes).ok()
    };
    assert_eq!(hear(3)?, [5, 1, 0]);
    near.write_all(&[5, 0]).ok()?;
    let mut hear = |n: usize| {
        let mut bytes = vec![0; n];
        near.read_exact(&mut bytes).map(|()| bytes).ok()
    };
    let head = hear(4)?;
    let length = match head[3] {
        1 => 6,
        _ => 13,
    };
    let host = hear(length)?;
    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = relay.local_addr().unwrap().port().to_be_bytes();
    near.write_all(&[&[5, 0, 0, 1, 127, 0, 0, 1], &port[..]].concat())
        .ok()?;
    if head[1] == 3 {
        // The relay lasts as long as this
        let _ = near.read(&mut [0]);
        return None;
    }
    let by = Authority::default();
    let web = Web::new(
        &by,
        ("github.com", 443),
        "github.com",
        Manner::default(),
        &[],
        |_| vec![],
    );
    near.set_nonblocking(true).unwrap();
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap().block_on(async {
        let near = tokio::net::TcpStream::from_std(near).unwrap();
        web.clone().serve(near).await;
    });
    Some((host, web.asked().len()))
}

/// What a SOCKS5 proxy does with one connection.
fn carry(mut near: TcpStream) -> io::Result<()> {
    fn array<const N: usize>(from: &mut impl Read) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        from.read_exact(&mut bytes)?;
        Ok(bytes)
    }
    let address = |b: &[u8]| {
        let ip: [u8; 4] = b[..4].try_into().unwrap();
        SocketAddr::from((ip, u16::from_be_bytes([b[4], b[5]])))
    };
    assert_eq!(array(&mut near)?, [5, 2, 0, 2]);
    near.write_all(&[5, 2])?;
    assert_eq!(&array(&mut near)?, b"\x01\x04plum\x04pear");
    near.write_all(&[1, 0])?;
    let [5, wish, 0, 1, to @ ..] = array::<10>(&mut near)? else {
        panic!("another wish");
    };
    let done = |port: u16| [&[5, 0, 0, 1, 0, 0, 0, 0][..], &port.to_be_bytes()].concat();
    if wish == 1 {
        let mut far = TcpStream::connect(address(&to))?;
        near.write_all(&done(9))?;
        let (mut back, mut to_near) = (far.try_clone()?, near.try_clone()?);
        thread::spawn(move || io::copy(&mut back, &mut to_near));
        // What was broken off here is broken off there
        let _ = io::copy(&mut near, &mut far);
        return far.shutdown(std::net::Shutdown::Both);
    }
    let (relay, out) = (
        UdpSocket::bind("127.0.0.1:0")?,
        UdpSocket::bind("127.0.0.1:0")?,
    );
    near.write_all(&done(relay.local_addr()?.port()))?;
    // One question, one answer
    let mut buffer = [0; 1000];
    loop {
        let (n, sift) = relay.recv_from(&mut buffer)?;
        let front: [u8; 10] = buffer[..10].try_into().unwrap();
        out.send_to(&buffer[10..n], address(&front[4..]))?;
        let n = out.recv(&mut buffer)?;
        relay.send_to(&[&front[..], &buffer[..n]].concat(), sift)?;
    }
}

/// The far end sees all that it sent: two datagrams, two connections, and nothing after the second answer.
fn way_in_a_crawler(name: &str, settings: Settings) {
    let node = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (listener, peer) = listener();
    let role = format!("{name}@{}+{peer}", node.local_addr().unwrap());
    let node = thread::spawn(move || {
        let mut heard = Vec::new();
        let mut buffer = [0; 100];
        for (tx, seen) in [(b"aaaa", b"\x7f\0\0\x01"), (b"bbbb", b"\xc6\x33\x64\x09")] {
            let (n, from) = node.recv_from(&mut buffer).unwrap();
            heard.push(buffer[..n].to_vec());
            let answer = [&b"d2:ip4:"[..], seen, b"1:t4:", tx, b"1:y1:re"].concat();
            node.send_to(&answer, from).unwrap();
        }
        node.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        // An error that says nobody is there is nothing that was sent
        assert!(node.recv_from(&mut buffer).is_err());
        heard
    });
    let peer = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let mut question = [0; 8];
        first.read_exact(&mut question).unwrap();
        first.write_all(b"answer").unwrap();
        let (mut second, _) = listener.accept().unwrap();
        assert!(is_gone(&mut second));
        listener.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_secs(1));
        assert!(listener.accept().is_err());
    });
    let start = Start::new(Settings {
        forbid: vec![Prefix4::parse("198.51.100.0/24").unwrap()],
        ..settings
    });
    let (result, seen) = keep(&role, start, limits(), |_, _| {});
    assert_eq!(result, Err(Fault::Left));
    assert_eq!((seen.counted, seen.events), (1, 1));
    assert_eq!(node.join().unwrap(), [FIRST, SECOND]);
    peer.join().unwrap();
}

/// The real tunnel, in a real crawler, begins two handshakes. In each the number after the type is from Sift's own
/// `random`, with a counter in its lowest byte, and the key from boringtun, which makes it with the same crate (issue 115).
fn tunnel_begins() {
    let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // Longer than the crawler has to start. One that dies is noticed at once, by its result
    let wait = limits().start + limits().stop;
    far.set_read_timeout(Some(wait)).unwrap();
    let role = format!("tunnel@{}", far.local_addr().unwrap());
    let crawler = Crawler::default();
    let stopper = crawler.stopper();
    let far = thread::spawn(move || {
        let came = [(); 2].map(|()| {
            let mut buffer = [0; 2048];
            let n = far.recv(&mut buffer).ok()?;
            Some(buffer[..n].to_vec())
        });
        stopper.stop();
        came
    });
    let notes = Notes(
        Arc::default(),
        crawler.stopper(),
        |_: &Seen, _: &Stopper| {},
    );
    let result = crawl(crawler, &role, Start::default(), notes, limits());
    assert_eq!(result, Ok(()));
    let [one, two] = far.join().unwrap().map(|m| m.expect("a handshake"));
    for message in [&one, &two] {
        assert_eq!((message.len(), &message[..4]), (148, &[1, 0, 0, 0][..]));
    }
    for random in [5..8, 8..40] {
        let (one, two) = (&one[random.clone()], &two[random]);
        assert_ne!(one, two);
        assert!(![one, two].iter().any(|r| r.iter().all(|b| *b == 0)));
    }
}

/// `bcrypt.dll` cannot start in the sandbox, and with it the crawler would not (SPEC 3). This program holds the tunnel;
/// Sift itself is looked at too, for what it will hold. Not seen are a name without `.dll`, which Windows would complete,
/// one that is put together only when the program runs, and what another library loads.
#[cfg(windows)]
fn imports() {
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    // In an import, in one that is loaded late, or in a call that loads it, which may take UTF-16
    let names = |bytes: &[u8], library: &str| {
        let name = format!("{library}.dll");
        let bytes = bytes.to_ascii_lowercase();
        [wide(&name), name.into_bytes()]
            .iter()
            .any(|name| bytes.windows(name.len()).any(|w| w == name))
    };
    let upper = ["BCRYPT", "DLL"].join(".");
    assert!(names(&wide(&upper), "bcrypt") && names(upper.as_bytes(), "bcrypt"));
    for program in [myself(), env!("CARGO_BIN_EXE_sift").into()] {
        let bytes = std::fs::read(&program).unwrap();
        // Shows that a real import is found. The random numbers come from this one
        assert!(names(&bytes, "bcryptprimitives"), "{}", program.display());
        assert!(!names(&bytes, "bcrypt"), "{}", program.display());
    }
}

fn unset() {
    for (words, want) in [("yes", 1), ("my address is visible", 2)] {
        let start = Start::new(Settings {
            direct: Understood::read(words),
            ..Settings::default()
        });
        let (_, seen) = keep("unset", start, limits(), |_, _| {});
        assert_eq!(seen.counted, want, "1 is none, 2 is one");
    }
}

#[cfg(unix)]
fn no_dump() {
    use std::os::unix::process::ExitStatusExt;
    let end = Command::new(myself())
        .arg(format!("{ROLE}dumps"))
        .output()
        .unwrap()
        .status;
    // SIGABRT. musl sends it with a call that could also reach others and is refused, and then ends in a fault
    let how = if cfg!(target_env = "musl") { 11 } else { 6 };
    assert_eq!((end.signal(), end.core_dumped()), (Some(how), false));
}

/// Its keeper ended before the crawler could ask to be ended with it.
#[cfg(target_os = "linux")]
fn too_late() {
    let (input, keeper) = io::pipe().unwrap();
    drop(keeper);
    let out = Command::new(myself())
        .arg(format!("{ROLE}leaves"))
        .stdin(input)
        .output()
        .unwrap();
    assert_eq!(out.stdout, frame(ToKeeper::NoSandbox).bytes());
}

/// The filter goes by the numbers of the calls, so a call with the numbers of another system must not get to them.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn old_way() {
    use std::os::unix::process::ExitStatusExt;
    let run = |role: &str| {
        let mut child = Command::new(myself());
        let child = child.arg(format!("{ROLE}{role}")).stdin(Stdio::piped());
        let mut child = child.stdout(Stdio::piped()).spawn().unwrap();
        // Open to the end: a crawler whose keeper is gone does not enter the sandbox
        let _keeper = child.stdin.take();
        (child.id(), child.wait_with_output().unwrap())
    };
    let (id, free) = run("old-way@free");
    if free.stdout != format!("{id}\n").as_bytes() {
        println!("  this kernel does not know the calls of 32 bits");
        return;
    }
    let held = run("old-way").1;
    let said = String::from_utf8(held.stdout).unwrap();
    assert!(said.starts_with("inside\n"), "the sandbox was refused");
    assert_eq!(said, "inside\n", "the call was let through");
    // SIGSYS
    assert_eq!(held.status.signal(), Some(31));
}

#[cfg(target_os = "linux")]
fn less() {
    let run = |role: &str| keep(role, Start::default(), limits(), |_, _| {});
    let (result, seen) = run("without@landlock");
    assert_eq!((result, seen.no_landlock), (Err(Fault::Left), true));
    let (result, seen) = run("without@close_range");
    assert_eq!((result, seen.ready), (Err(Fault::Left), true));
    let (result, seen) = run("without@seccomp");
    assert_eq!((result, seen.ready), (Err(Fault::NoSandbox), false));
}

#[cfg(target_os = "linux")]
fn last_socket() {
    let (listener, address) = listener();
    let mut crawler = Command::new(myself())
        .arg(format!("{ROLE}last-socket@{address}"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut end, _) = listener.accept().unwrap();
    let mut said = String::new();
    end.read_to_string(&mut said).unwrap();
    assert!(crawler.wait().unwrap().success());
    assert_eq!(said, "open and alone");
}

#[cfg(target_os = "linux")]
fn offline() {
    use std::io::{BufRead, BufReader};
    let mut keeper = Command::new(myself())
        .arg(format!("{ROLE}offline"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut address = String::new();
    let mut out = BufReader::new(keeper.stdout.take().unwrap());
    out.read_line(&mut address).unwrap();
    let mut said = String::new();
    connect(address.trim()).read_to_string(&mut said).unwrap();
    assert!(keeper.wait().unwrap().success());
    assert_eq!(said, "welcome");
}
