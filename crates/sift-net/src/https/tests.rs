// Named so, since coverage leaves out what is called `tests.rs`
#[path = "tests/real/tests.rs"]
mod real;

use super::*;
use crate::sim::{
    self, Link, Reply, Sim, SimStream, What, World,
    emission::Rule,
    run,
    web::{Act, Authority, Good, Manner, Web, file, moved, noise, now},
};
use std::{cell::Cell, net::SocketAddrV4, task::Context};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, sleep},
};

const FILES: &str = "files.example";
const OTHER: &str = "other.example";
const PATH: &str = "/plum/rules.bin";
const SEC: Duration = Duration::from_secs(1);

fn host(name: &str, port: u16) -> Host {
    let name = Name::new(name).unwrap();
    Host { name, port }
}

/// The file of these tests, which may be on either host.
fn wanted(most: usize) -> File {
    File {
        hosts: vec![host(FILES, 443), host(OTHER, 443)],
        target: Target::new(PATH).unwrap(),
        most,
        time: 120 * SEC,
    }
}

fn at(last: u8) -> SocketAddrV4 {
    SocketAddrV4::new([185, 0, 0, last].into(), 443)
}

/// What is behind an address.
#[derive(Clone)]
enum There {
    Web(Arc<Web>),
    Refuses,
    Silent,
    /// Says this instead of TLS and waits.
    Says(&'static [u8]),
}

struct Net(Vec<(SocketAddrV4, There)>);

impl World for Net {
    fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        panic!("a datagram")
    }

    fn connection(&mut self, to: SocketAddrV4, _: Duration) -> sim::Answer {
        let there = self.0.iter().find(|(at, _)| *at == to);
        match there.expect("an address that was named").1.clone() {
            There::Web(web) => sim::Answer::Accept(Box::new(|s| Box::pin(web.serve(s)))),
            There::Refuses => sim::Answer::Refused,
            There::Silent => sim::Answer::Silent,
            There::Says(bytes) => sim::Answer::Accept(Box::new(move |mut s: SimStream| {
                Box::pin(async move {
                    s.write_all(bytes).await.unwrap();
                    let _ = s.read_to_end(&mut Vec::new()).await;
                })
            })),
        }
    }
}

struct Place {
    sim: Sim,
    tls: Tls,
    webs: Vec<Arc<Web>>,
    /// When the last fetch was over.
    ended: Cell<Instant>,
}

impl Place {
    /// `files.example` at the address 80, and `other.example` at 81.
    fn new(files: There, other: There, by: &Authority) -> Self {
        let webs = [&files, &other].into_iter().filter_map(|t| match t {
            There::Web(web) => Some(web.clone()),
            _ => None,
        });
        let webs = webs.collect();
        let net = Net(vec![(at(80), files), (at(81), other)]);
        let sim = Sim::new(1, Link::default(), net);
        sim.host(FILES, at(80));
        sim.host(OTHER, at(81));
        let tls = Tls::trusting(by.roots(), now());
        let ended = Cell::new(Instant::now());
        Self {
            sim,
            tls,
            webs,
            ended,
        }
    }

    /// One host, which does this with every request.
    fn doing(acts: Vec<Act>) -> Self {
        Self::with(Manner::default(), acts)
    }

    fn with(manner: Manner, acts: Vec<Act>) -> Self {
        let by = Authority::default();
        let script = move |_: &str| acts.clone();
        let web = Web::new(&by, (FILES, 443), FILES, manner, &[PATH], script);
        Self::new(There::Web(web), There::Refuses, &by)
    }

    async fn get(&self, file: &File, day: Option<Day>) -> Result<Got, Failed> {
        let filter = Filter::new(vec![]);
        let got = fetch(&self.sim, &self.tls, file, day, &filter).await;
        self.ended.set(Instant::now());
        // Whether that was all that Sift said shows only now
        for web in &self.webs {
            web.over().await;
        }
        got
    }

    async fn plain(&self) -> Result<Got, Failed> {
        self.get(&wanted(1000), None).await
    }

    fn connects(&self) -> usize {
        let sent = self.sim.sent().into_iter();
        sent.filter(|s| matches!(s.what, What::Connect(_))).count()
    }

    fn asked(&self) -> usize {
        self.webs.iter().map(|w| w.asked().len()).sum()
    }
}

fn got(bytes: &[u8]) -> Result<Got, Failed> {
    Ok(Got::File(bytes.to_vec()))
}

/// What a host says after the code 200, and how it ends.
fn says(head: &str, body: &[u8], close: bool) -> Vec<Act> {
    let all = [b"HTTP/1.1 200 OK\r\n", head.as_bytes(), b"\r\n", body].concat();
    let mut acts = vec![Act::Say(all)];
    acts.extend(close.then_some(Act::Close));
    acts
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let chunks = body.chunks(300);
    let chunks = chunks.map(|c| [format!("{:x}\r\n", c.len()).as_bytes(), c, b"\r\n"].concat());
    [&chunks.collect::<Vec<_>>().concat()[..], b"0\r\n\r\n"].concat()
}

#[test]
fn a_file_comes_whole_with_each_kind_of_tls() {
    let long = noise(1 << 20);
    for (old, picky) in [(false, false), (false, true), (true, false), (true, true)] {
        let (long, want) = (file(&long), long.clone());
        run(async move {
            let manner = Manner {
                old,
                picky,
                ..Manner::default()
            };
            let place = Place::with(manner, long);
            assert_eq!(place.get(&wanted(1 << 20), None).await, got(&want));
            // Again: the simulator's check finds whatever would tell the host that it is the same Sift
            assert_eq!(place.get(&wanted(1 << 20), None).await, got(&want));
            assert_eq!((place.connects(), place.asked()), (2, 2));
        });
    }
}

#[test]
fn only_what_is_newer_than_the_day_is_taken() {
    run(async {
        let by = Authority::default();
        let script = |asked: &str| match asked.contains("Since: Sun, 27 Dec 2026 00:00:00 GMT") {
            true => vec![Act::Say(
                b"HTTP/1.1 304 Not Modified\r\nETag: \"id\"\r\n\r\n".into(),
            )],
            false => file(b"moss"),
        };
        let manner = Manner::default();
        let web = Web::new(&by, (FILES, 443), FILES, manner, &[PATH], script);
        let place = Place::new(There::Web(web), There::Refuses, &by);
        let day = |n| Some(Day::new(n).unwrap());
        assert_eq!(place.get(&wanted(9), day(20_814)).await, Ok(Got::NotNewer));
        assert_eq!(place.get(&wanted(9), day(20_813)).await, got(b"moss"));
        assert_eq!(place.get(&wanted(9), None).await, got(b"moss"));
    });
    // To one who asked without a day it says nothing
    run(async {
        let acts = vec![Act::Say(b"HTTP/1.1 304 Not Modified\r\n\r\n".into())];
        assert_eq!(Place::doing(acts).plain().await, Err(Failed::Nonsense));
    });
}

/// Two hosts, of which the first sends Sift to `to`. Both may be asked for these paths.
async fn sent_to(to: &'static str, paths: &'static [&str]) -> (Result<Got, Failed>, usize) {
    let by = Authority::default();
    let web = |name: &str| {
        let own = name == FILES;
        let script = move |asked: &str| match own && asked.starts_with(&format!("GET {PATH} ")) {
            true => moved(to),
            false => file(b"moss"),
        };
        There::Web(Web::new(
            &by,
            (name, 443),
            name,
            Manner::default(),
            paths,
            script,
        ))
    };
    let place = Place::new(web(FILES), web(OTHER), &by);
    let got = place.plain().await;
    assert_eq!(place.connects(), place.asked());
    (got, place.asked())
}

#[test]
fn a_redirect_leads_to_a_host_of_the_list_and_nowhere_else() {
    for (to, path) in [
        (
            "https://other.example/x?sig=a%2Fb",
            &[PATH, "/x?sig=a%2Fb"][..],
        ),
        ("https://OTHER.example:443/x", &[PATH, "/x"]),
        ("https://files.example/x", &[PATH, "/x"]),
        ("/x", &[PATH, "/x"]),
    ] {
        let end = run(sent_to(to, path));
        assert_eq!(end, (got(b"moss"), 2), "{to}");
    }
    for to in [
        "https://elsewhere.example/x",
        "https://files.example.elsewhere.example/x",
        "https://files.example@elsewhere.example/x",
        "https://other.example:8443/x",
        "https://185.0.0.81/x",
        "http://other.example/x",
        "http://files.example/plum/rules.bin",
        "//other.example/x",
        "",
    ] {
        let end = run(sent_to(to, &[PATH]));
        assert_eq!(end, (Err(Failed::Elsewhere), 1), "{to}");
    }
}

#[test]
fn a_circle_of_redirects_ends() {
    // To itself
    let end = run(sent_to("/plum/rules.bin", &[PATH]));
    assert_eq!(end, (Err(Failed::TooOften), MOVES + 1));
    // From one to the other and back, and so many moves that lead to the end
    for (moves, want) in [(MOVES, got(b"moss")), (MOVES + 1, Err(Failed::TooOften))] {
        run(async {
            let by = Authority::default();
            let left = Arc::new(std::sync::Mutex::new(moves));
            let web = |name, next: &'static str| {
                let left = left.clone();
                let script = move |_: &str| {
                    let mut left = left.lock().unwrap();
                    if *left == 0 {
                        return file(b"moss");
                    }
                    *left -= 1;
                    moved(next)
                };
                There::Web(Web::new(
                    &by,
                    (name, 443),
                    name,
                    Manner::default(),
                    &[PATH],
                    script,
                ))
            };
            let there = web(FILES, "https://other.example/plum/rules.bin");
            let back = web(OTHER, "https://files.example/plum/rules.bin");
            let place = Place::new(there, back, &by);
            assert_eq!(place.plain().await, want);
            assert_eq!(place.asked(), MOVES + 1);
        });
    }
}

#[test]
fn a_file_may_be_so_long_and_not_longer() {
    let fits = noise(1000);
    let over = noise(1001);
    let length = |b: &[u8]| format!("Content-Length: {}\r\n", b.len());
    let chunks = "Transfer-Encoding: chunked\r\n";
    for (acts, want) in [
        (says(&length(&fits), &fits, true), got(&fits)),
        (says(&length(&over), &over, true), Err(Failed::TooLarge)),
        // At once, and not when it has come
        (says(&length(&over), &[], false), Err(Failed::TooLarge)),
        (says(chunks, &chunked(&fits), true), got(&fits)),
        (says(chunks, &chunked(&over), true), Err(Failed::TooLarge)),
        // Until the host closes
        (says("", &fits, true), got(&fits)),
        (says("", &over, true), Err(Failed::TooLarge)),
    ] {
        run(async { assert_eq!(Place::doing(acts).plain().await, want) });
    }
}

#[test]
fn an_end_that_comes_too_early_is_no_file() {
    let half = b"Content-Length: 9\r\n";
    let half = str::from_utf8(half).unwrap();
    let chunks = "Transfer-Encoding: chunked\r\n";
    for acts in [
        says(half, b"moss", true),
        says(half, b"moss", false),
        says(chunks, b"4\r\nmoss\r\n", true),
        says(chunks, b"4\r\nmoss\r\n", false),
        // Without a length only the word of TLS says that it is whole: anybody can end a connection
        says("", b"moss", false),
        vec![Act::Close],
        vec![],
    ] {
        run(async { assert_eq!(Place::doing(acts).plain().await, Err(Failed::Cut)) });
    }
    // In the handshake
    for gone_after in [1, 100, 500] {
        run(async {
            let manner = Manner {
                gone_after,
                ..Manner::default()
            };
            let place = Place::with(manner, file(b"moss"));
            assert_eq!(place.plain().await, Err(Failed::Cut));
            assert_eq!(place.asked(), 0);
        });
    }
}

#[test]
fn what_a_host_says_wrong_has_its_reason() {
    let answer = |text: &str| vec![Act::Say(text.as_bytes().to_vec())];
    let long = format!("HTTP/1.1 200 OK\r\nA: {}", "a".repeat(http::MAX_HEAD));
    for (acts, want) in [
        (answer("HTTP/1.1 404 Not Found\r\n\r\n"), Failed::Refused),
        (answer("HTTP/1.1 500 x\r\n\r\n"), Failed::Refused),
        (answer("moss moss moss\r\n"), Failed::Nonsense),
        (answer(&long), Failed::Nonsense),
    ] {
        run(async { assert_eq!(Place::doing(acts).plain().await, Err(want)) });
    }
}

#[test]
fn a_host_has_to_prove_who_it_is_before_it_is_asked() {
    let judged = |certified: &'static str, good: Good, trusted: bool| {
        run(async move {
            let (by, stranger) = (Authority::default(), Authority::default());
            let manner = Manner {
                good,
                ..Manner::default()
            };
            let web = |by| {
                let script = |_: &str| file(b"moss");
                Web::new(by, (FILES, 443), certified, manner, &[PATH], script)
            };
            let web = match trusted {
                true => web(&by),
                false => web(&stranger),
            };
            let place = Place::new(There::Web(web), There::Refuses, &by);
            let got = place.plain().await;
            assert_eq!(place.asked(), usize::from(got.is_ok()));
            got
        })
    };
    let good = sim::web::NOW;
    assert_eq!(judged(FILES, good, true), got(b"moss"));
    // The hour in which it is noon
    assert_eq!(
        judged(FILES, ["261227120000Z", "261227120001Z"], true),
        got(b"moss")
    );
    for (name, good, trusted) in [
        (OTHER, good, true),
        ("files.example.other.example", good, true),
        // Expired, and not good yet
        (FILES, ["251201000000Z", "261227115959Z"], true),
        (FILES, ["261227120001Z", "271201000000Z"], true),
        (FILES, good, false),
    ] {
        let judged = judged(name, good, trusted);
        assert_eq!(judged, Err(Failed::Certificate), "{name} {good:?}");
    }
    // The list that is built in knows nobody that was made up here
    run(async {
        let mut place = Place::doing(file(b"moss"));
        place.tls = Tls::new(now());
        assert_eq!(place.plain().await, Err(Failed::Certificate));
        assert_eq!(place.asked(), 0);
    });
    // Nor does a clock from before 1970 fit any
    let by = Authority::default();
    run(async {
        let web = Web::new(&by, (FILES, 443), FILES, Manner::default(), &[PATH], |_| {
            file(b"moss")
        });
        let mut place = Place::new(There::Web(web), There::Refuses, &by);
        place.tls = Tls::trusting(by.roots(), SystemTime::UNIX_EPOCH - SEC);
        assert_eq!(place.plain().await, Err(Failed::Certificate));
    });
}

#[test]
fn the_list_that_is_built_in_is_not_empty() {
    assert!(webpki_roots::TLS_SERVER_ROOTS.len() > 50);
}

#[test]
fn nothing_but_tls_of_today_is_spoken() {
    // The answer of a server that has TLS 1.1 at most
    const OLD: &[u8] = b"\x16\x03\x02\x00\x2a\x02\x00\x00\x26\x03\x02\
        aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\xc0\x13\x00";
    const PLAIN: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    // A record that is longer than one may be
    const LONG: &[u8] = b"\x16\x03\x03\xff\xff aaaaaaaa";
    const ALERT: &[u8] = b"\x15\x03\x03\x00\x02\x02\x28";
    for bytes in [OLD, PLAIN, LONG, ALERT] {
        run(async {
            let place = Place::new(There::Says(bytes), There::Refuses, &Authority::default());
            assert_eq!(place.plain().await, Err(Failed::Tls));
        });
    }
}

#[test]
fn a_host_that_stalls_is_left_whatever_it_was_doing() {
    let manner = |mute_after| Manner {
        mute_after,
        ..Manner::default()
    };
    let wait = Act::Wait(1000 * SEC);
    let then_waits = |mut acts: Vec<Act>| {
        acts.truncate(1);
        acts.push(wait.clone());
        acts
    };
    let head = says("Content-Length: 9\r\n", b"", false);
    let body = says("Content-Length: 9\r\n", b"moss", false);
    let part = vec![Act::Say(b"HTTP/1.1 200 O".to_vec())];
    let chunk = says("Transfer-Encoding: chunked\r\n", b"9\r\nmoss", false);
    let fine = file(b"moss");
    for (manner, acts) in [
        (manner(0), fine.clone()),
        (manner(3), fine.clone()),
        (manner(100), fine.clone()),
        (manner(500), fine),
        (manner(usize::MAX), vec![wait.clone()]),
        (manner(usize::MAX), then_waits(part)),
        (manner(usize::MAX), then_waits(head)),
        (manner(usize::MAX), then_waits(body)),
        (manner(usize::MAX), then_waits(chunk)),
    ] {
        run(async {
            let place = Place::with(manner, acts);
            let begun = Instant::now();
            assert_eq!(place.plain().await, Err(Failed::Slow));
            let took = place.ended.get() - begun;
            assert!((STALL..STALL + 3 * SEC).contains(&took), "{took:?}");
        });
    }
    // Before there is a connection
    run(async {
        let place = Place::new(There::Silent, There::Refuses, &Authority::default());
        let begun = Instant::now();
        assert_eq!(place.plain().await, Err(Failed::Slow));
        assert_eq!(begun.elapsed(), STALL);
    });
}

/// A connection that takes nothing, or takes it and never says that it is sent.
struct Stuck {
    writes: bool,
}

impl AsyncRead for Stuck {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Stuck {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.writes {
            true => Poll::Ready(Ok(bytes.len())),
            false => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn a_host_that_takes_nothing_is_left_too() {
    for writes in [false, true] {
        run(async {
            let host = host(FILES, 443);
            let tls = Secure::over(Stuck { writes }, &Tls::new(now()), &host).unwrap();
            let begun = Instant::now();
            // Not by the time for all of it, which is not running here
            let mut answer = Answer::new(9, false);
            let asking = tls.ask(b"", &mut answer);
            let end = timeout(3 * STALL, asking).await.expect("it hangs");
            assert_eq!(end, Err(Failed::Slow));
            assert_eq!(begun.elapsed(), STALL);
        });
    }
}

/// What the web server of the tests finds in a connection that goes on after the request.
#[test]
fn whatever_follows_the_request_is_found() {
    type Says = fn(&mut ClientConnection);
    let nothing: Says = |_| {};
    let more: Says = |tls| {
        let more = b"GET /machine-name HTTP/1.1\r\n\r\n";
        tls.writer().write_all(more).unwrap();
    };
    let goodbye: Says = |tls| tls.send_close_notify();
    // An answer that is read, and one that fails to be written since nobody reads it
    for acts in [file(b"moss"), file(&noise(1 << 20))] {
        for (says, wrong) in [
            (nothing, None),
            (more, Some(Rule::HostRequest)),
            (goodbye, Some(Rule::TlsRecord)),
        ] {
            run(async {
                let by = Authority::default();
                let (host, acts) = (host(FILES, 443), acts.clone());
                let script = move |_: &str| acts.clone();
                let manner = Manner::default();
                let web = Web::new(&by, (FILES, 443), FILES, manner, &[PATH], script);
                let (stream, there) = tokio::io::duplex(8 << 10);
                let served = tokio::spawn(web.clone().serve(there));
                let trusted = Tls::trusting(by.roots(), now());
                let mut tls = Secure::over(stream, &trusted, &host).unwrap();
                let plain = &mut Vec::new();
                tls.push().await.unwrap();
                while tls.tls.is_handshaking() {
                    tls.pull(plain).await.unwrap();
                    tls.push().await.unwrap();
                }
                let request = http::get(&host.name, 443, &Target::new(PATH).unwrap(), None);
                tls.tls.writer().write_all(&request).unwrap();
                tls.push().await.unwrap();
                while plain.is_empty() {
                    tls.pull(plain).await.unwrap();
                }
                says(&mut tls.tls);
                tls.push().await.unwrap();
                drop(tls);
                web.over().await;
                served.await.unwrap();
                assert_eq!(web.wrong(), wrong);
            });
        }
    }
}

#[test]
fn a_pause_that_is_not_too_long_is_waited_out_and_all_of_them_together_are_not() {
    let slow = |pieces: usize| {
        let mut acts = says("Content-Length: 40\r\n", b"", false);
        for _ in 0..pieces {
            acts.extend([Act::Wait(9 * SEC), Act::Say(vec![7; 40 / pieces])]);
        }
        acts
    };
    run(async {
        let place = Place::doing(slow(8));
        assert_eq!(place.plain().await, got(&[7; 40]));
    });
    run(async {
        let place = Place::doing(slow(20));
        let begun = Instant::now();
        assert_eq!(place.plain().await, Err(Failed::Slow));
        assert_eq!(place.ended.get() - begun, wanted(0).time);
    });
}

/// At every moment of a fetch with a redirect in it, also when the way out is back at once.
#[test]
fn a_way_out_that_is_lost_ends_it() {
    let mut finished = 0;
    for tick in 0..60 {
        for back in [false, true] {
            finished += run(async {
                let by = Authority::default();
                let web = |name, acts: Vec<Act>| {
                    let script = move |_: &str| acts.clone();
                    There::Web(Web::new(
                        &by,
                        (name, 443),
                        name,
                        Manner::default(),
                        &[PATH],
                        script,
                    ))
                };
                let to = moved("https://other.example/plum/rules.bin");
                let place = Place::new(web(FILES, to), web(OTHER, file(b"moss")), &by);
                let sim = place.sim.clone();
                let lost = tokio::spawn(async move {
                    sleep(tick * SEC / 25).await;
                    sim.set(State::Lost);
                    if back {
                        sim.set(State::Ready);
                    }
                    (sim.sent().len(), Instant::now())
                });
                match place.plain().await {
                    Err(Failed::Lost) => {
                        let ended = place.ended.get();
                        let (sent, at) = lost.await.unwrap();
                        assert_eq!(ended, at, "not at once");
                        sleep(60 * SEC).await;
                        assert_eq!(place.sim.sent().len(), sent, "sent after the loss");
                        0
                    }
                    done => {
                        assert_eq!(done, got(b"moss"));
                        1
                    }
                }
            });
        }
    }
    // Both ends of it were met
    assert!((10..100).contains(&finished), "{finished}");
}

#[test]
fn without_a_way_out_nothing_is_sent() {
    run(async {
        let place = Place::doing(file(b"moss"));
        place.sim.set(State::Lost);
        assert_eq!(place.plain().await, Err(Failed::Lost));
        place.sim.set(State::Ready);
        place.sim.stop();
        assert_eq!(place.plain().await, Err(Failed::Lost));
        assert_eq!(place.sim.sent(), []);
    });
    // Nor when the file is nowhere
    run(async {
        let place = Place::doing(file(b"moss"));
        let mut file = wanted(1000);
        file.hosts.clear();
        assert_eq!(place.get(&file, None).await, Err(Failed::Elsewhere));
        assert_eq!(place.sim.sent(), []);
    });
}

#[test]
fn a_few_addresses_of_a_host_are_tried_and_only_ordinary_ones() {
    let with = |mut there: Vec<There>, good: bool| {
        run(async move {
            let by = Authority::default();
            let web = Web::new(&by, (FILES, 443), FILES, Manner::default(), &[PATH], |_| {
                file(b"moss")
            });
            if good {
                there.push(There::Web(web));
            }
            let numbered = (1..).zip(there).map(|(n, there)| (at(n), there));
            let all: Vec<_> = numbered.collect();
            let sim = Sim::new(1, Link::default(), Net(all.clone()));
            // An answer about a name can say anything
            sim.host(FILES, "192.168.1.1:443".parse().unwrap());
            sim.host(FILES, "127.0.0.1:443".parse().unwrap());
            all.iter().for_each(|(at, _)| sim.host(FILES, *at));
            let tls = Tls::trusting(by.roots(), now());
            let place = Place {
                sim,
                tls,
                webs: vec![],
                ended: Cell::new(Instant::now()),
            };
            (place.plain().await, place.connects())
        })
    };
    let refuses = || There::Refuses;
    assert_eq!(with(vec![refuses(), refuses()], true), (got(b"moss"), 3));
    let end = with(vec![refuses(), refuses(), refuses()], true);
    assert_eq!(end, (Err(Failed::Unreachable), ADDRESSES));
    assert_eq!(with(vec![There::Silent], true), (got(b"moss"), 2));
    assert_eq!(with(vec![], false), (Err(Failed::NoAddress), 0));
}

/// A stop ends the fetch like any other loss, and so does the second guard, which stops the way out below it.
#[test]
fn behind_the_guard_it_is_the_same() {
    run(async {
        let place = Place::doing(file(b"moss"));
        let way = Guarded::new(place.sim.clone(), vec![]);
        let filter = Filter::new(vec![]);
        let file = wanted(1000);
        let first = fetch(&way, &place.tls, &file, None, &filter).await;
        assert_eq!(first, got(b"moss"));
        way.stop();
        let then = fetch(&way, &place.tls, &file, None, &filter).await;
        assert_eq!(then, Err(Failed::Lost));
        assert_eq!(place.connects(), 1);
    });
}

#[test]
fn nothing_shows_what_a_host_said() {
    let all = [Got::File(b"moss".to_vec()), Got::NotNewer];
    assert_eq!(format!("{all:?}"), "[File, NotNewer]");
    let e = rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding);
    assert_eq!(why(e), Failed::Certificate);
}
