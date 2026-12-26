use super::*;
use sift_wire::addr::Filter;
use std::future::pending;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const MS: Duration = Duration::from_millis(1);

fn contact(last: u8) -> Contact {
    let to = SocketAddrV4::new([185, 0, 0, last].into(), 6881);
    Filter::new(vec![]).allow(to).unwrap()
}

/// A simulator for bytes Sift would never send: these tests are about how bytes travel.
fn free(seed: u64, link: Link, world: impl World) -> Sim {
    let sim = Sim::new(seed, link, world);
    sim.waive(Rule::ALL);
    sim
}

/// Sends every datagram back after 5 ms. What a connection does goes by the last byte of the address.
struct Echo;

impl World for Echo {
    fn datagram(&mut self, to: SocketAddrV4, data: &[u8], _: Duration) -> Vec<Reply> {
        let from = to;
        vec![Reply {
            from,
            data: data.to_vec(),
            after: 5 * MS,
        }]
    }

    fn connection(&mut self, to: SocketAddrV4, _: Duration) -> Answer {
        match to.ip().octets()[3] {
            1 => Answer::Silent,
            2 => Answer::Refused,
            3 => Answer::Accept(Box::new(|_closed_at_once| Box::pin(async {}))),
            4 => Answer::Accept(Box::new(|open| {
                Box::pin(async move {
                    pending::<()>().await;
                    drop(open);
                })
            })),
            _ => Answer::Accept(Box::new(|mut s| {
                Box::pin(async move {
                    let mut buf = [0; 1000];
                    while let Ok(n) = s.read(&mut buf).await
                        && n > 0
                        && s.write_all(&buf[..n]).await.is_ok()
                    {}
                })
            })),
        }
    }
}

fn fixed() -> Link {
    Link {
        latency: 10 * MS..=10 * MS,
        ..Link::default()
    }
}

/// A world that tells when each datagram arrived, and answers as the test says.
struct Told<F>(std::sync::mpsc::Sender<Duration>, F);

impl<F: FnMut(SocketAddrV4, &[u8]) -> Vec<Reply> + Send + 'static> World for Told<F> {
    fn datagram(&mut self, to: SocketAddrV4, data: &[u8], at: Duration) -> Vec<Reply> {
        self.0.send(at).unwrap();
        (self.1)(to, data)
    }

    fn connection(&mut self, _: SocketAddrV4, at: Duration) -> Answer {
        self.0.send(at).unwrap();
        Answer::Refused
    }
}

/// A run with some of everything, and what came of it.
fn mixed(seed: u64) -> (Vec<Sent>, Vec<Duration>) {
    run(async {
        let link = Link {
            lost_per_mille: 200,
            ..Link::default()
        };
        let sim = free(seed, link, Echo);
        for n in 0..50 {
            sim.send(contact(n), &[n; 30]).unwrap();
        }
        let mut s = sim.connect(contact(9)).await.unwrap();
        s.write_all(b"quokk").await.unwrap();
        let mut heard = Vec::new();
        while timeout(Duration::from_secs(5), sim.recv()).await.is_ok() {
            heard.push(sim.now());
        }
        (sim.sent(), heard)
    })
}

#[test]
fn one_seed_gives_one_run() {
    assert_eq!(mixed(7), mixed(7));
    assert_ne!(mixed(7).1, mixed(8).1);
    // 50 there and back at 20% loss each way: 32 expected
    let heard = mixed(7).1.len();
    assert!((20..45).contains(&heard), "{heard}");
}

#[test]
fn a_datagram_takes_its_time_and_is_recorded() {
    run(async {
        let sim = free(1, fixed(), Echo);
        sim.send(contact(9), b"mirrel").unwrap();
        let (from, data) = sim.recv().await;
        assert_eq!((from, &data[..]), (contact(9).addr(), &b"mirrel"[..]));
        assert_eq!(sim.now().as_millis(), 25);
        let what = What::Datagram(b"mirrel".to_vec());
        let to = contact(9).addr();
        let at = Duration::ZERO;
        assert_eq!(sim.sent(), [Sent { at, to, what }]);
    });
}

#[test]
fn a_waiting_receiver_hears_what_is_sent_later_and_the_earliest_first() {
    struct Slow;
    impl World for Slow {
        fn datagram(&mut self, from: SocketAddrV4, data: &[u8], _: Duration) -> Vec<Reply> {
            let after = u32::from(data[0]) * MS;
            let data = data.to_vec();
            vec![Reply { from, data, after }]
        }
        fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
            Answer::Silent
        }
    }
    run(async {
        let sim = free(1, fixed(), Slow);
        let other = sim.clone();
        let heard = tokio::spawn(async move {
            let mut heard = Vec::new();
            for _ in 0..3 {
                heard.push(other.recv().await.1[0]);
            }
            heard
        });
        sleep(MS).await;
        for wait in [90, 5, 5] {
            sim.send(contact(9), &[wait]).unwrap();
            sleep(MS).await;
        }
        assert_eq!(heard.await.unwrap(), [5, 5, 90]);
    });
}

#[test]
fn a_giant_datagram_never_arrives() {
    let (told, _heard) = std::sync::mpsc::channel();
    let giant = |from, data: &[u8]| {
        let after = Duration::ZERO;
        let data = vec![0; MAX_DATAGRAM + usize::from(data[0])];
        vec![Reply { from, data, after }]
    };
    run(async {
        let sim = free(1, fixed(), Told(told, giant));
        sim.send(contact(9), &[1]).unwrap();
        sim.send(contact(9), &[0]).unwrap();
        assert_eq!(sim.recv().await.1.len(), MAX_DATAGRAM);
        assert!(timeout(Duration::from_secs(9), sim.recv()).await.is_err());
    });
}

#[test]
#[should_panic(expected = "nothing this long")]
fn sift_sends_no_giants() {
    run(async { free(1, fixed(), Echo).send(contact(9), &[0; MAX_SENT + 1]) }).unwrap();
}

/// How many of 1,000 datagrams reach the world, and how many answers come back.
fn lossy(lost_per_mille: u32) -> (usize, usize) {
    let (told, arrived) = std::sync::mpsc::channel();
    let link = Link {
        lost_per_mille,
        ..Link::default()
    };
    let same = |from, data: &[u8]| {
        let data = data.to_vec();
        let after = Duration::ZERO;
        vec![Reply { from, data, after }]
    };
    let answers = run(async {
        let sim = free(5, link, Told(told, same));
        let mut n = 0;
        for _ in 0..1000 {
            sim.send(contact(9), b"x").unwrap();
        }
        while timeout(Duration::from_secs(1), sim.recv()).await.is_ok() {
            n += 1;
        }
        n
    });
    let arrived: Vec<_> = arrived.iter().collect();
    // All sent at once, and spread over the latencies of the link
    assert!(arrived[0] < 25 * MS && arrived[arrived.len() - 1] > 145 * MS);
    (arrived.len(), answers)
}

#[test]
fn datagrams_are_lost_both_ways() {
    assert_eq!(lossy(0), (1000, 1000));
    let (there, back) = lossy(500);
    assert!((420..580).contains(&there), "{there}");
    assert!((200..300).contains(&back), "{back}");
}

#[test]
fn the_clock_of_the_world_never_goes_back() {
    let (told, times) = std::sync::mpsc::channel();
    run(async {
        let sim = free(3, Link::default(), Told(told, |_, _: &[u8]| vec![]));
        for n in 0..60 {
            sim.send(contact(9), b"x").unwrap();
            if n % 20 == 7 {
                // Nobody receives meanwhile, and still what was sent first arrives first
                assert!(sim.connect(contact(8)).await.is_err());
            }
            sleep(MS).await;
        }
        assert!(timeout(Duration::from_secs(1), sim.recv()).await.is_err());
    });
    let times: Vec<_> = times.iter().collect();
    assert_eq!(times.len(), 63);
    assert!(times.is_sorted(), "{times:?}");
    assert!(times[0] >= 20 * MS && times[0] != times[1], "{times:?}");
}

#[test]
fn what_sift_sent_before_a_loss_is_not_answered_after_it() {
    run(async {
        let sim = free(1, fixed(), Echo);
        for wait in [5 * MS, 12 * MS, 60 * MS] {
            // On the way there, on the way back, and long there with nobody to take it
            sim.send(contact(9), b"mirrel").unwrap();
            sleep(wait).await;
            sim.set(State::Lost);
            sim.set(State::Ready);
            assert!(timeout(Duration::from_secs(1), sim.recv()).await.is_err());
        }
    });
}

#[test]
fn a_router_that_is_full_drops_the_rest() {
    run(async {
        let per_second = Some(10);
        let sim = free(
            1,
            Link {
                per_second,
                ..fixed()
            },
            Echo,
        );
        let burst = |n| (0..n).for_each(|_| sim.send(contact(9), b"x").unwrap());
        let heard = async || {
            let mut n = 0;
            while timeout(100 * MS, sim.recv()).await.is_ok() {
                n += 1;
            }
            n
        };
        burst(30);
        assert_eq!(heard().await, 10);
        until(&sim, Duration::from_secs(1)).await;
        burst(10);
        assert_eq!(heard().await, 10);
        // A connection attempt needs a place too
        until(&sim, Duration::from_secs(2)).await;
        burst(10);
        assert!(
            timeout(Duration::from_secs(9), sim.connect(contact(9)))
                .await
                .is_err()
        );
    });
}

#[test]
fn connections_that_never_open() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let wait = timeout(Duration::from_secs(60), sim.connect(contact(1)));
        assert!(wait.await.is_err());
        let start = sim.now();
        let e = sim.connect(contact(2)).await.err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!((sim.now() - start).as_millis(), 20);
        let tried = sim
            .sent()
            .iter()
            .map(|s| s.what.clone())
            .collect::<Vec<_>>();
        assert_eq!(tried, [What::Connect(1), What::Connect(2)]);
    });
}

#[test]
fn a_connection_carries_everything_both_ways() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let s = sim.connect(contact(9)).await.unwrap();
        assert_eq!(sim.now().as_millis(), 20);
        let (mut read, mut write) = tokio::io::split(s);
        // More than the window, so the writer has to wait for the reader
        let data: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            write.write_all(&sent).await.unwrap();
            write.shutdown().await.unwrap();
            write
        });
        let mut back = Vec::new();
        read.read_to_end(&mut back).await.unwrap();
        assert!(back == data);
        let mut write = writer.await.unwrap();
        let e = write.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let recorded: Vec<u8> = sim
            .sent()
            .into_iter()
            .filter_map(|s| match s.what {
                What::Bytes(1, b) => Some(b),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(recorded == data, "only Sift's own bytes, all of them");
    });
}

#[test]
fn one_read_is_not_one_message() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let mut s = sim.connect(contact(9)).await.unwrap();
        let data = [7; 60_000];
        let taken = s.write(&data).await.unwrap();
        assert!(taken < data.len());
        s.write_all(&data[taken..]).await.unwrap();
        sleep(Duration::from_secs(1)).await;
        let mut buf = [0; 60_000];
        let got = s.read(&mut buf).await.unwrap();
        assert!((1..=1380).contains(&got), "{got}");
        assert_eq!(s.write(&[]).await.unwrap(), 0);
        assert_eq!(s.read(&mut []).await.unwrap(), 0);
        let empty = |s: &Sent| matches!(&s.what, What::Bytes(_, b) if b.is_empty());
        assert!(!sim.take_sent().iter().any(empty));
        assert_eq!(sim.sent(), []);
    });
}

#[test]
fn a_writer_waits_for_a_reader_that_does_not_read() {
    run(async {
        let sim = free(1, fixed(), Echo);
        // This peer never reads
        let mut s = sim.connect(contact(4)).await.unwrap();
        let mut taken = 0;
        while let Ok(n) = timeout(Duration::from_secs(1), s.write(&[0; 9000])).await {
            taken += n.unwrap();
        }
        assert_eq!(taken, 64 * 1024);
    });
}

/// A peer that reads nothing for a second and then ends as told.
struct Ends(bool);

impl World for Ends {
    fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        vec![]
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        let reset = self.0;
        Answer::Accept(Box::new(move |mut s| {
            Box::pin(async move {
                s.write_all(b"last words").await.unwrap();
                sleep(Duration::from_secs(1)).await;
                match reset {
                    true => s.reset(),
                    false => drop(s),
                }
            })
        }))
    }
}

#[test]
fn a_waiting_writer_hears_that_the_peer_is_gone() {
    for (reset, kind) in [
        (true, io::ErrorKind::ConnectionReset),
        (false, io::ErrorKind::BrokenPipe),
    ] {
        run(async {
            let sim = free(1, fixed(), Ends(reset));
            let mut s = sim.connect(contact(9)).await.unwrap();
            let writing = timeout(Duration::from_secs(5), s.write_all(&[0; 100_000]));
            assert_eq!(writing.await.unwrap().unwrap_err().kind(), kind);
            assert!(sim.now() < Duration::from_secs(2), "woken, not timed out");
            // Bytes sent before an orderly end still arrive; a reset takes them away
            let mut last = Vec::new();
            let read = s.read_to_end(&mut last).await;
            assert_eq!(read.is_err(), reset);
            assert_eq!(last.len(), if reset { 0 } else { 10 });
        });
    }
}

#[test]
fn the_end_comes_after_the_last_bytes_and_as_late() {
    for data in [&b""[..], b"quokk"] {
        run(async {
            let sim = free(1, fixed(), Echo);
            let mut s = sim.connect(contact(9)).await.unwrap();
            s.write_all(data).await.unwrap();
            s.shutdown().await.unwrap();
            let start = sim.now();
            let mut all = Vec::new();
            s.read_to_end(&mut all).await.unwrap();
            assert_eq!((&all[..], (sim.now() - start).as_millis()), (data, 20));
        });
    }
}

#[test]
#[should_panic(expected = "a simulated peer panicked")]
fn a_test_fails_when_its_peer_does() {
    struct Fails;
    impl World for Fails {
        fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
            vec![]
        }
        fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
            Answer::Accept(Box::new(|_s| Box::pin(async { panic!("wrong bytes") })))
        }
    }
    run(async {
        let sim = free(1, fixed(), Fails);
        let mut s = sim.connect(contact(9)).await.unwrap();
        assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 0);
    });
}

#[test]
fn bytes_are_as_late_as_the_way_is_long() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let mut s = sim.connect(contact(9)).await.unwrap();
        let start = sim.now();
        s.write_all(b"quokk").await.unwrap();
        let mut buf = [0; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!((&buf, (sim.now() - start).as_millis()), (b"quokk", 20));
    });
}

#[test]
fn a_peer_that_closes_is_noticed() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let mut s = sim.connect(contact(3)).await.unwrap();
        assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 0);
        let e = s.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    });
}

#[test]
fn nothing_leaves_while_the_way_out_is_lost() {
    run(async {
        let sim = free(1, fixed(), Echo);
        let mut open = sim.connect(contact(4)).await.unwrap();
        let mut quiet = sim.connect(contact(4)).await.unwrap();
        let waiting = |last| {
            let sim = sim.clone();
            tokio::spawn(async move { sim.connect(contact(last)).await.err().unwrap().kind() })
        };
        let reading =
            tokio::spawn(async move { quiet.read(&mut [0; 9]).await.unwrap_err().kind() });
        let silent = waiting(1);
        sleep(100 * MS).await;
        let half_open = [2, 9].map(waiting);
        // An answer is on its way when the way out goes
        sim.send(contact(9), b"mirrel").unwrap();
        sleep(MS).await;
        let before = sim.sent();
        let mut state = sim.state();
        sim.set(State::Lost);
        assert!(state.has_changed().unwrap());
        assert_eq!(*state.borrow_and_update(), State::Lost);

        let down = io::ErrorKind::NetworkDown;
        assert_eq!(sim.send(contact(9), b"x"), Err(Lost));
        assert_eq!(sim.connect(contact(9)).await.err().unwrap().kind(), down);
        assert_eq!(open.write_all(b"x").await.unwrap_err().kind(), down);
        assert_eq!(open.flush().await.unwrap_err().kind(), down);
        assert_eq!(open.shutdown().await.unwrap_err().kind(), down);
        assert_eq!(reading.await.unwrap(), down);
        assert_eq!(silent.await.unwrap(), down);
        for h in half_open {
            assert_eq!(h.await.unwrap(), down);
        }
        assert!(timeout(Duration::from_secs(9), sim.recv()).await.is_err());
        assert_eq!(sim.sent(), before);

        // Back again: old streams stay broken, new ones work
        sim.set(State::Ready);
        assert_eq!(open.write_all(b"x").await.unwrap_err().kind(), down);
        sim.send(contact(9), b"again").unwrap();
        assert_eq!(sim.recv().await.1, b"again");
        assert!(sim.connect(contact(9)).await.is_ok());
    });
}

#[test]
fn a_connection_opened_across_a_loss_does_not_open() {
    run(async {
        let sim = free(1, fixed(), Echo);
        // Silent, refused and accepted; lost on the way there and on the way back
        for (last, wait) in [(1, 5), (1, 90), (2, 5), (2, 15), (9, 5), (9, 15)] {
            let other = sim.clone();
            let opening = tokio::spawn(async move { other.connect(contact(last)).await.err() });
            sleep(wait * MS).await;
            sim.set(State::Lost);
            sim.set(State::Ready);
            let error = timeout(Duration::from_secs(1), opening).await;
            let kind = error.unwrap().unwrap().unwrap().kind();
            assert_eq!(kind, io::ErrorKind::NetworkDown, "{last} {wait}");
        }
    });
}

#[test]
fn nothing_leaves_after_a_loss_on_many_threads_either() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_time()
        .build()
        .unwrap();
    run_on(rt, async {
        for round in 0..100 {
            let latency = Duration::ZERO..=3 * MS;
            let sim = free(
                round,
                Link {
                    latency,
                    ..Link::default()
                },
                Echo,
            );
            let busy: Vec<_> = (0..60)
                .map(|_| {
                    let sim = sim.clone();
                    tokio::spawn(async move {
                        if let Ok(mut s) = sim.connect(contact(9)).await {
                            while s.write_all(b"quokk").await.is_ok() {
                                tokio::task::yield_now().await;
                            }
                        }
                    })
                })
                .collect();
            sleep(2 * MS).await;
            let sim = &sim;
            tokio::task::block_in_place(|| sim.set(State::Lost));
            let sent = sim.sent().len();
            for b in busy {
                b.await.unwrap();
            }
            assert_eq!(sim.sent().len(), sent, "round {round}");
        }
    });
}

#[test]
fn numbers_below_n() {
    let mut rng = Rng::new(3);
    let mut seen = [0; 6];
    for _ in 0..6000 {
        seen[rng.below(6) as usize] += 1;
    }
    assert!(seen.iter().all(|n| (800..1200).contains(n)), "{seen:?}");
    assert_ne!(rng.bytes::<8>(), rng.bytes::<8>());
}
