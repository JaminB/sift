use super::*;
use sift_wire::addr::Filter;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const MS: Duration = Duration::from_millis(1);

fn contact(last: u8) -> Contact {
    let to = SocketAddrV4::new([185, 0, 0, last].into(), 6881);
    Filter::new(vec![]).allow(to).unwrap()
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

/// A run with some of everything, and what came of it.
fn mixed(seed: u64) -> (Vec<Sent>, Vec<Duration>) {
    run(async {
        let link = Link {
            lost_per_mille: 200,
            ..Link::default()
        };
        let sim = Sim::new(seed, link, Echo);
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
        let sim = Sim::new(1, fixed(), Echo);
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
        let sim = Sim::new(1, fixed(), Slow);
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
    run(async {
        let sim = Sim::new(1, fixed(), Echo);
        sim.send(contact(9), &[0; MAX_DATAGRAM + 1]).unwrap();
        sim.send(contact(9), &[0; MAX_DATAGRAM]).unwrap();
        assert_eq!(sim.recv().await.1.len(), MAX_DATAGRAM);
        assert!(timeout(Duration::from_secs(9), sim.recv()).await.is_err());
    });
}

#[test]
fn a_router_that_is_full_drops_the_rest() {
    run(async {
        let per_second = Some(10);
        let sim = Sim::new(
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
        let sim = Sim::new(1, fixed(), Echo);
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
        let sim = Sim::new(1, fixed(), Echo);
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
fn bytes_are_as_late_as_the_way_is_long() {
    run(async {
        let sim = Sim::new(1, fixed(), Echo);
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
        let sim = Sim::new(1, fixed(), Echo);
        let mut s = sim.connect(contact(3)).await.unwrap();
        assert_eq!(s.read(&mut [0; 9]).await.unwrap(), 0);
        let e = s.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    });
}

#[test]
fn nothing_leaves_while_the_way_out_is_lost() {
    run(async {
        let sim = Sim::new(1, fixed(), Echo);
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
        let sim = Sim::new(1, fixed(), Echo);
        let other = sim.clone();
        let opening = tokio::spawn(async move { other.connect(contact(9)).await.is_err() });
        sleep(5 * MS).await;
        sim.set(State::Lost);
        sim.set(State::Ready);
        assert!(opening.await.unwrap());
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
