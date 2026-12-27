use super::*;
use crate::pipe::Frames;
use sift_core::pipe::{ToKeeper, frame::Decoder};
use sift_net::sim::{Answer, Link, Reply, Rng, Sim, World, run};
use sift_wire::{
    addr::{Contact, Filter},
    egress::{Prefix4, Understood},
    id::NodeId,
    krpc::{self, Query, Tx},
    socks::{Login, Proxy},
};
use std::{net::SocketAddrV4, time::Duration};
use tokio::time::{sleep, timeout};

const SEC: Duration = Duration::from_secs(1);

fn live<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    rt.unwrap().block_on(test)
}

/// The keeper has just said yes.
fn leave() -> Leave {
    watch::channel(Some(tokio::time::Instant::now() + 5 * SEC)).1
}

/// The keeper reads the owner's words from the config, so without them the settings name no way out.
#[test]
fn without_the_owners_words_there_is_no_way_out() {
    live(async {
        let mut settings = Settings::default();
        assert!(open(&mut settings, leave()).await.unwrap().is_none());
        settings.direct = Understood::read("yes");
        assert!(open(&mut settings, leave()).await.unwrap().is_none());
        // Not built into this yet
        settings.tunnel = Some(b"invented".to_vec().into());
        assert!(open(&mut settings, leave()).await.unwrap().is_none());

        let mut settings = Settings {
            direct: Understood::read("my address is visible"),
            ..Settings::default()
        };
        let Some(Way::Direct(way)) = open(&mut settings, leave()).await.unwrap() else {
            panic!("another way out");
        };
        assert_eq!(*way.state().borrow(), State::Ready);
    });
}

/// A name of a host can lead to this machine itself, or to its router.
#[test]
fn a_fetch_does_not_connect_to_this_machine() {
    let (now, own) = watch::channel(None);
    let at = |text: &str| text.parse().unwrap();
    let (ours, other) = (at("185.0.0.9:443"), at("185.0.0.10:443"));
    assert!(without_own(&own).allow(ours).is_some());
    now.send_replace(Some(*ours.ip()));
    assert!(without_own(&own).allow(ours).is_none());
    assert!(without_own(&own).allow(other).is_some());
}

/// Says that it sees Sift at home.
struct Home;

impl World for Home {
    fn datagram(&mut self, from: SocketAddrV4, asked: &[u8], _: Duration) -> Vec<Reply> {
        let tx = krpc::asked(asked).unwrap().0;
        let data = [b"d2:ip4:\xc6\x33\x64\x091:t4:", &tx[..], b"1:y1:ee"].concat();
        vec![Reply {
            from,
            data,
            after: Duration::ZERO,
        }]
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        Answer::Refused
    }
}

fn node() -> Contact {
    let at = "185.0.0.1:6881".parse().unwrap();
    Filter::new(vec![]).allow(at).unwrap()
}

fn question() -> Vec<u8> {
    fn random<const N: usize>(rng: &mut Rng) -> [u8; N] {
        std::array::from_fn(|_| rng.below(256) as u8)
    }
    let rng = &mut Rng::new(3);
    let (own, target) = (NodeId(random(rng)), NodeId(random(rng)));
    Query::FindNode { target }.encode(&own, Tx(random(rng)))
}

/// What the keeper was told by now.
fn told(frames: &mut Frames) -> Vec<Event> {
    let mut decoder = Decoder::<ToKeeper>::default();
    while let Ok((frame, _)) = frames.try_recv() {
        decoder.feed(frame.bytes());
    }
    let mut all = Vec::new();
    while let Some(message) = decoder.next().unwrap() {
        let ToKeeper::Event(event) = message else {
            panic!("{message:?}");
        };
        all.push(event);
    }
    all
}

/// The state does not change then.
#[test]
fn the_keeper_hears_of_a_forbidden_address_during_a_loss() {
    run(async {
        let sim = Sim::new(1, Link::default(), Home);
        let forbid = vec![Prefix4::parse("198.51.100.0/24").unwrap()];
        let way = Guarded::new(sim.clone(), forbid);
        let (out, mut frames) = Outbox::new(100, 10_000);
        let (_nobody, nothing) = watch::channel(None);
        let steps = async {
            way.send(node(), &question()).unwrap();
            sleep(SEC / 2).await;
            sim.set(State::Lost);
            sleep(SEC / 2).await;
            timeout(SEC, way.recv()).await.unwrap_err();
        };
        let mut steps = std::pin::pin!(steps);
        let mut report = std::pin::pin!(report(&way, nothing, &out));
        let mut looked = false;
        let reported = std::future::poll_fn(|cx| {
            looked = looked || steps.as_mut().poll(cx).is_ready();
            report.as_mut().poll(cx)
        });
        timeout(10 * SEC, reported).await.unwrap().unwrap();
        let want = [
            Event::WayOutReady,
            Event::WayOutLost,
            Event::AddressForbidden,
        ];
        assert_eq!(told(&mut frames), want);
    });
}

#[test]
fn the_keeper_hears_of_every_loss_and_why_it_is_the_last() {
    use Event::{AddressForbidden, WayOutLost, WayOutReady};
    run(async {
        let sim = Sim::new(1, Link::default(), Home);
        let forbid = vec![Prefix4::parse("198.51.100.0/24").unwrap()];
        let way = Guarded::new(sim.clone(), forbid);
        let (out, mut frames) = Outbox::new(100, 10_000);
        let (_nobody, nothing) = watch::channel(None);
        let steps = async {
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [WayOutReady]);
            sim.set(State::Lost);
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [WayOutLost]);
            sim.set(State::Ready);
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [WayOutReady]);
            // Too short to be seen, and said all the same
            sim.set(State::Lost);
            sim.set(State::Ready);
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [WayOutLost, WayOutReady]);
            way.send(node(), &question()).unwrap();
            timeout(SEC, way.recv()).await.unwrap_err();
            assert_eq!(told(&mut frames), [AddressForbidden]);
        };
        let mut steps = std::pin::pin!(steps);
        let mut report = std::pin::pin!(report(&way, nothing, &out));
        let mut reported = None;
        std::future::poll_fn(|cx| {
            if reported.is_none()
                && let std::task::Poll::Ready(r) = report.as_mut().poll(cx)
            {
                reported = Some(r);
            }
            steps.as_mut().poll(cx)
        })
        .await;
        // It has nothing more to say
        assert_eq!(reported, Some(Ok(())));
    });
}

/// A proxy that nobody runs: nothing on this machine takes a connection at port 1.
#[test]
fn a_proxy_is_the_way_out_when_it_is_chosen_and_is_told_of() {
    live(async {
        let at = Proxy::new("127.0.0.1:1".parse().unwrap()).unwrap();
        let mut settings = Settings {
            proxy: Some(ProxyWay {
                at,
                login: Some(Login::read(b"plum\npear").unwrap()),
            }),
            ..Settings::default()
        };
        let way = open(&mut settings, leave()).await.unwrap().unwrap();
        assert!(matches!(way, Way::Socks(_)) && settings.proxy.is_none());
        let (out, mut frames) = Outbox::new(100, 10_000);
        // Windows tries again for 2 s before it says so
        let _ = timeout(5 * SEC, way.report(&out)).await;
        assert_eq!(
            told(&mut frames),
            [Event::WayOutLost, Event::ProxyUnreachable]
        );
    });
}

/// Each reason once, and again after the way out was there.
#[test]
fn the_keeper_hears_what_is_wrong_with_a_proxy() {
    use Event::{ProxyClosed, ProxySilent, WayOutLost, WayOutReady};
    run(async {
        let sim = Sim::new(1, Link::default(), Home);
        sim.set(State::Lost);
        let way = Guarded::new(sim.clone(), vec![]);
        let (out, mut frames) = Outbox::new(100, 10_000);
        let (say, trouble) = watch::channel(None);
        let steps = async {
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [WayOutLost]);
            for (wrong, want) in [
                (Trouble::Silent, &[ProxySilent][..]),
                (Trouble::Silent, &[]),
                (Trouble::Closed, &[ProxyClosed]),
                (Trouble::Silent, &[]),
            ] {
                say.send_replace(Some(wrong));
                sleep(SEC).await;
                assert_eq!(told(&mut frames), want);
            }
            for _ in 0..2 {
                say.send_replace(None);
                sim.set(State::Ready);
                sleep(SEC).await;
                assert_eq!(told(&mut frames), [WayOutReady]);
                // Known a moment before the loss, and no news until then
                say.send_replace(Some(Trouble::Closed));
                sleep(SEC).await;
                assert_eq!(told(&mut frames), []);
                sim.set(State::Lost);
                sleep(SEC).await;
                assert_eq!(told(&mut frames), [WayOutLost, ProxyClosed]);
            }
            // There again and lost again before anyone looked
            say.send_replace(None);
            sim.set(State::Ready);
            say.send_replace(Some(Trouble::Closed));
            sim.set(State::Lost);
            sleep(SEC).await;
            assert_eq!(told(&mut frames), [ProxyClosed]);
        };
        let mut steps = std::pin::pin!(steps);
        let mut report = std::pin::pin!(report(&way, trouble, &out));
        std::future::poll_fn(|cx| {
            assert!(report.as_mut().poll(cx).is_pending());
            steps.as_mut().poll(cx)
        })
        .await;
    });
}

#[test]
fn every_trouble_has_a_word_of_its_own() {
    use Trouble::*;
    let all = [
        Unreachable,
        Silent,
        Closed,
        Login,
        NoDatagrams,
        Refused,
        Relay,
        Nonsense,
    ]
    .map(why);
    for (n, event) in all.iter().enumerate() {
        assert!(!all[..n].contains(event));
    }
    assert_eq!(all[3], Event::ProxyLogin);
}
