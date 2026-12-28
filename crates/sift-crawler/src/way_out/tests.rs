use super::*;
use crate::pipe::Frames;
use sift_core::pipe::{ToKeeper, frame::Decoder};
use sift_net::{
    https,
    sim::{Answer, Link, Reply, Rng, Sim, World, run},
};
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
        assert!(open(&settings, leave(), never).await.unwrap().is_none());
        settings.direct = Understood::read("yes");
        assert!(open(&settings, leave(), never).await.unwrap().is_none());

        let settings = Settings {
            direct: Understood::read("my address is visible"),
            ..Settings::default()
        };
        let Some(Way::Direct(way)) = open(&settings, leave(), never).await.unwrap() else {
            panic!("another way out");
        };
        assert_eq!(*way.state().borrow(), State::Ready);
        // Known before the state says that it is ready, and nobody may have Sift connect to itself
        let own = *way.way().own().borrow();
        assert!(own.is_some());
        assert_eq!(way.own(), own);
    });
}

/// The simulator, with an address of its own. Whoever gives it a name gets the address of the file's host.
struct At {
    sim: Sim,
    own: Option<Ipv4Addr>,
    host: SocketAddrV4,
    /// Whether the filter of a file let that address through.
    passed: std::sync::Mutex<Vec<bool>>,
}

impl Transport for At {
    type Stream = <Sim as Transport>::Stream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.sim.send(to, packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        self.sim.recv().await
    }

    async fn connect(&self, to: Contact) -> io::Result<Self::Stream> {
        self.sim.connect(to).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.sim.state()
    }

    fn stop(&self) {
        self.sim.stop();
    }

    fn inspect(&self, by: sift_net::transport::Inspect) {
        self.sim.inspect(by);
    }
}

impl Road for At {
    fn own(&self) -> Option<Ipv4Addr> {
        self.own
    }

    async fn resolve(&self, _: &Name, _: u16, _: &Filter) -> Vec<Contact> {
        panic!("for the bootstrap list only")
    }

    fn send_named(&self, _: &Name, _: u16, _: &[u8]) -> Result<(), Lost> {
        panic!("for the bootstrap list only")
    }
}

impl Named for At {
    async fn open(&self, _: &https::Host, filter: &Filter) -> Result<Self::Stream, https::Failed> {
        let passed = filter.allow(self.host).is_some();
        self.passed.lock().unwrap().push(passed);
        Err(https::Failed::NoAddress)
    }
}

/// SPEC 12: a name server that says Sift's own address for the host of a file is not believed.
#[test]
fn no_file_is_fetched_from_sifts_own_address() {
    let host: SocketAddrV4 = "185.0.0.9:443".parse().unwrap();
    for (own, want) in [
        (None, true),
        (Some([185, 0, 0, 10].into()), true),
        (Some(*host.ip()), false),
    ] {
        run(async {
            let way = Arc::new(At {
                sim: Sim::new(1, Link::default(), Home),
                own,
                host,
                passed: Default::default(),
            });
            let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
            let got = get(&way, Wanted::Rules, None, now).await;
            assert!(got.is_err());
            let passed = way.passed.lock().unwrap();
            assert!(
                !passed.is_empty() && passed.iter().all(|p| *p == want),
                "{own:?}"
            );
        });
    }
}

/// Only a tunnel has its one socket.
fn never() -> io::Result<()> {
    panic!("sealed")
}

const TUNNEL: &str = "[Interface]\nPrivateKey = {key}\nAddress = 10.9.8.7/32\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n";

/// Its other end is a socket of this machine that never answers. The seal comes when there is a socket, and a tunnel that
/// could not be sealed is none.
#[test]
fn a_tunnel_is_sealed_once_it_is_open() {
    live(async {
        let end = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = end.local_addr().unwrap().port().to_string();
        let key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";
        let config = TUNNEL.replace("{port}", &port).replace("{key}", key);
        let settings = |config: &str| Settings {
            tunnel: Some(config.as_bytes().to_vec().into()),
            ..Settings::default()
        };
        let bad = open(&settings("invented"), leave(), never).await;
        assert_eq!(bad.err().unwrap().kind(), io::ErrorKind::InvalidData);

        let settings = settings(&config);
        let refused = || Err(io::ErrorKind::PermissionDenied.into());
        let failed = open(&settings, leave(), refused).await;
        assert_eq!(
            failed.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );

        let mut sealed = 0;
        let seal = || {
            sealed += 1;
            Ok(())
        };
        let way = open(&settings, leave(), seal).await.unwrap().unwrap();
        let Way::Wireguard(way) = way else {
            panic!("another way out");
        };
        assert_eq!(sealed, 1);
        assert_eq!(*way.state().borrow(), State::Lost);
        assert_eq!(way.own(), Some([10, 9, 8, 7].into()));
        // Without a tunnel that is there, and without a name server in its config
        let name = Name::new("a.example").unwrap();
        assert!(way.resolve(&name, 1, &filter(None)).await.is_empty());
    });
}

/// Nobody may have Sift connect to itself, or to the owner's proxy.
#[test]
fn what_is_sifts_own_is_refused() {
    let at = |text: &str| text.parse().unwrap();
    let (ours, other) = (at("185.0.0.9:443"), at("185.0.0.10:443"));
    assert!(filter(None).allow(ours).is_some());
    let own = filter(Some([185, 0, 0, 9].into()));
    assert!(own.allow(ours).is_none());
    assert!(own.allow(other).is_some());
    live(async {
        let settings = Settings {
            proxy: Some(ProxyWay {
                at: Proxy::new("127.0.0.1:1".parse().unwrap()).unwrap(),
                login: None,
            }),
            ..Settings::default()
        };
        let Some(Way::Socks(way)) = open(&settings, leave(), never).await.unwrap() else {
            panic!("another way out");
        };
        assert_eq!(way.own(), Some([127, 0, 0, 1].into()));
        let name = Name::new("a.example").unwrap();
        assert!(way.far() && way.resolve(&name, 1, &filter(None)).await.is_empty());
        assert!(way.send_named(&name, 1, b"").is_err());
    });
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
        let settings = Settings {
            proxy: Some(ProxyWay {
                at,
                login: Some(Login::read(b"plum\npear").unwrap()),
            }),
            ..Settings::default()
        };
        let way = open(&settings, leave(), never).await.unwrap().unwrap();
        assert!(matches!(way, Way::Socks(_)));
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
