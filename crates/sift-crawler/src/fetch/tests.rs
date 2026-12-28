//! The names of real hosts stand here for places in the simulator. Nothing in here can reach them.

use super::*;
use crate::{
    pipe::{Frames, Wishes},
    way_out,
};
use sift_core::pipe::{ProxyWay, Settings, ToKeeper, frame::Decoder};
use sift_net::direct::Leave;
use sift_net::sim::{
    self, Link, Reply, Sim, World, run,
    web::{Act, Authority, Manner, Web, file as says, moved, noise, now},
};
use sift_wire::{egress::Understood, socks::Proxy};
use std::{
    future::{Future, poll_fn},
    net::{SocketAddrV4, TcpListener},
    pin::pin,
    sync::Arc,
    task::Poll,
};
use tokio::{sync::watch, time::Instant};

const PATH: &str = "/JaminB/sift/releases/download/rules/rules.bin";
const ASSET: &str = "/asset?sig=a%2Fb";

fn at(n: usize) -> SocketAddrV4 {
    SocketAddrV4::new([185, 0, 0, 80 + n as u8].into(), 443)
}

struct Net([Arc<Web>; 3]);

impl World for Net {
    fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        panic!("a datagram")
    }

    fn connection(&mut self, to: SocketAddrV4, _: Duration) -> sim::Answer {
        let n = usize::from(to.ip().octets()[3]) - 80;
        let web = self.0[n].clone();
        sim::Answer::Accept(Box::new(|stream| Box::pin(web.serve(stream))))
    }
}

/// `github.com` sends everybody to `to`, and the other hosts do this.
async fn fetched(to: &str, acts: Vec<Act>, day: Option<Day>) -> Result<Unchecked, Fetched> {
    let by = Authority::default();
    let web = |n: usize| {
        let name = RELEASES[n];
        let acts = match n {
            0 => moved(to),
            _ => acts.clone(),
        };
        let paths = [[PATH], [ASSET]][n.min(1)];
        let script = move |_: &str| acts.clone();
        Web::new(&by, (name, 443), name, Manner::default(), &paths, script)
    };
    let sim = Sim::new(1, Link::default(), Net([0, 1, 2].map(web)));
    for (n, name) in RELEASES.iter().enumerate() {
        sim.host(name, at(n));
    }
    let tls = Tls::trusting(by.roots(), now());
    get(&sim, &tls, Wanted::Rules, day, &Filter::new(vec![])).await
}

#[test]
fn a_rule_set_comes_from_the_releases() {
    for host in &RELEASES[1..] {
        let to = format!("https://{host}{ASSET}");
        let longest = noise(Wanted::Rules.cap());
        let got = run(fetched(&to, says(&longest), None));
        assert!(got == Ok(Unchecked::new(longest)));
    }
    let to = format!("https://{}{ASSET}", RELEASES[1]);
    let over = says(&noise(Wanted::Rules.cap() + 1));
    assert_eq!(run(fetched(&to, over, None)), Err(Fetched::TooLarge));
    let same = vec![Act::Say(b"HTTP/1.1 304 x\r\n\r\n".to_vec())];
    let day = Day::new(20_812);
    assert_eq!(run(fetched(&to, same, day)), Err(Fetched::NotNewer));
    let to = "https://elsewhere.example/asset";
    let end = run(fetched(to, says(b""), None));
    assert_eq!(end, Err(Fetched::Elsewhere));
}

/// SPEC 13: two minutes for all of it, however steadily it comes.
#[test]
fn a_rule_set_that_drips_is_given_up() {
    let mut acts = vec![Act::Say(
        b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n".to_vec(),
    )];
    for _ in 0..99 {
        acts.extend([Act::Wait(Duration::from_secs(9)), Act::Say(vec![7])]);
    }
    let to = format!("https://{}{ASSET}", RELEASES[1]);
    let (end, took) = run(async {
        let begun = Instant::now();
        (fetched(&to, acts, None).await, begun.elapsed())
    });
    assert_eq!(end, Err(Fetched::Slow));
    assert_eq!(took, Duration::from_secs(120));
}

#[test]
fn every_failure_has_a_name_of_its_own() {
    let all = [
        Failed::Lost,
        Failed::NoAddress,
        Failed::Unreachable,
        Failed::Slow,
        Failed::Certificate,
        Failed::Tls,
        Failed::Nonsense,
        Failed::TooLarge,
        Failed::Refused,
        Failed::Cut,
        Failed::Elsewhere,
        Failed::TooOften,
    ];
    for failed in all {
        assert_eq!(format!("{failed:?}"), format!("{:?}", why(failed)));
    }
}

fn heard(frames: &mut Frames) -> Vec<ToKeeper> {
    let mut decoder = Decoder::default();
    while let Ok((frame, _)) = frames.try_recv() {
        decoder.feed(frame.bytes());
    }
    std::iter::from_fn(|| decoder.next().unwrap()).collect()
}

/// What the keeper hears of three wishes through this way out.
async fn asked(way: Option<&Way>) -> Vec<ToKeeper> {
    let (out, mut frames) = Outbox::new(9, 1 << 10);
    let (ask, mut wishes) = Wishes::to_ask();
    let mut serving = pin!(serve(way, SystemTime::now, &mut wishes, &out));
    let mut all = Vec::new();
    for day in [None, Day::new(9), None] {
        ask.send((Wanted::Rules, day)).await.unwrap();
        poll_fn(|cx| {
            assert!(serving.as_mut().poll(cx).is_pending());
            let new = heard(&mut frames);
            let ended = matches!(new.last(), Some(ToKeeper::Fetched(_)));
            all.extend(new);
            match ended {
                true => Poll::Ready(()),
                false => Poll::Pending,
            }
        })
        .await;
    }
    all
}

fn live<T>(test: impl Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().unwrap();
    runtime.block_on(test)
}

/// The keeper has just said yes.
fn may_leave() -> Leave {
    watch::channel(Some(Instant::now() + Duration::from_secs(5))).1
}

/// Through ways out that lead nowhere: this machine has no name server for them, and nothing listens where the proxy is.
#[test]
fn each_wish_gets_an_answer() {
    live(async {
        let none = vec![ToKeeper::Fetched(Fetched::NoWayOut); 3];
        assert_eq!(asked(None).await, none);

        let settings = Settings {
            direct: Understood::read("my address is visible"),
            ..Settings::default()
        };
        let way = way_out::open(&settings, may_leave(), || Ok(()))
            .await
            .unwrap();
        // Lost on a machine without a network
        let heard = asked(way.as_ref()).await;
        let none = [Fetched::NoAddress, Fetched::Lost].map(ToKeeper::Fetched);
        assert!(none.contains(&heard[0]), "{heard:?}");

        let port = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = port.local_addr().unwrap().to_string();
        drop(port);
        let settings = Settings {
            proxy: Some(ProxyWay {
                at: Proxy::new(at.parse().unwrap()).unwrap(),
                login: None,
            }),
            ..Settings::default()
        };
        let way = way_out::open(&settings, may_leave(), || Ok(()))
            .await
            .unwrap();
        let heard = asked(way.as_ref()).await;
        assert_eq!(heard[0], ToKeeper::Fetched(Fetched::Lost));
    });
}
