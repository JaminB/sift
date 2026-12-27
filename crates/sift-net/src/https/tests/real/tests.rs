//! Through each of the real ways out, with web servers that are on 127.0.0.1 or behind a tunnel to there. What reaches
//! them is held against the table, as in the simulator.

use super::*;
use crate::{
    direct::tests::{live, named, servers, servers_with},
    names::tests::{From, Way, reply},
    sim::{
        Sent,
        emission::{
            self, Event, Rule,
            proxied::{self, Agreed},
        },
    },
    socks::tests::{Fake, How, ready},
    wireguard::{
        Wireguard,
        tests::{
            Pair,
            far::{Far, Webs, config},
        },
    },
};
use std::{sync::Mutex, task::Context};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    time::interval,
};

/// What reached the hosts, in the order in which it did.
#[derive(Clone)]
struct Tape(Arc<Mutex<Vec<Event>>>);

impl Tape {
    fn add(&self, to: SocketAddrV4, what: What) {
        let at = Duration::ZERO;
        let sent = Event::Sent(Sent { at, to, what });
        self.0.lock().unwrap().push(sent);
    }

    fn check(&self) -> Result<(), emission::Broken> {
        emission::check(&self.0.lock().unwrap(), &[])
    }
}

/// A connection to a host, on which everything that comes is written down.
struct Taped<S> {
    stream: S,
    to: SocketAddrV4,
    id: u64,
    tape: Tape,
}

impl<S: AsyncRead + Unpin> AsyncRead for Taped<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        let new = &buf.filled()[before..];
        if !new.is_empty() {
            self.tape.add(self.to, What::Bytes(self.id, new.to_vec()));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Taped<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// `files.example`, which sends everybody on to `other.example`, which does what the test says.
struct Hosts {
    webs: [Arc<Web>; 2],
    tape: Tape,
    tls: Tls,
    file: File,
}

const FINAL: &str = "/x?sig=a%2Fb";

impl Hosts {
    /// Ports and addresses of the two, by the name the recording has for them.
    fn new(at: [SocketAddrV4; 2], acts: Vec<Act>) -> Self {
        let by = Authority::default();
        let web = |name: &str, port, script: Vec<Act>| {
            let paths = [PATH, FINAL];
            let script = move |_: &str| script.clone();
            Web::new(&by, (name, port), name, Manner::default(), &paths, script)
        };
        let [port, other] = at.map(|at| at.port());
        let to = format!("https://{OTHER}:{other}{FINAL}");
        let webs = [web(FILES, port, moved(&to)), web(OTHER, other, acts)];
        let names = [FILES, OTHER].into_iter().zip(at);
        let events = names.map(|(name, at)| Event::Host(at, name.to_owned()));
        Self {
            webs,
            tape: Tape(Arc::new(Mutex::new(events.collect()))),
            tls: Tls::trusting(by.roots(), now()),
            file: File {
                hosts: vec![host(FILES, port), host(OTHER, other)],
                time: 20 * SEC,
                ..wanted(1 << 20)
            },
        }
    }

    /// Both on this machine.
    async fn here(acts: Vec<Act>) -> Self {
        let mut listeners = Vec::new();
        for _ in 0..2 {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let at = [0, 1].map(|n| named(listeners[n].local_addr().unwrap()));
        let hosts = Self::new(at, acts);
        for (n, listener) in listeners.into_iter().enumerate() {
            let serve = hosts.server(at);
            tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    serve(at[n], stream);
                }
            });
        }
        hosts
    }

    /// Serves a connection that was made to one of these addresses.
    fn server<S>(&self, at: [SocketAddrV4; 2]) -> impl Fn(SocketAddrV4, S) + Send + 'static
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (webs, tape) = (self.webs.clone(), self.tape.clone());
        let count = std::sync::atomic::AtomicU64::new(0);
        move |to, stream| {
            let n = at.iter().position(|a| *a == to).expect("one of them");
            let id = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let id = 10 * u64::from(to.port()) + id;
            tape.add(to, What::Connect(id));
            let tape = tape.clone();
            let taped = Taped {
                stream,
                to,
                id,
                tape,
            };
            tokio::spawn(webs[n].clone().serve(taped));
        }
    }

    /// Behind a tunnel, where every address is.
    fn behind(&self, at: [SocketAddrV4; 2]) -> Webs {
        Box::new(self.server(at))
    }

    async fn get<T: Named>(&self, way: &T, filter: &Filter) -> Result<Got, Failed> {
        let got = fetch(way, &self.tls, &self.file, None, filter).await;
        // How a connection ends that was lost, the hosts may never hear
        if got.is_ok() {
            for web in &self.webs {
                web.over().await;
            }
        }
        got
    }

    fn asked(&self) -> [usize; 2] {
        [0, 1].map(|n| self.webs[n].asked().len())
    }

    /// Until the second host has been asked.
    async fn busy(&self) {
        while self.asked()[1] == 0 {
            sleep(SEC / 100).await;
        }
    }
}

/// What the first comes to, with the second done meanwhile.
async fn beside<T>(first: impl Future<Output = T>, second: impl Future<Output = ()>) -> T {
    let (mut first, mut second) = (pin!(first), pin!(second));
    let mut done = false;
    poll_fn(|cx| {
        done = done || second.as_mut().poll(cx).is_ready();
        first.as_mut().poll(cx)
    })
    .await
}

/// Begins an answer that never ends.
fn begins() -> Vec<Act> {
    let mut acts = says("Content-Length: 9\r\n", b"moss", false);
    acts.push(Act::Wait(1000 * SEC));
    acts
}

#[test]
fn directly() {
    live(async {
        let long = noise(1 << 20);
        let hosts = Hosts::here(file(&long)).await;
        let way = servers(1).await;
        way.script(Box::new(|_, q| {
            vec![(From::Asked, reply(q, &[[127, 0, 0, 1]]))]
        }));
        let filter = Filter::only_loopback();
        assert_eq!(hosts.get(&way.direct, &filter).await, got(&long));
        hosts.tape.check().unwrap();
        // Each name was asked for here, and once
        assert_eq!(way.seen().len(), 2);

        // The filter of SPEC 12 has the last word on what a name server says
        let before = hosts.webs[0].connections();
        let ordinary = Filter::new(vec![]);
        let refused = hosts.get(&way.direct, &ordinary).await;
        assert_eq!(refused, Err(Failed::NoAddress));
        assert_eq!(hosts.webs[0].connections(), before);
    });
}

#[test]
fn directly_until_the_way_out_is_lost() {
    live(async {
        let hosts = Hosts::here(begins()).await;
        let way = servers(1).await;
        way.script(Box::new(|_, q| {
            vec![(From::Asked, reply(q, &[[127, 0, 0, 1]]))]
        }));
        let filter = Filter::only_loopback();
        let lose = async {
            hosts.busy().await;
            // Back at once: the fetch is over all the same
            way.blink();
        };
        let end = beside(hosts.get(&way.direct, &filter), lose).await;
        assert_eq!(end, Err(Failed::Lost));
        assert_eq!(hosts.asked(), [1, 1]);
        way.lose().await;
        let seen = way.seen().len();
        assert_eq!(hosts.get(&way.direct, &filter).await, Err(Failed::Lost));
        assert_eq!((hosts.asked(), way.seen().len()), ([1, 1], seen));
        hosts.tape.check().unwrap();
    });
}

/// In `direct` mode packets leave only while the keeper says that they may (SPEC 6.4).
#[test]
fn directly_until_the_keeper_takes_its_yes_back() {
    live(async {
        let hosts = Hosts::here(begins()).await;
        let (say, leave) = watch::channel(None);
        let may = Arc::new(Mutex::new(true));
        let says = may.clone();
        tokio::spawn(async move {
            loop {
                let yes = *says.lock().unwrap();
                say.send_replace(yes.then(|| Instant::now() + 5 * SEC));
                sleep(SEC / 50).await;
            }
        });
        let way = servers_with(1, leave).await;
        way.script(Box::new(|_, q| {
            vec![(From::Asked, reply(q, &[[127, 0, 0, 1]]))]
        }));
        let mut state = way.direct.state();
        state.wait_for(|s| *s == State::Ready).await.unwrap();
        let filter = Filter::only_loopback();
        let forbid = async {
            hosts.busy().await;
            *may.lock().unwrap() = false;
        };
        let begun = Instant::now();
        let end = beside(hosts.get(&way.direct, &filter), forbid).await;
        assert_eq!(end, Err(Failed::Lost));
        // By the word itself, and neither because nothing came nor because a yes ran out
        assert!(begun.elapsed() < 4 * SEC, "{:?}", begun.elapsed());
        let seen = way.seen().len();
        assert_eq!(hosts.get(&way.direct, &filter).await, Err(Failed::Lost));
        assert_eq!((hosts.asked(), way.seen().len()), ([1, 1], seen));
        hosts.tape.check().unwrap();
    });
}

#[test]
fn through_a_proxy() {
    live(async {
        let long = noise(1 << 20);
        let hosts = Hosts::here(file(&long)).await;
        let fake = Fake::new(How::default()).await;
        fake.knows_names();
        let way = fake.way().await;
        ready(&way).await;
        // It is the proxy that finds the address, so the filter of this machine sees none
        let filter = Filter::new(vec![]);
        assert_eq!(hosts.get(&way, &filter).await, got(&long));
        hosts.tape.check().unwrap();
        // The proxy got the two names, and what the hosts got
        let at = |n: usize| {
            let port = hosts.file.hosts[n].port;
            named(([127, 0, 0, 1], port).into())
        };
        let agreed = Agreed {
            names: &[(FILES, at(0)), (OTHER, at(1))],
            ..Agreed::default()
        };
        let mut through = proxied::unwrap(&fake.reached(), &agreed).unwrap();
        let known = [(FILES, 0), (OTHER, 1)];
        let known = known.map(|(name, n)| Event::Host(at(n), name.to_owned()));
        through.splice(0..0, known);
        emission::check(&through, &[]).unwrap();
        // Without them it would not have passed
        let broken = emission::check(&through[2..], &[]).unwrap_err();
        assert_eq!(broken.faults[0].rule, Rule::Stranger);
    });
}

#[test]
fn through_a_proxy_that_refuses_or_goes() {
    live(async {
        let hosts = Hosts::here(begins()).await;
        // The host cannot be reached
        let refusal = [5, 4, 0, 1, 0, 0, 0, 0, 0, 0].to_vec();
        let mut how = How::default();
        how.connect = Some(refusal);
        let fake = Fake::new(how).await;
        fake.knows_names();
        let way = fake.way().await;
        ready(&way).await;
        let filter = Filter::new(vec![]);
        assert_eq!(hosts.get(&way, &filter).await, Err(Failed::Unreachable));

        let fake = Fake::new(How::default()).await;
        fake.knows_names();
        let way = fake.way().await;
        ready(&way).await;
        let lose = async {
            hosts.busy().await;
            fake.hang_up();
        };
        let end = beside(hosts.get(&way, &filter), lose).await;
        assert_eq!(end, Err(Failed::Lost));
        assert_eq!(hosts.asked(), [1, 1]);
        hosts.tape.check().unwrap();
    });
}

/// What the name server behind the tunnel says of the two names.
fn tells(far: &mut Far) {
    far.answers = Box::new(|to, question| {
        let last = match question[13] == b'f' {
            true => 80,
            false => 81,
        };
        vec![(to, reply(question, &[[185, 0, 0, last]]))]
    });
}

const BEHIND: [u8; 2] = [80, 81];

/// With the tunnel's own socket, to an endpoint on 127.0.0.1.
#[test]
fn through_a_tunnel() {
    live(async {
        let long = noise(200_000);
        let hosts = Hosts::new(BEHIND.map(at), file(&long));
        let endpoint = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let text = endpoint.local_addr().unwrap().to_string();
        let config = config(2, &text, "DNS = 10.64.0.1", false);
        let mut far = Far::new(2, false, 1420);
        tells(&mut far);
        far.web = Some(hosts.behind(BEHIND.map(at)));
        let way = Wireguard::open(config).await.unwrap();
        tokio::spawn(async move {
            let mut clock = interval(SEC / 200);
            let (mut buf, mut sift) = (vec![0; 65_536], None);
            loop {
                clock.tick().await;
                let mut came = Vec::new();
                while let Ok((n, from)) = endpoint.try_recv_from(&mut buf) {
                    came.push(buf[..n].to_vec());
                    sift = Some(from);
                }
                let back: Vec<Vec<u8>> = far.step(came);
                for datagram in back {
                    endpoint.send_to(&datagram, sift.unwrap()).await.unwrap();
                }
            }
        });
        let mut state = way.state();
        state.wait_for(|s| *s == State::Ready).await.unwrap();
        let filter = Filter::new(vec![]);
        assert_eq!(hosts.get(&way, &filter).await, got(&long));
        assert_eq!(hosts.asked(), [1, 1]);
        hosts.tape.check().unwrap();

        // Also here the filter of SPEC 12 has the last word on what a name server says
        let before = hosts.webs[0].connections();
        let ours = Filter::new(vec![*at(BEHIND[0]).ip()]);
        assert_eq!(hosts.get(&way, &ours).await, Err(Failed::NoAddress));
        assert_eq!(hosts.webs[0].connections(), before);
    });
}

#[test]
fn through_a_tunnel_until_it_is_silent() {
    run(async {
        let hosts = Hosts::new(BEHIND.map(at), begins());
        let pair = Pair::ready().await;
        tells(&mut pair.far());
        pair.far().web = Some(hosts.behind(BEHIND.map(at)));
        let filter = Filter::new(vec![]);
        let lose = async {
            hosts.busy().await;
            pair.far().silent = true;
        };
        let end = beside(hosts.get(&*pair.sift, &filter), lose).await;
        // Whichever is noticed first: that nothing comes, or why
        assert!(matches!(end, Err(Failed::Lost | Failed::Slow)), "{end:?}");
        let mut state = pair.sift.state();
        state.wait_for(|s| *s == State::Lost).await.unwrap();
        assert_eq!(hosts.get(&*pair.sift, &filter).await, Err(Failed::Lost));
        assert_eq!(hosts.asked(), [1, 1]);
        hosts.tape.check().unwrap();
    });
}
