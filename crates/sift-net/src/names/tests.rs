//! One set of tests for every way out that looks names up itself: the tunnel in the simulator's time, `direct` with real
//! sockets on this machine.

use super::*;
use crate::{direct, sim, wireguard};
use std::{collections::BTreeSet, io::ErrorKind, sync::Arc};
use tokio::time::{Instant, sleep};

/// Where the far end answers from.
pub(crate) enum From {
    /// The server that was asked.
    Asked,
    /// Another port of its machine.
    Elsewhere,
}

/// What the servers do with a question to the first or second of them.
pub(crate) type Script = Box<dyn FnMut(usize, &[u8]) -> Vec<(From, Vec<u8>)> + Send>;

/// A question as it reached a server.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub server: usize,
    /// It came from.
    pub port: u16,
    pub packet: Vec<u8>,
}

/// A way out that is ready, with two name servers.
pub(crate) trait Way: Send + Sync + 'static {
    fn script(&self, script: Script);
    /// Every question that left, in order.
    fn seen(&self) -> Vec<Seen>;
    /// The port that nodes know.
    fn node_port(&self) -> u16;
    /// A loss, over at once.
    fn blink(&self);
    /// A loss that stays.
    fn lose(&self) -> impl Future<Output = ()> + Send;
    fn resolve(
        &self,
        name: &Name,
        filter: &Filter,
    ) -> impl Future<Output = io::Result<Vec<Contact>>> + Send;
}

/// Answers a question with these addresses.
pub(crate) fn reply(question: &[u8], ips: &[[u8; 4]]) -> Vec<u8> {
    let mut out = question.to_vec();
    (out[2], out[3]) = (0x81, 0x80);
    out[7] = ips.len() as u8;
    for ip in ips {
        out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend(ip);
    }
    out
}

/// The crate that the keys of the tunnel come from too, on Windows a copy with a call of its own (SPEC 17). Each bit was
/// one and was zero in some call, and no 16 bytes came twice: by chance either would fail once in more than 2^90 runs.
#[test]
fn every_byte_asked_for_is_random() {
    for length in [1, 2, 31, 32, 33, 5000] {
        let (mut ones, mut zeros) = (vec![0; length], vec![0; length]);
        let mut seen = BTreeSet::new();
        for _ in 0..128 {
            let mut bytes = vec![0; length];
            getrandom::getrandom(&mut bytes).unwrap();
            for (at, byte) in bytes.iter().enumerate() {
                ones[at] |= byte;
                zeros[at] |= !byte;
            }
            for block in bytes.as_chunks::<16>().0 {
                assert!(seen.insert(*block), "{length}");
            }
        }
        assert!(ones.iter().chain(&zeros).all(|b| *b == 0xff), "{length}");
    }
}

const GOOD: [u8; 4] = [185, 0, 0, 1];
const BAD: [u8; 4] = [185, 0, 0, 66];

fn name() -> Name {
    Name::new("start.example").unwrap()
}

/// The addresses that came back, or why none did.
async fn look(way: &impl Way) -> Result<Vec<String>, ErrorKind> {
    let found = way.resolve(&name(), &Filter::new(vec![])).await;
    let found = found.map_err(|e| e.kind())?;
    Ok(found.iter().map(|c| c.addr().to_string()).collect())
}

fn good() -> Result<Vec<String>, ErrorKind> {
    Ok(vec!["185.0.0.1:6881".into()])
}

fn silent() -> Script {
    Box::new(|_, _| vec![])
}

async fn the_first_that_knows_is_enough(way: impl Way) {
    way.script(Box::new(|_, q| vec![(From::Asked, reply(q, &[GOOD]))]));
    assert_eq!(look(&way).await, good());
    // No such name
    way.script(Box::new(|_, q| {
        let mut no = reply(q, &[]);
        no[3] = 0x83;
        vec![(From::Asked, no)]
    }));
    assert_eq!(look(&way).await, Err(ErrorKind::NotFound));
    assert!(way.seen().iter().all(|s| s.server == 0));
    assert_eq!(way.seen().len(), 2);
    // The first cannot say
    way.script(Box::new(|server, q| {
        let mut out = reply(q, &[GOOD]);
        if server == 0 {
            out[3] = 0x82;
        }
        vec![(From::Asked, out)]
    }));
    assert_eq!(look(&way).await, good());
    assert_eq!(way.seen().len(), 4);
}

async fn silent_servers_are_asked_twice(way: impl Way) {
    way.script(silent());
    let start = Instant::now();
    assert_eq!(look(&way).await, Err(ErrorKind::TimedOut));
    assert_eq!(start.elapsed().as_secs(), 8);
    let seen = way.seen();
    let servers: Vec<_> = seen.iter().map(|s| s.server).collect();
    assert_eq!(servers, [0, 1, 0, 1]);
    for s in &seen {
        assert_eq!(s.packet[2..], dns::question(0, &name())[2..]);
        assert!(s.port >= 0xc000 && s.port != way.node_port());
    }
    // Two of four are the same by chance once in thousands of runs
    let ports: BTreeSet<_> = seen.iter().map(|s| s.port).collect();
    let ids: BTreeSet<_> = seen.iter().map(|s| &s.packet[..2]).collect();
    assert!(ports.len() >= 3 && ids.len() >= 3);
}

/// Each of these comes from the first server or somebody else before the second is asked, and must not count.
fn made_up(question: &[u8]) -> Vec<(From, Vec<u8>)> {
    let bad = reply(question, &[BAD]);
    let mut other_id = bad.clone();
    other_id[1] ^= 1;
    let mut other_name = bad.clone();
    other_name[13] ^= 1;
    let mut other_kind = bad.clone();
    // Asks for the mail server
    other_kind[question.len() - 3] = 15;
    let mut no_answer = bad.clone();
    no_answer[2] = 1;
    vec![
        (From::Elsewhere, bad.clone()),
        (From::Asked, other_id),
        (From::Asked, other_name),
        (From::Asked, other_kind),
        (From::Asked, no_answer),
        (From::Asked, vec![]),
        (From::Asked, bad[..bad.len() - 1].to_vec()),
        (From::Asked, [bad, vec![0; 2048]].concat()),
    ]
}

async fn a_made_up_answer_does_not_count(way: impl Way) {
    way.script(Box::new(|_, q| {
        let mut all = made_up(q);
        all.push((From::Asked, reply(q, &[GOOD])));
        all
    }));
    assert_eq!(look(&way).await, good());
    assert_eq!(way.seen().len(), 1);
    // Nor does it end the wait
    way.script(Box::new(|server, q| match server {
        0 => made_up(q),
        _ => vec![(From::Asked, reply(q, &[GOOD]))],
    }));
    let start = Instant::now();
    assert_eq!(look(&way).await, good());
    assert_eq!(start.elapsed().as_secs(), 2);
}

async fn a_loss_ends_it_at_once(way: impl Way) {
    way.script(silent());
    let way = Arc::new(way);
    let asking = tokio::spawn({
        let way = way.clone();
        async move { (look(&*way).await, Instant::now()) }
    });
    sleep(Duration::from_millis(500)).await;
    let start = Instant::now();
    way.blink();
    let (end, at) = asking.await.unwrap();
    assert_eq!(end, Err(ErrorKind::NetworkDown));
    assert!(at - start < Duration::from_millis(500));
    assert_eq!(way.seen().len(), 1);

    way.lose().await;
    assert_eq!(look(&*way).await, Err(ErrorKind::NetworkDown));
    sleep(Duration::from_millis(200)).await;
    assert_eq!(way.seen().len(), 1);
}

async fn addresses_pass_the_filter(way: impl Way) {
    let all = [[192, 168, 1, 1], [127, 0, 0, 1], GOOD, [0; 4], [9, 9, 9, 9]];
    way.script(Box::new(move |_, q| vec![(From::Asked, reply(q, &all))]));
    let filter = Filter::new(vec![[9, 9, 9, 9].into()]);
    let found = way.resolve(&name(), &filter).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].addr().to_string(), "185.0.0.1:6881");
    way.script(Box::new(|_, q| {
        vec![(From::Asked, reply(q, &[[192, 168, 1, 1]]))]
    }));
    assert_eq!(look(&way).await, Err(ErrorKind::NotFound));
}

async fn only_so_many_at_once(way: impl Way) {
    way.script(silent());
    let way = Arc::new(way);
    let ask = |_| {
        let way = way.clone();
        tokio::spawn(async move { look(&*way).await })
    };
    let asking: Vec<_> = (0..AT_ONCE).map(ask).collect();
    sleep(Duration::from_millis(500)).await;
    assert_eq!(look(&*way).await, Err(ErrorKind::QuotaExceeded));
    assert_eq!(way.seen().len(), AT_ONCE);
    // Given up, they leave room
    asking.iter().for_each(|a| a.abort());
    sleep(Duration::from_millis(10)).await;
    way.script(Box::new(|_, q| vec![(From::Asked, reply(q, &[GOOD]))]));
    assert_eq!(look(&*way).await, good());
}

async fn without_a_server_nothing_is_asked(way: impl Way) {
    assert_eq!(look(&way).await, Err(ErrorKind::Unsupported));
    sleep(Duration::from_millis(200)).await;
    assert_eq!(way.seen().len(), 0);
}

/// Each test for each way out, with name servers and without.
macro_rules! both {
    ($($test:ident: $servers:literal,)*) => {
        mod tunnel {
            $(#[test]
            fn $test() {
                super::sim::run(async {
                    super::$test(super::wireguard::tests::with_names($servers).await).await;
                });
            })*
        }
        mod direct_mode {
            $(#[test]
            fn $test() {
                super::direct::tests::live(async {
                    super::$test(super::direct::tests::with_names($servers).await).await;
                });
            })*
        }
    };
}

both! {
    the_first_that_knows_is_enough: true,
    silent_servers_are_asked_twice: true,
    a_made_up_answer_does_not_count: true,
    a_loss_ends_it_at_once: true,
    addresses_pass_the_filter: true,
    only_so_many_at_once: true,
    without_a_server_nothing_is_asked: false,
}

/// The system drops some of these before Sift sees them, on some systems.
#[test]
fn an_answer_has_to_come_from_the_server_that_was_asked() {
    let server = Resolver::new([10, 0, 0, 1].into()).unwrap();
    let question = Question::new(server, &name()).unwrap();
    let good = reply(&question.packet(), &[GOOD]);
    let from = |s: &str| question.answer(s.parse().unwrap(), &good);
    assert_eq!(
        from("10.0.0.1:53"),
        Some(Answer::Addresses(vec![GOOD.into()]))
    );
    assert_eq!(from("10.0.0.1:54"), None);
    assert_eq!(from("10.0.0.2:53"), None);
    // The next has another id, though not every time
    let ids: BTreeSet<_> = (0..20)
        .map(|_| Question::new(server, &name()).unwrap().id)
        .collect();
    assert!(ids.len() > 15);
}

#[test]
fn ports_are_drawn_until_one_is_free() {
    let mut drawn = Vec::new();
    let port = on_a_port(|port| {
        drawn.push(port);
        match drawn.len() {
            1 => Err(ErrorKind::AddrInUse.into()),
            2 => Err(ErrorKind::PermissionDenied.into()),
            _ => Ok(port),
        }
    });
    assert_eq!(port.unwrap(), drawn[2]);
    let mut drawn = Vec::new();
    let none = on_a_port(|port| {
        drawn.push(port);
        io::Result::<()>::Err(ErrorKind::AddrInUse.into())
    });
    assert_eq!(none.unwrap_err().kind(), ErrorKind::AddrInUse);
    assert_eq!(drawn.len(), TRIES);
    assert!(drawn.iter().all(|p| *p >= 0xc000));
    let steps: BTreeSet<_> = drawn.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    assert!(steps.len() > 90, "in no order");
    let mut tries = 0;
    let other = on_a_port(|_| {
        tries += 1;
        io::Result::<()>::Err(ErrorKind::NetworkUnreachable.into())
    });
    assert!(other.is_err() && tries == 1);
}
