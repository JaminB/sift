use super::*;
use crate::sim::{Answer, Link, Reply, Rng, Sim, World, run};
use sift_wire::{
    addr::Filter,
    id::NodeId,
    krpc::{Query, Tx},
};
use std::time::Duration;
use tokio::time::timeout;

const SEC: Duration = Duration::from_secs(1);

/// Answers the n-th question with the n-th of these.
struct Says(Vec<Vec<u8>>);

impl World for Says {
    fn datagram(&mut self, to: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        let after = Duration::ZERO;
        let data = self.0.remove(0);
        vec![Reply {
            from: to,
            data,
            after,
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

/// A question with new random parts.
fn question(own: &NodeId, rng: &mut Rng) -> Vec<u8> {
    fn random<const N: usize>(rng: &mut Rng) -> [u8; N] {
        std::array::from_fn(|_| rng.below(256) as u8)
    }
    let target = NodeId(random(rng));
    Query::FindNode { target }.encode(own, Tx(random(rng)))
}

fn seen(ip: [u8; 4], more: &[u8], rest: &[u8]) -> Vec<u8> {
    let ip = [&ip[..], more].concat();
    let length = ip.len().to_string();
    [b"d2:ip", length.as_bytes(), b":", &ip, rest].concat()
}

const ANSWER: &[u8] = b"1:rd2:id20:bbbbbbbbbbbbbbbbbbbbe1:t4:aaaa1:y1:re";
const REFUSAL: &[u8] = b"1:eli203e2:noe1:t4:aaaa1:y1:ee";
const HOME: [u8; 4] = [198, 51, 100, 9];

/// How many answers were handed on before the guard stopped it.
fn passes(forbid: &[&str], answers: Vec<Vec<u8>>) -> Result<(), usize> {
    run(async {
        let all = answers.len();
        let sim = Sim::new(1, Link::default(), Says(answers));
        let forbid = forbid.iter().map(|p| Prefix4::parse(p).unwrap()).collect();
        let way = Guarded::new(sim.clone(), forbid);
        let mut rng = Rng::new(2);
        let own = NodeId(std::array::from_fn(|_| rng.below(256) as u8));
        for n in 0..all {
            way.send(node(), &question(&own, &mut rng)).unwrap();
            if timeout(SEC, way.recv()).await.is_ok() {
                assert!(!way.hit());
                continue;
            }
            // Lost, also for whoever has the way out itself, and for good
            assert!(way.hit());
            sim.set(State::Ready);
            assert_eq!(*way.state().borrow(), State::Lost);
            let before = sim.sent().len();
            assert_eq!(way.send(node(), &question(&own, &mut rng)), Err(Lost));
            let e = way.connect(node()).await.err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
            assert!(sim.send(node(), b"x").is_err());
            assert_eq!(sim.sent().len(), before);
            return Err(n);
        }
        assert!(!way.hit() && *way.state().borrow() == State::Ready);
        Ok(())
    })
}

#[test]
fn a_node_that_sees_a_forbidden_address_stops_all_sending() {
    let fine = || seen([203, 0, 113, 5], b"\x1a\xe1", ANSWER);
    let home = || seen(HOME, b"\x1a\xe1", ANSWER);
    let forbid = ["192.0.2.1", "198.51.100.0/24"];
    assert_eq!(passes(&forbid, vec![fine(), fine(), home()]), Err(2));
    // Without the port, in a refusal, and in a packet that is no answer at all
    for bad in [
        seen(HOME, b"", ANSWER),
        seen(HOME, b"\x1a\xe1", REFUSAL),
        seen(HOME, b"\x1a\xe1", b"e"),
    ] {
        assert_eq!(passes(&forbid, vec![fine(), bad]), Err(1));
    }
    assert_eq!(passes(&["198.51.100.9"], vec![home()]), Err(0));
}

#[test]
fn everything_else_goes_on() {
    let home = || seen(HOME, b"\x1a\xe1", ANSWER);
    let nothing = [b"d", ANSWER].concat();
    let long = seen(HOME, &[0; 14], ANSWER);
    let all = vec![home(), nothing, long, b"no bencode".to_vec(), vec![]];
    assert_eq!(
        passes(&["198.51.100.10", "192.0.2.0/24"], all.clone()),
        Ok(())
    );
    assert_eq!(passes(&[], all), Ok(()));
}

#[test]
fn stopping_by_hand_is_no_hit() {
    run(async {
        let sim = Sim::new(1, Link::default(), Says(vec![]));
        let way = Guarded::new(sim.clone(), vec![]);
        way.stop();
        sim.set(State::Ready);
        assert_eq!((way.hit(), way.send(node(), b"x")), (false, Err(Lost)));
    });
}
