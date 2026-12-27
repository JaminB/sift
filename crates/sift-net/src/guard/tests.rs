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

/// The t of the question goes where an answer has this.
const T: &[u8] = b"TTTT";

/// Answers the n-th question with the n-th of these.
struct Says(Vec<Vec<u8>>);

impl World for Says {
    fn datagram(&mut self, to: SocketAddrV4, asked: &[u8], _: Duration) -> Vec<Reply> {
        let after = Duration::ZERO;
        let mut data = self.0.remove(0);
        if let Some(at) = data.windows(4).position(|w| w == T) {
            data[at..at + 4].copy_from_slice(&krpc::asked(asked).unwrap().0);
        }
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

const ANSWER: &[u8] = b"1:rd2:id20:bbbbbbbbbbbbbbbbbbbbe1:t4:TTTT1:y1:re";
const REFUSAL: &[u8] = b"1:eli203e2:noe1:t4:TTTT1:y1:ee";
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
                assert!(!*way.hit().borrow());
                continue;
            }
            // Lost, also for whoever has the way out itself, and for good
            assert!(*way.hit().borrow());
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
        assert!(!*way.hit().borrow() && *way.state().borrow() == State::Ready);
        Ok(())
    })
}

#[test]
fn a_node_that_sees_a_forbidden_address_stops_all_sending() {
    let fine = || seen([203, 0, 113, 5], b"\x1a\xe1", ANSWER);
    let home = || seen(HOME, b"\x1a\xe1", ANSWER);
    let forbid = ["192.0.2.1", "198.51.100.0/24"];
    assert_eq!(passes(&forbid, vec![fine(), fine(), home()]), Err(2));
    // Without the port, in a refusal, and with nothing else in it
    for bad in [
        seen(HOME, b"", ANSWER),
        seen(HOME, b"\x1a\xe1", REFUSAL),
        seen(HOME, b"\x1a\xe1", b"1:t4:TTTT1:y1:re"),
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
    // No answer, whatever its t
    let asks = seen(HOME, b"\x1a\xe1", b"1:t4:TTTT1:y1:qe");
    assert_eq!(passes(&["198.51.100.9"], vec![asks]), Ok(()));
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
        assert_eq!(
            (*way.hit().borrow(), way.send(node(), b"x")),
            (false, Err(Lost))
        );
    });
}

/// Sends what it is told to, from where it is told to.
struct Sends(Vec<(SocketAddrV4, Vec<u8>, Duration)>);

impl World for Sends {
    fn datagram(&mut self, _: SocketAddrV4, _: &[u8], _: Duration) -> Vec<Reply> {
        let all = std::mem::take(&mut self.0).into_iter();
        all.map(|(from, data, after)| Reply { from, data, after })
            .collect()
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        Answer::Refused
    }
}

fn answer(tx: [u8; 4], home: bool) -> Vec<u8> {
    let ip = if home { HOME } else { [203, 0, 113, 5] };
    let mut all = seen(ip, b"\x1a\xe1", ANSWER);
    let at = all.windows(4).position(|w| w == T).unwrap();
    all[at..at + 4].copy_from_slice(&tx);
    all
}

/// Asks one question and is sent these. Whether they stopped it, and how many were handed on.
fn sent(
    answers: impl FnOnce(SocketAddrV4, [u8; 4]) -> Vec<(SocketAddrV4, Vec<u8>, Duration)>,
) -> (bool, usize) {
    run(async {
        let mut rng = Rng::new(4);
        let own = NodeId(std::array::from_fn(|_| rng.below(256) as u8));
        let question = question(&own, &mut rng);
        let answers = answers(node().addr(), krpc::asked(&question).unwrap().0);
        let sim = Sim::new(1, Link::default(), Sends(answers));
        let way = Guarded::new(sim, vec![Prefix4::parse("198.51.100.9").unwrap()]);
        way.send(node(), &question).unwrap();
        let mut got = 0;
        while timeout(10 * SEC, way.recv()).await.is_ok() {
            got += 1;
        }
        (*way.hit().borrow(), got)
    })
}

/// Else Sift falling silent would tell a stranger that the guess was right.
#[test]
fn a_stranger_learns_nothing_by_guessing() {
    const NOW: Duration = Duration::ZERO;
    let other = |at: SocketAddrV4| {
        let port = SocketAddrV4::new(*at.ip(), 1);
        [port, "185.0.0.2:6881".parse().unwrap()]
    };
    // From elsewhere, with a t that was not sent, and with none
    let (hit, got) = sent(|at, tx| {
        let wrong = [tx[0], tx[1], tx[2], tx[3] ^ 1];
        let mut all: Vec<_> = other(at).map(|from| (from, answer(tx, true), NOW)).into();
        all.push((at, answer(wrong, true), NOW));
        all.push((at, seen(HOME, b"\x1a\xe1", b"e"), NOW));
        all
    });
    assert_eq!((hit, got), (false, 4));
    // None of that uses the question up
    let (hit, got) = sent(|at, tx| {
        vec![
            (other(at)[0], answer(tx, true), NOW),
            (at, answer(tx, true), SEC),
        ]
    });
    assert_eq!((hit, got), (true, 1));
}

#[test]
fn a_node_has_one_guess_for_each_question_and_not_for_ever() {
    let (hit, got) = sent(|at, tx| {
        let first = (at, answer(tx, false), Duration::ZERO);
        vec![first, (at, answer(tx, true), SEC)]
    });
    assert_eq!((hit, got), (false, 2));
    let ms = Duration::from_millis(1);
    let late = |after| sent(move |at, tx| vec![(at, answer(tx, true), after)]);
    assert_eq!(late(KEPT - 500 * ms), (true, 0));
    assert_eq!(late(KEPT + ms), (false, 1));
}

/// A question that cannot be remembered is not asked: nobody can fill the table and then be believed or overlooked.
#[test]
fn a_question_too_many_is_not_sent() {
    run(async {
        let sim = Sim::new(1, Link::default(), Sends(vec![]));
        let way = Guarded::new(sim.clone(), vec![Prefix4::parse("198.51.100.9").unwrap()]);
        let query = b"d1:q4:none1:t4:aaaa1:y1:qe";
        let key = |n: usize| {
            let at = SocketAddrV4::new([185, 0, (n >> 8) as u8, n as u8].into(), 1);
            (at, krpc::asked(query).unwrap())
        };
        for n in 0..MAX_OPEN {
            assert!(way.guard.questions().add(key(n), Instant::now()));
        }
        // Answered ones count too, so that the list has an end
        assert!(way.guard.questions().take(key(0), Instant::now()));
        assert_eq!(way.send(node(), query), Ok(()));
        assert_eq!((sim.sent().len(), way.unsent()), (0, 1));
        sim.set(State::Lost);
        assert_eq!(way.send(node(), query), Err(Lost));
        sim.set(State::Ready);
        // There is room again when they are too old
        tokio::time::sleep(KEPT).await;
        let mut rng = Rng::new(5);
        let own = NodeId(std::array::from_fn(|_| rng.below(256) as u8));
        way.send(node(), &question(&own, &mut rng)).unwrap();
        assert_eq!((sim.sent().len(), way.unsent()), (1, 2));
        assert_eq!(way.guard.questions().open.len(), 1);
        // What was not sent is no open question
        sim.set(State::Lost);
        assert!(way.send(node(), &question(&own, &mut rng)).is_err());
        assert_eq!(way.guard.questions().open.len(), 1);
    });
}

#[test]
fn the_same_question_again_stays_open_from_the_second_time_on() {
    run(async {
        let mut questions = Questions::default();
        let (key, other) = ((node().addr(), Tx(*b"aaaa")), (node().addr(), Tx(*b"bbbb")));
        let begun = Instant::now();
        assert!(questions.add(key, begun));
        assert!(questions.add(key, begun + SEC));
        assert!(questions.add(other, begun + KEPT));
        assert!(questions.take(key, begun + KEPT));
        assert!(!questions.take(key, begun + KEPT));
    });
}

/// An answer that waits unread when the way out is lost is thrown away, and looked at before.
#[test]
fn an_answer_nobody_read_before_a_loss_counts() {
    run(async {
        let mut rng = Rng::new(6);
        let own = NodeId(std::array::from_fn(|_| rng.below(256) as u8));
        let sim = Sim::new(1, Link::default(), Says(vec![seen(HOME, b"", ANSWER)]));
        let way = Guarded::new(sim.clone(), vec![Prefix4::parse("198.51.100.9").unwrap()]);
        way.send(node(), &question(&own, &mut rng)).unwrap();
        tokio::time::sleep(SEC).await;
        sim.set(State::Lost);
        sim.set(State::Ready);
        assert!(timeout(SEC, way.recv()).await.is_err());
        assert!(*way.hit().borrow());
        assert_eq!(*way.state().borrow(), State::Lost);
    });
}
