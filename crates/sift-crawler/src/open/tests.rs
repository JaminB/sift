use super::*;
use crate::{budget::Budgets, queries::Queries};
use sift_core::mark::InstallKey;
use sift_wire::encode::Out;

const SEC: Duration = Duration::from_secs(1);
const OWN: NodeId = NodeId([9; 20]);
const HASH: InfoHash = InfoHash([4; 20]);

struct Bench {
    q: Queries,
    open: Open<u8>,
    filter: Filter,
    count: u64,
}

impl Bench {
    fn new() -> Self {
        Self {
            q: Queries::new(&Budgets::default(), &InstallKey::new([7; 32])),
            open: Open::new(OWN),
            filter: Filter::new(vec![]),
            count: 0,
        }
    }

    fn ask(&mut self, to: &str, tag: u8, now: Duration) -> Vec<u8> {
        let to = self.filter.allow(to.parse().unwrap()).unwrap();
        let what = Query::GetPeers { info_hash: HASH };
        let ticket = self.q.ask(to, &what, false, now, 0).unwrap();
        let count = &mut self.count;
        let random = || {
            *count += 1;
            *count
        };
        self.open.ask(
            Asked {
                at: now,
                to,
                what,
                tag,
            },
            ticket,
            now,
            random,
        )
    }

    fn hear(&mut self, from: &str, packet: &[u8]) -> Heard<u8> {
        let from = from.parse().unwrap();
        self.open.hear(from, packet, &self.filter, &mut self.q.pace)
    }
}

fn answer(tx: u8) -> Vec<u8> {
    let r = Out::dict([(&b"id"[..], Out::bytes(&[1; 20]))]);
    let tx = [tx, 0, 0, 0];
    let t = Out::bytes(&tx);
    Out::dict([(&b"r"[..], r), (b"t", t), (b"y", Out::bytes(b"r"))]).encode()
}

const A: &str = "80.1.1.1:100";
const B: &str = "80.2.1.1:100";

#[test]
fn an_answer_counts_once_from_the_right_place_with_the_right_id() {
    let mut b = Bench::new();
    let packet = b.ask(A, 5, SEC);
    let what = Query::GetPeers { info_hash: HASH };
    assert_eq!(packet, what.encode(&OWN, Tx([1, 0, 0, 0])));
    for from in [B, "80.1.1.1:101"] {
        assert!(matches!(b.hear(from, &answer(1)), Heard::Nothing));
    }
    assert!(matches!(b.hear(A, &answer(2)), Heard::Nothing));
    assert!(matches!(b.hear(A, b"no answer"), Heard::Nothing));
    let Heard::Answer(asked, Some(r), None) = b.hear(A, &answer(1)) else {
        panic!("the right one was not taken");
    };
    assert_eq!(
        (asked.to.addr(), asked.tag, asked.what),
        (A.parse().unwrap(), 5, what)
    );
    assert_eq!(r.id, NodeId([1; 20]));
    assert!(matches!(b.hear(A, &answer(1)), Heard::Nothing));
    assert!(b.open.late(100 * SEC).is_none());
}

#[test]
fn a_refusal_is_an_answer_without_content() {
    let mut b = Bench::new();
    b.ask(A, 5, SEC);
    let error = b"d1:eli204e2:Noe1:t4:\x01\0\0\x001:y1:ee";
    assert!(matches!(b.hear(B, error), Heard::Nothing));
    assert!(matches!(b.hear(A, error), Heard::Answer(a, None, _) if a.tag == 5));
}

/// SPEC 6.4: the guard that stops Sift when a node sees it at an address it must never be seen at.
#[test]
fn only_a_node_that_was_asked_is_believed_about_our_address() {
    let mut b = Bench::new();
    b.ask(A, 5, SEC);
    b.ask(B, 6, 2 * SEC);
    let ours = Some(Seen([198, 51, 100, 7].into()));
    let error = |tx: u8| {
        let mut e = b"d1:eli204e2:Noe2:ip4:\xc6\x33\x64\x071:t4:....1:y1:ee".to_vec();
        let at = e.len() - 11;
        e[at..at + 4].copy_from_slice(&[tx, 0, 0, 0]);
        e
    };
    assert!(matches!(b.hear(B, &error(1)), Heard::Nothing));
    assert!(matches!(b.hear(A, &error(9)), Heard::Nothing));
    assert!(matches!(b.hear(A, &error(1)), Heard::Answer(_, None, seen) if seen == ours));
    let mut whole = answer(2);
    whole.splice(1..1, *b"2:ip4:\xc6\x33\x64\x07");
    assert!(matches!(b.hear(B, &whole), Heard::Answer(_, Some(_), seen) if seen == ours));
}

/// The time of the first question with an id says nothing about the second.
#[test]
fn an_id_that_is_used_again_gets_its_whole_time() {
    let mut b = Bench::new();
    b.ask(A, 1, SEC);
    assert!(matches!(b.hear(A, &answer(1)), Heard::Answer(..)));
    b.count = 0;
    b.ask(B, 2, 2 * SEC);
    assert!(b.open.late(3 * SEC).is_none());
    assert_eq!(b.open.late(4 * SEC).unwrap().tag, 2);
}

/// SPEC 6.8. There is nothing that could answer.
#[test]
fn a_strangers_question_gives_its_hash_only() {
    let mut b = Bench::new();
    let ask = |name: &'static [u8]| {
        let a = Out::dict([
            (&b"id"[..], Out::bytes(&[1; 20])),
            (b"info_hash", Out::bytes(&HASH.0)),
        ]);
        let t = Out::bytes(b"ab");
        Out::dict([
            (&b"a"[..], a),
            (b"q", Out::bytes(name)),
            (b"t", t),
            (b"y", Out::bytes(b"q")),
        ])
        .encode()
    };
    for name in [&b"get_peers"[..], b"announce_peer"] {
        assert!(matches!(b.hear(A, &ask(name)), Heard::Question(HASH)));
    }
    assert!(matches!(b.hear(A, &ask(b"find_node")), Heard::Nothing));
}

#[test]
fn after_two_seconds_it_is_too_late() {
    let mut b = Bench::new();
    assert_eq!(b.open.next(), None);
    b.ask(A, 1, SEC);
    b.ask(B, 2, 2 * SEC);
    assert_eq!(b.open.next(), Some(3 * SEC));
    assert!(b.open.late(3 * SEC - SEC / 1000).is_none());
    assert_eq!(b.open.late(3 * SEC).unwrap().tag, 1);
    assert!(b.open.late(3 * SEC).is_none());
    assert!(matches!(b.hear(A, &answer(1)), Heard::Nothing));
    assert_eq!(b.open.next(), Some(4 * SEC));
    assert!(matches!(b.hear(B, &answer(2)), Heard::Answer(..)));
    assert!(b.open.late(9 * SEC).is_none());
    assert_eq!(b.open.next(), None);
}

/// An id that is taken is drawn again: two questions with one would share an answer.
#[test]
fn no_two_open_questions_have_one_id() {
    let mut b = Bench::new();
    let first = b.ask(A, 1, SEC);
    b.count = 0;
    let second = b.ask(B, 2, 2 * SEC);
    assert_ne!(first, second);
    assert!(matches!(b.hear(B, &answer(2)), Heard::Answer(a, ..) if a.tag == 2));
    assert!(matches!(b.hear(A, &answer(1)), Heard::Answer(a, ..) if a.tag == 1));
}

#[test]
fn a_lost_way_out_leaves_nothing_open() {
    let mut b = Bench::new();
    b.ask(A, 1, SEC);
    b.open.clear();
    assert!(matches!(b.hear(A, &answer(1)), Heard::Nothing));
    assert!(b.open.late(9 * SEC).is_none());
}

/// The fetch workers take this for the sign that the way out is there, so only an answer may be one.
#[test]
fn an_answer_is_a_sign_of_life_and_a_strangers_packet_is_none() {
    let mut b = Bench::new();
    let alive = b.open.alive();
    b.ask(A, 5, SEC);
    b.ask(B, 5, SEC);
    let question = Query::GetPeers { info_hash: HASH }.encode(&OWN, Tx([1; 4]));
    for (from, packet) in [(A, question), (B, answer(1)), (A, answer(9)), (A, vec![1])] {
        b.hear(from, &packet);
    }
    assert_eq!(alive.count(), 0);
    b.hear(A, &answer(1));
    assert_eq!(alive.count(), 1);
    // A refusal is an answer too
    b.hear(B, b"d1:eli204e2:Noe1:t4:\x02\0\0\x001:y1:ee");
    assert_eq!(alive.count(), 2);
}

/// A node of the bootstrap list that the proxy looks up: where it is nobody knows, so its transaction id is all it needs.
#[test]
fn whoever_was_asked_by_name_answers_from_anywhere_once() {
    let mut b = Bench::new();
    b.ask("185.0.0.1:1", 1, SEC);
    let ask = |b: &mut Bench, numbers: &[u64]| {
        let ticket = b.q.pace.sent(false, SEC, 0);
        let mut numbers = [7, 7, 7].iter().chain(numbers);
        let packet = b.open.ask_named(ticket, SEC, || *numbers.next().unwrap());
        krpc::asked(&packet).unwrap().0[0]
    };
    // The ids of the open questions are taken
    assert_eq!(ask(&mut b, &[1, 2]), 2);
    assert_eq!(ask(&mut b, &[1, 2, 3]), 3);
    // Nor does another question get one of these
    b.count = 1;
    b.ask("185.0.9.1:1", 2, 2 * SEC);
    assert!(matches!(
        b.hear("185.0.9.1:1", &answer(4)),
        Heard::Answer(..)
    ));

    assert!(b.open.named());
    let before = b.open.alive().count();
    assert!(matches!(b.hear("185.7.7.7:7", &answer(2)), Heard::Named(n) if n.is_empty()));
    assert_eq!(b.open.alive().count(), before + 1);
    assert!(matches!(b.hear("185.7.7.7:7", &answer(2)), Heard::Nothing));
    // An error says nothing, and too late is too late
    assert_eq!(b.open.next(), Some(SEC + TIMEOUT));
    assert!(b.open.late(SEC + TIMEOUT).is_some());
    assert!(!b.open.named());
    assert!(matches!(b.hear("185.7.7.7:7", &answer(3)), Heard::Nothing));
    ask(&mut b, &[3]);
    b.open.clear();
    assert!(!b.open.named());
}
