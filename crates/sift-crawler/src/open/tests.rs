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
        self.open.ask(Asked { to, what, tag }, ticket, now, random)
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
    let Heard::Answer(asked, Some(r)) = b.hear(A, &answer(1)) else {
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
    assert!(matches!(b.hear(A, error), Heard::Answer(a, None) if a.tag == 5));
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
    assert!(matches!(b.hear(B, &answer(2)), Heard::Answer(a, _) if a.tag == 2));
    assert!(matches!(b.hear(A, &answer(1)), Heard::Answer(a, _) if a.tag == 1));
}

#[test]
fn a_lost_way_out_leaves_nothing_open() {
    let mut b = Bench::new();
    b.ask(A, 1, SEC);
    b.open.clear();
    assert!(matches!(b.hear(A, &answer(1)), Heard::Nothing));
    assert!(b.open.late(9 * SEC).is_none());
}
