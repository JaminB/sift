use super::*;

const OWN: PeerId = PeerId(*b"\x00\xffabcdefghijklmnopqr");
/// What the scripted peer calls `ut_metadata`.
const THEIRS: u8 = 3;
const MIB: u32 = 1 << 20;

/// Bytes that differ from piece to piece.
fn dict(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n % 251) as u8).collect()
}

fn v1(dict: &[u8]) -> InfoHash {
    InfoHash(Sha1::digest(dict).into())
}

fn v2(dict: &[u8]) -> InfoHash {
    InfoHash(*Sha256::digest(dict).first_chunk().unwrap())
}

fn start(want: InfoHash) -> Fetch {
    Fetch::new(want, &OWN, 4 * MIB).0
}

fn message(id: u8, body: &[u8]) -> Vec<u8> {
    let len = (1 + body.len()) as u32;
    [&len.to_be_bytes()[..], &[id], body].concat()
}

fn ext(id: u8, body: &[u8]) -> Vec<u8> {
    message(20, &[&[id], body].concat())
}

fn shake(hash: InfoHash) -> Vec<u8> {
    [
        &PROTOCOL[..],
        &[0, 0, 0, 0, 0, 0x10, 0, 5],
        &hash.0,
        &[b'p'; 20],
    ]
    .concat()
}

/// As common programs write it.
fn hello(size: impl fmt::Display) -> Vec<u8> {
    let body = format!(
        "d1:md11:ut_metadatai{THEIRS}e6:ut_pexi1ee13:metadata_sizei{size}e4:reqqi500e1:v7:Invent1e"
    );
    ext(0, body.as_bytes())
}

fn piece(dict: &[u8], n: usize) -> Vec<u8> {
    let data = dict.chunks(PIECE).nth(n).unwrap();
    raw_piece(n as i64, dict.len(), data)
}

fn raw_piece(n: i64, total: usize, data: &[u8]) -> Vec<u8> {
    let head = format!("d8:msg_typei1e5:piecei{n}e10:total_sizei{total}ee");
    ext(OWN_ID, &[head.as_bytes(), data].concat())
}

/// A fetch that has sent its requests for a dict of this size.
fn asked(want: InfoHash, size: usize) -> Fetch {
    let mut f = start(want);
    assert_eq!(f.receive(&shake(want)), Ok(Step::Progress));
    assert!(matches!(f.receive(&hello(size)), Ok(Step::Ask(_))));
    f
}

fn done(step: Result<Step, Fault>) -> Verified {
    match step {
        Ok(Step::Done(v)) => v,
        other => panic!("{other:?}"),
    }
}

fn request(n: u32) -> Vec<u8> {
    ext(THEIRS, format!("d8:msg_typei0e5:piecei{n}ee").as_bytes())
}

/// Every byte Sift can send to a peer, spelled out. A new pattern has to be written here, and in SPEC 6.2.
#[test]
fn these_are_the_only_bytes_it_can_send() {
    let want = InfoHash(*b"mnopqrstuvwxyz123456");
    let (mut f, first) = Fetch::new(want, &OWN, 4 * MIB);
    assert_eq!(
        *first,
        *b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0mnopqrstuvwxyz123456\x00\xffabcdefghijklmnopqr\
          \x00\x00\x00\x1a\x14\x00d1:md11:ut_metadatai1eee"
    );
    f.receive(&shake(want)).unwrap();
    let Ok(Step::Ask(asked)) = f.receive(&hello(2 * PIECE + 1)) else {
        panic!("nothing asked");
    };
    assert_eq!(
        *asked,
        [
            &b"\x00\x00\x00\x1b\x14\x03d8:msg_typei0e5:piecei0ee"[..],
            b"\x00\x00\x00\x1b\x14\x03d8:msg_typei0e5:piecei1ee",
            b"\x00\x00\x00\x1b\x14\x03d8:msg_typei0e5:piecei2ee",
        ]
        .concat()
    );
}

/// The pieces asked for, each request exactly as it must be.
fn requests(mut bytes: &[u8]) -> Vec<u32> {
    let mut pieces = Vec::new();
    while !bytes.is_empty() {
        let id = bytes[5];
        assert_ne!(id, 0);
        let (doc, _) = bencode::parse_prefix(&bytes[6..], &HEAD).unwrap();
        let n = doc.root().get(b"piece").unwrap().int().unwrap() as u32;
        let whole = ext(id, format!("d8:msg_typei0e5:piecei{n}ee").as_bytes());
        bytes = bytes.strip_prefix(&whole[..]).expect("only requests");
        pieces.push(n);
    }
    pieces
}

/// A fetch at the start of a dict of this size, and what it asked for first.
fn opened(want: InfoHash, size: usize) -> (Fetch, Vec<u32>) {
    let mut f = start(want);
    f.receive(&shake(want)).unwrap();
    match f.receive(&hello(size)) {
        Ok(Step::Ask(first)) => (f, requests(&first)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_window_of_pieces_is_asked_for_and_none_beyond_the_last() {
    let want = InfoHash([1; 20]);
    for (size, count) in [
        (1, 1),
        (PIECE, 1),
        (PIECE + 1, 2),
        (32 * PIECE, 32),
        (32 * PIECE + 1, 32),
        (4 << 20, 32),
    ] {
        let (f, first) = opened(want, size);
        assert_eq!(first, (0..count).collect::<Vec<_>>(), "{size}");
        assert_eq!(f.size(), Some(size as u32));
    }
}

#[test]
fn each_piece_that_comes_makes_room_for_one_request() {
    let d = dict(36 * PIECE);
    let (mut f, _) = opened(v1(&d), d.len());
    let mut next = |bytes: &[u8]| match f.receive(bytes) {
        Ok(Step::Ask(more)) => requests(&more),
        Ok(Step::Wait | Step::Progress) => vec![],
        other => panic!("{other:?}"),
    };
    assert_eq!(next(&piece(&d, 9)), [32]);
    // The same again, and one that came before it was asked for, make none
    assert_eq!(next(&piece(&d, 9)), []);
    assert_eq!(next(&piece(&d, 34)), []);
    // Several at once: their requests come together, without the one that is here
    let three = [piece(&d, 0), piece(&d, 5), piece(&d, 32)].concat();
    assert_eq!(next(&three), [33, 35]);
    assert_eq!(next(&piece(&d, 1)), []);
}

/// A test peer. It takes requests, and at each tick sends what a real program would by then.
trait Peer {
    /// What is sent at once.
    fn ask(&mut self, pieces: &[u32]) -> Vec<Answer>;
    /// What waited.
    fn tick(&mut self) -> Vec<Answer>;
}

enum Answer {
    Piece(u32),
    Reject(u32),
}

/// Holds so many requests, rejects the next at once and answers all it holds at a tick, last first.
struct Transmission {
    most: usize,
    held: Vec<u32>,
}

impl Peer for Transmission {
    fn ask(&mut self, pieces: &[u32]) -> Vec<Answer> {
        let room = pieces.len().min(self.most - self.held.len());
        self.held.extend(&pieces[..room]);
        pieces[room..].iter().map(|n| Answer::Reject(*n)).collect()
    }

    fn tick(&mut self) -> Vec<Answer> {
        self.held.drain(..).rev().map(Answer::Piece).collect()
    }
}

/// Answers ten at once and queues the rest; every fourth tick is the end of a second and sends ten of those.
#[derive(Default)]
struct Libtorrent {
    queue: std::collections::VecDeque<u32>,
    ticks: usize,
}

impl Peer for Libtorrent {
    fn ask(&mut self, pieces: &[u32]) -> Vec<Answer> {
        let now = pieces.len().min(10);
        self.queue.extend(&pieces[now..]);
        pieces[..now].iter().map(|n| Answer::Piece(*n)).collect()
    }

    fn tick(&mut self) -> Vec<Answer> {
        self.ticks += 1;
        let now = match self.ticks % 4 {
            0 => self.queue.len().min(10),
            _ => 0,
        };
        self.queue.drain(..now).map(Answer::Piece).collect()
    }
}

/// Runs a whole fetch. Requests arrive `late` ticks after they were sent. Gives the ticks it took.
fn against(peer: &mut dyn Peer, d: &[u8], late: usize) -> Result<usize, Fault> {
    let (mut f, first) = opened(v1(d), d.len());
    let mut on_the_way = std::collections::VecDeque::from(vec![vec![]; late]);
    on_the_way.push_back(first);
    for ticks in 1..200 {
        let mut answers = peer.ask(&on_the_way.pop_front().unwrap());
        answers.extend(peer.tick());
        let bytes: Vec<u8> = answers
            .iter()
            .flat_map(|a| match a {
                Answer::Piece(n) => piece(d, *n as usize),
                Answer::Reject(n) => ext(OWN_ID, format!("d8:msg_typei2e5:piecei{n}ee").as_bytes()),
            })
            .collect();
        // Cut anywhere: what is asked for must not depend on it
        let mut more = Vec::new();
        for part in bytes.chunks(50_000) {
            match f.receive(part)? {
                Step::Ask(bytes) => more.extend(requests(&bytes)),
                Step::Done(v) => {
                    assert_eq!(v.bytes(), d);
                    return Ok(ticks);
                }
                Step::Wait | Step::Progress => {}
            }
        }
        on_the_way.push_back(more);
    }
    panic!("it never ended");
}

/// The numbers beside [`WINDOW`], for the largest dict the settings allow at first.
#[test]
fn four_mebibytes_within_the_time_limit() {
    let d = dict(4 << 20);
    let transmission = |most, late| {
        let held = vec![];
        against(&mut Transmission { most, held }, &d, late)
    };
    // Ticks of half a second
    assert_eq!(transmission(64, 0), Ok(8));
    assert_eq!(transmission(64, 1), Ok(16));
    // The test peer does reject what it cannot hold
    assert_eq!(transmission(32, 0), Ok(8));
    assert_eq!(transmission(31, 0), Err(Fault::Rejected));
    // Ticks of a quarter of a second, one round trip each
    let ticks = against(&mut Libtorrent::default(), &d, 0).unwrap();
    assert!(ticks <= 26 + 3 * 4, "{ticks}");
}

#[test]
fn the_65th_request_would_be_rejected() {
    let mut peer = Transmission {
        most: 64,
        held: vec![],
    };
    let all: Vec<u32> = (0..65).collect();
    let answers = peer.ask(&all);
    assert!(matches!(answers[..], [Answer::Reject(64)]));
}

#[test]
fn a_good_peer_and_the_phases_on_the_way() {
    let d = dict(2 * PIECE + 100);
    let mut f = start(v1(&d));
    assert_eq!((f.phase(), f.size()), (Phase::Handshake, None));
    assert_eq!(f.receive(&shake(v1(&d))), Ok(Step::Progress));
    assert_eq!((f.phase(), f.size()), (Phase::ExtendedHandshake, None));
    assert!(matches!(f.receive(&hello(d.len())), Ok(Step::Ask(_))));
    assert_eq!(f.phase(), Phase::Pieces);
    assert_eq!(f.receive(&piece(&d, 0)), Ok(Step::Progress));
    assert_eq!(f.receive(&piece(&d, 1)), Ok(Step::Progress));
    let v = done(f.receive(&piece(&d, 2)));
    assert_eq!((v.bytes(), v.matched()), (&d[..], HashKind::V1));
    assert_eq!((f.phase(), f.held()), (Phase::Over, 0));
    assert_eq!(f.receive(b"more"), Err(Fault::Over));
}

#[test]
fn either_kind_of_hash_will_do() {
    for len in [1, PIECE, PIECE + 1, 3 * PIECE] {
        let d = dict(len);
        for (want, kind) in [(v1(&d), HashKind::V1), (v2(&d), HashKind::V2)] {
            let mut f = asked(want, len);
            let all: Vec<u8> = (0..len.div_ceil(PIECE))
                .flat_map(|n| piece(&d, n))
                .collect();
            let v = done(f.receive(&all));
            assert_eq!((v.bytes(), v.matched()), (&d[..], kind));
            assert_eq!(v.bytes.capacity(), len);
        }
    }
}

#[test]
fn hashes_known_from_elsewhere() {
    // FIPS 180: "abc"
    let sha1 = *b"\xa9\x99\x3e\x36\x47\x06\x81\x6a\xba\x3e\x25\x71\x78\x50\xc2\x6c\x9c\xd0\xd8\x9d";
    let sha256 =
        *b"\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3";
    assert_eq!(matching(b"abc", &InfoHash(sha1)), Some(HashKind::V1));
    assert_eq!(matching(b"abc", &InfoHash(sha256)), Some(HashKind::V2));
    // Every byte counts, the last one too
    for known in [sha1, sha256] {
        for n in 0..20 {
            let mut near = known;
            near[n] ^= 1;
            assert_eq!(matching(b"abc", &InfoHash(near)), None, "{n}");
        }
    }
}

#[test]
fn pieces_in_any_order_and_twice() {
    let d = dict(3 * PIECE + 5);
    let mut f = asked(v1(&d), d.len());
    assert_eq!(f.receive(&piece(&d, 3)), Ok(Step::Progress));
    assert_eq!(f.receive(&piece(&d, 1)), Ok(Step::Progress));
    // Sent again it is no progress, and the first one stays
    let other = raw_piece(1, d.len(), &[9; PIECE]);
    assert_eq!(f.receive(&other), Ok(Step::Wait));
    assert_eq!(f.receive(&piece(&d, 0)), Ok(Step::Progress));
    assert_eq!(done(f.receive(&piece(&d, 2))).bytes(), d);
}

#[test]
fn one_piece_over_and_over_ends_it() {
    let d = dict(PIECE + 1);
    let mut f = asked(v1(&d), d.len());
    let again = piece(&d, 0);
    let end = (0..100).map(|_| f.receive(&again)).find(|r| r.is_err());
    assert_eq!(end, Some(Err(Fault::TooMuch)));
}

/// Everything a good peer sends, with other messages wherever they may stand.
fn talk(d: &[u8], want: InfoHash) -> Vec<u8> {
    let others = [
        &[0; 4][..],
        &message(5, &[0xff; 700]),
        &message(4, &[0; 4]),
        &message(1, b""),
        &message(20, b""),
        &message(20, &[77, 1, 2, 3]),
        &message(9, &[1, 2]),
    ]
    .concat();
    let theirs = ext(OWN_ID, b"d8:msg_typei0e5:piecei0ee");
    let newer = ext(OWN_ID, b"d8:msg_typei3ee");
    [
        &shake(want)[..],
        &others,
        &theirs,
        &hello(d.len()),
        &others,
        &theirs,
        &newer,
        &hello(5),
        &piece(d, 1),
        &others,
        &piece(d, 0),
    ]
    .concat()
}

#[test]
fn other_messages_are_passed_over_and_never_answered() {
    let d = dict(PIECE + 9);
    let all = talk(&d, v1(&d));
    // In portions of every size that cuts a message somewhere else
    for size in (1..100).chain([4096, all.len()]) {
        let mut f = start(v1(&d));
        let (mut sent, mut got) = (Vec::new(), None);
        for part in all.chunks(size) {
            match f.receive(part).unwrap() {
                Step::Ask(bytes) => sent.push(bytes.to_vec()),
                Step::Done(v) => got = Some(v),
                Step::Wait | Step::Progress => {}
            }
        }
        assert_eq!(got.unwrap().bytes(), d, "{size}");
        // Less where the short last piece came in the same portion, and nothing when all did
        let fine: [&[Vec<u8>]; 3] = [&[[request(0), request(1)].concat()], &[request(0)], &[]];
        assert!(
            fine[..1 + 2 * usize::from(size > 100)].contains(&&sent[..]),
            "{size}"
        );
    }
}

#[test]
fn requests_are_not_lost_when_a_piece_came_with_the_handshake() {
    let d = dict(PIECE + 9);
    let mut f = start(v1(&d));
    let early = [shake(v1(&d)), hello(d.len()), piece(&d, 0)].concat();
    assert!(matches!(f.receive(&early), Ok(Step::Ask(_))));
    assert!(matches!(f.receive(&piece(&d, 1)), Ok(Step::Done(_))));
}

/// The caller's stall timer runs on this: a peer that sends a byte now and then, or chats, is not getting anywhere.
#[test]
fn a_slow_drip_is_progress_only_at_a_whole_piece() {
    let d = dict(PIECE + 9);
    let mut f = asked(v1(&d), d.len());
    let first = piece(&d, 0);
    let (last, rest) = first.split_last().unwrap();
    for b in rest {
        assert_eq!(f.receive(&[*b]), Ok(Step::Wait));
    }
    assert_eq!(f.receive(&[*last]), Ok(Step::Progress));
    assert_eq!(f.receive(&[0; 400]), Ok(Step::Wait));
    assert_eq!(f.receive(&message(5, &[1; 90])), Ok(Step::Wait));
    assert_eq!(f.receive(b""), Ok(Step::Wait));
}

#[test]
fn a_wrong_handshake() {
    let want = InfoHash([1; 20]);
    let first = |bytes: &[u8]| start(want).receive(bytes);
    assert_eq!(first(b"\x13BitTorrent protocol"), Ok(Step::Wait));
    // Known at the first wrong byte
    assert_eq!(first(b"H"), Err(Fault::NotBitTorrent));
    assert_eq!(first(b"\x13BitTorrent protocoL"), Err(Fault::NotBitTorrent));
    assert_eq!(first(&shake(InfoHash([2; 20]))), Err(Fault::OtherHash));
    let mut plain = shake(want);
    plain[25] = 0xef;
    assert_eq!(first(&plain), Err(Fault::NoExtensions));
}

fn greeted(max: u32, hello: &[u8]) -> Result<Step, Fault> {
    let want = InfoHash([1; 20]);
    let mut f = Fetch::new(want, &OWN, max).0;
    f.receive(&shake(want)).unwrap();
    f.receive(hello)
}

#[test]
fn a_size_is_checked_before_anything_is_asked() {
    let ok = |r| matches!(r, Ok(Step::Ask(_)));
    assert!(ok(greeted(1000, &hello(1000))));
    assert_eq!(greeted(1000, &hello(1001)), Err(Fault::TooLarge));
    for bad in ["0", "-1", "-9223372036854775808"] {
        assert_eq!(greeted(1000, &hello(bad)), Err(Fault::BadSize), "{bad}");
    }
    // Would be 1 if it were cut to 32 bits
    for big in ["4294967297", "9223372036854775807"] {
        assert_eq!(greeted(1000, &hello(big)), Err(Fault::TooLarge), "{big}");
    }
    // No setting goes past the hard limit
    assert!(ok(greeted(u32::MAX, &hello(MAX_DICT))));
    assert_eq!(
        greeted(u32::MAX, &hello(MAX_DICT + 1)),
        Err(Fault::TooLarge)
    );
}

#[test]
fn an_extended_handshake_without_what_is_needed() {
    let say = |body: &[u8]| greeted(MIB, &ext(0, body));
    for none in [
        &b"de"[..],
        b"le",
        b"d1:mde13:metadata_sizei9ee",
        b"d1:mi1e13:metadata_sizei9ee",
        b"d1:md11:ut_metadatai0ee13:metadata_sizei9ee",
        b"d1:md11:ut_metadatai-1ee13:metadata_sizei9ee",
        b"d1:md11:ut_metadatai256ee13:metadata_sizei9ee",
        b"d1:md11:ut_metadata1:3e13:metadata_sizei9ee",
        b"d1:md11:ut_metadatai3eee",
        b"d1:md11:ut_metadatai3ee13:metadata_size1:9e",
    ] {
        assert_eq!(say(none), Err(Fault::NoMetadata), "{none:?}");
    }
    for bad in [&b""[..], b"d1:m", b"x"] {
        assert_eq!(say(bad), Err(Fault::Malformed), "{bad:?}");
    }
    let last = say(b"d1:md11:ut_metadatai255ee13:metadata_sizei9ee");
    match last {
        Ok(Step::Ask(last)) => assert_eq!(*last, *ext(255, b"d8:msg_typei0e5:piecei0ee")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_pieces() {
    let d = dict(PIECE + 9);
    let say = |m: &[u8]| asked(v1(&d), d.len()).receive(m);
    let raw = |n, len| say(&raw_piece(n, d.len(), &vec![0; len]));
    assert_eq!(raw(0, PIECE), Ok(Step::Progress));
    assert_eq!(raw(1, 9), Ok(Step::Progress));
    // Too short, too long, past the end, and no piece at all
    for (n, len) in [
        (0, PIECE - 1),
        (0, PIECE + 1),
        (0, 0),
        (1, 8),
        (1, 10),
        (1, PIECE),
        (2, 0),
        (2, 9),
        (-1, PIECE),
        (1 << 32, PIECE),
        (i64::MAX, 9),
    ] {
        assert_eq!(raw(n, len), Err(Fault::WrongPiece), "{n} {len}");
    }
    let body = |b: &[u8]| say(&ext(OWN_ID, b));
    assert_eq!(body(b"d8:msg_typei1ee"), Err(Fault::WrongPiece));
    assert_eq!(body(b"d5:piecei0ee"), Err(Fault::Malformed));
    assert_eq!(body(b"d8:msg_type"), Err(Fault::Malformed));
    assert_eq!(body(b""), Err(Fault::Malformed));
}

#[test]
fn a_reject_ends_it_but_not_before_anything_was_asked() {
    let reject = ext(OWN_ID, b"d8:msg_typei2e5:piecei0ee");
    let want = InfoHash([1; 20]);
    assert_eq!(asked(want, 9).receive(&reject), Err(Fault::Rejected));
    let mut f = start(want);
    f.receive(&shake(want)).unwrap();
    assert_eq!(f.receive(&reject), Ok(Step::Wait));
}

#[test]
fn a_fault_part_way_lets_go_of_what_was_held() {
    let d = dict(PIECE + 9);
    let mut f = asked(v1(&d), d.len());
    f.receive(&piece(&d, 0)).unwrap();
    assert_eq!(f.held(), PIECE);
    let reject = ext(OWN_ID, b"d8:msg_typei2e5:piecei1ee");
    assert_eq!(f.receive(&reject), Err(Fault::Rejected));
    assert_eq!((f.phase(), f.held()), (Phase::Over, 0));
}

#[test]
fn a_wrong_hash_gives_nothing_out() {
    let d = dict(PIECE + 9);
    let mut other = d.clone();
    other[PIECE] ^= 1;
    let mut f = asked(v1(&d), d.len());
    f.receive(&piece(&other, 0)).unwrap();
    assert_eq!(f.receive(&piece(&other, 1)), Err(Fault::WrongHash));
    assert_eq!((f.phase(), f.held()), (Phase::Over, 0));
    // A peer that lies about the size within the limit cannot get anything else through either
    let mut f = asked(v1(&d), PIECE);
    assert_eq!(f.receive(&piece(&d, 0)), Err(Fault::WrongHash));
}

/// Only the length of a message is needed to refuse it.
#[test]
fn messages_over_a_limit() {
    let head = |len: u32, id: u8| [&len.to_be_bytes()[..], &[20, id]].concat();
    let most = (2 + HELLO.bytes) as u32;
    assert_eq!(greeted(MIB, &head(most, 0)), Ok(Step::Wait));
    assert_eq!(greeted(MIB, &head(most + 1, 0)), Err(Fault::TooLong));
    assert_eq!(greeted(MIB, &head(u32::MAX, 0)), Err(Fault::TooLong));

    let say = |m: &[u8]| asked(InfoHash([1; 20]), 9).receive(m);
    let most = (2 + HEAD.bytes + PIECE) as u32;
    assert_eq!(say(&head(most, OWN_ID)), Ok(Step::Wait));
    assert_eq!(say(&head(most + 1, OWN_ID)), Err(Fault::TooLong));
}

/// Dictionaries within each limit, and one over it.
#[test]
fn extended_messages_over_a_bencode_limit() {
    let good = |r| matches!(r, Ok(Step::Ask(_) | Step::Progress));
    let bad = |r| r == Err(Fault::Malformed);
    let deep = |n: usize| [vec![b'l'; n], vec![b'e'; n]].concat();
    let many = |n: usize| [&b"l"[..], &b"i1e".repeat(n), b"e"].concat();
    let long = |n: usize| [format!("{n}:").into_bytes(), vec![b'z'; n]].concat();

    let hello = |x: Vec<u8>| {
        let m = b"d1:md11:ut_metadatai3ee13:metadata_sizei9e1:x";
        greeted(MIB, &ext(0, &[&m[..], &x, b"e"].concat()))
    };
    // The dictionary itself is one level. Beside the numbers there are nine values, keys and the list included
    assert!(good(hello(deep(7))) && bad(hello(deep(8))));
    assert!(good(hello(many(1024 - 9))) && bad(hello(many(1024 - 8))));

    let d = dict(2 * PIECE);
    let piece = |x: Vec<u8>| {
        let m = b"d8:msg_typei1e5:piecei0e1:x";
        let body = [&m[..], &x, b"e", &d[..PIECE]].concat();
        asked(v1(&d), d.len()).receive(&ext(OWN_ID, &body))
    };
    assert!(good(piece(deep(7))) && bad(piece(deep(8))));
    assert!(good(piece(many(64 - 7))) && bad(piece(many(64 - 6))));
    // 27 bytes before it, 4 for its length, one after it
    assert!(good(piece(long(1024 - 32))));
    assert_eq!(piece(long(1024 - 31)), Err(Fault::TooLong));
}

#[test]
fn what_is_not_asked_for_has_one_limit_in_all() {
    let head = |len: u32| [&len.to_be_bytes()[..], &[5]].concat();
    assert_eq!(greeted(MIB, &head(MAX_UNUSED - 4)), Ok(Step::Wait));
    assert_eq!(greeted(MIB, &head(MAX_UNUSED - 3)), Err(Fault::TooMuch));
    assert_eq!(greeted(MIB, &head(u32::MAX)), Err(Fault::TooMuch));
    // Many small ones count the same, and so do empty ones
    let all = vec![0; MAX_UNUSED as usize];
    assert_eq!(greeted(MIB, &all), Ok(Step::Wait));
    assert_eq!(
        greeted(MIB, &[&all[..], &[0; 4]].concat()),
        Err(Fault::TooMuch)
    );
    let ask = ext(OWN_ID, b"d8:msg_typei0e5:piecei0ee");
    let many = ask.repeat(MAX_UNUSED as usize / ask.len());
    let mut f = asked(InfoHash([1; 20]), 9);
    assert_eq!(f.receive(&many), Ok(Step::Wait));
    assert_eq!(f.receive(&ask), Err(Fault::TooMuch));
}

/// 512 connections that each claim 4 MiB and send little must cost little.
#[test]
fn memory_follows_what_came_and_not_what_was_claimed() {
    let want = InfoHash([1; 20]);
    let mut f = asked(want, 4 << 20);
    assert_eq!(f.held(), 0);
    // The start of the longest piece message there can be
    f.receive(&ext(OWN_ID, &[0; HEAD.bytes + PIECE])[..6])
        .unwrap();
    assert!(f.held() <= 12, "{}", f.held());
    // A long message being passed over holds nothing
    let mut f = asked(want, 4 << 20);
    f.receive(&message(5, &[0; 900_000])[..500_000]).unwrap();
    assert_eq!(f.held(), 0);
    // Byte by byte: never more than twice what came
    let d = dict(4 << 20);
    let mut f = asked(v1(&d), d.len());
    let mut came = 0;
    for b in [piece(&d, 7), piece(&d, 200)].concat() {
        f.receive(&[b]).unwrap();
        came += 1;
        assert!(f.held() <= 2 * came, "{} for {came}", f.held());
    }
    assert_eq!(f.held(), 2 * PIECE);
    // A short last piece takes no more than it is
    let d = dict(PIECE + 9);
    let mut f = asked(v1(&d), d.len());
    f.receive(&piece(&d, 1)).unwrap();
    assert_eq!(f.held(), 9);
}

/// Whatever comes in, only the known requests go out, nothing panics and nothing unproven is given out.
#[test]
fn damaged_talk_gets_no_other_answer() {
    let d = dict(PIECE + 9);
    let good = talk(&d, v1(&d));
    // A small generator with a fixed start: the same run every time
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let mut ends = [0; 2];
    for _ in 0..3_000 {
        let mut bad = good.clone();
        // Mostly near the front, where the messages are and not the data
        for _ in 0..=random(3) {
            let near = random(4) > 0;
            let at = random(if near { 2_500 } else { bad.len() });
            match random(3) {
                0 => bad[at] = random(256) as u8,
                1 => drop(bad.remove(at)),
                _ => bad.insert(at, random(256) as u8),
            }
        }
        let mut f = start(v1(&d));
        for part in bad.chunks(1 + random(3_000)) {
            match f.receive(part) {
                Ok(Step::Ask(bytes)) => {
                    let pieces = requests(&bytes);
                    assert!(pieces.iter().all(|n| *n < f.count()));
                    assert!(pieces.len() <= WINDOW as usize);
                }
                Ok(Step::Done(v)) => {
                    assert_eq!(v.bytes(), d);
                    ends[0] += 1;
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    ends[1] += 1;
                    break;
                }
            }
        }
    }
    assert!(ends.iter().all(|n| *n > 100), "{ends:?}");
}

#[test]
fn debug_shows_no_content() {
    let d = b"marblewick".to_vec();
    let mut f = asked(v1(&d), d.len());
    assert_eq!(format!("{f:?}"), "Fetch in Pieces, 0 bytes held");
    assert_eq!(format!("{OWN:?}"), "PeerId");
    let step = f.receive(&piece(&d, 0)).unwrap();
    assert_eq!(
        format!("{step:?}"),
        "Done(Verified { bytes: 10 bytes, matched: V1 })"
    );
}

#[test]
fn every_fault_has_its_own_words() {
    use Fault::*;
    let all = [
        NotBitTorrent,
        OtherHash,
        NoExtensions,
        NoMetadata,
        BadSize,
        TooLarge,
        Malformed,
        TooLong,
        TooMuch,
        Rejected,
        WrongPiece,
        WrongHash,
        Over,
    ];
    let words: std::collections::BTreeSet<_> = all.iter().map(Fault::to_string).collect();
    assert_eq!(words.len(), all.len());
}
