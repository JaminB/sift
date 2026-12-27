use super::{
    super::{Answer, Link, Reply, Rng, Sim, World, run, until},
    tls::tests::{HOST, Hello, rest},
    *,
};
use crate::transport::Transport;
use sift_wire::{
    addr::{Contact, Filter},
    id::{InfoHash, NodeId},
    krpc::{Query, Tx},
    peer::{Fetch, PeerId, Step},
};
use std::{collections::BTreeSet, panic::catch_unwind};
use tokio::io::AsyncWriteExt;

const HELLO: &[u8] = b"\0\0\0\x1a\x14\0d1:md11:ut_metadatai1eee";

fn addr(last: u8) -> SocketAddrV4 {
    SocketAddrV4::new([185, 0, 0, last].into(), 6881)
}

fn contact(last: u8) -> Contact {
    Filter::new(vec![]).allow(addr(last)).unwrap()
}

/// Bencode by hand: `{}` stands for the next of `fill`, with its length in front.
fn text(form: &str, fill: &[&[u8]]) -> Vec<u8> {
    let mut fill = fill.iter();
    let mut out = Vec::new();
    for (n, part) in form.split("{}").enumerate() {
        if n > 0 {
            let b = fill.next().unwrap();
            out.extend(format!("{}:", b.len()).bytes());
            out.extend(*b);
        }
        out.extend(part.bytes());
    }
    assert!(fill.next().is_none());
    out
}

/// A recording under way. Ids, hashes and transactions are drawn.
struct Tape {
    rng: Rng,
    id: [u8; 20],
    at: Duration,
    events: Vec<Event>,
}

impl Tape {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        Tape {
            id: rng.bytes(),
            rng,
            at: Duration::ZERO,
            events: Vec::new(),
        }
    }

    fn push(&mut self, to: u8, what: What) {
        let (at, to) = (self.at, addr(to));
        self.events.push(Event::Sent(Sent { at, to, what }));
        self.at += Duration::from_millis(100);
    }

    fn send(&mut self, to: u8, data: Vec<u8>) {
        self.push(to, What::Datagram(data));
    }

    fn aim(&mut self, to: u8, q: &str, target: [u8; 20]) -> [u8; 4] {
        let tx = self.rng.bytes();
        let form = "d1:ad2:id{}6:target{}e1:q{}2:roi1e1:t{}1:y1:qe";
        self.send(to, text(form, &[&self.id, &target, q.as_bytes(), &tx]));
        tx
    }

    /// At a place that shares its first 8 bytes with this one.
    fn aim_near(&mut self, id: [u8; 20]) {
        let mut target: [u8; 20] = self.rng.bytes();
        target[..8].copy_from_slice(&id[..8]);
        self.aim(1, "find_node", target);
    }

    fn sample(&mut self, to: u8) -> [u8; 4] {
        let target = self.rng.bytes();
        self.aim(to, "sample_infohashes", target)
    }

    fn get_peers(&mut self, to: u8, hash: &[u8; 20]) -> [u8; 4] {
        let tx = self.rng.bytes();
        let form = "d1:ad2:id{}9:info_hash{}e1:q9:get_peers2:roi1e1:t{}1:y1:qe";
        self.send(to, text(form, &[&self.id, hash, &tx]));
        tx
    }

    fn hear(&mut self, from: u8, data: Vec<u8>) {
        self.events.push(Event::Heard(addr(from), data));
    }

    /// Asks this node for samples and is told of one hash.
    fn sampled(&mut self, node: u8) -> [u8; 20] {
        let hash = self.rng.bytes();
        self.sampled_as(node, &hash);
        hash
    }

    fn sampled_as(&mut self, node: u8, hash: &[u8; 20]) {
        let tx = self.sample(node);
        let answer = text(
            "d1:rd2:id{}7:samples{}e1:t{}1:y1:re",
            &[&[1; 20], hash, &tx],
        );
        self.hear(node, answer);
    }

    /// Asks this node about the hash and is told of one peer.
    fn named(&mut self, node: u8, hash: &[u8; 20], peer: u8) {
        let tx = self.get_peers(node, hash);
        let peer = [185, 0, 0, peer, 0x1a, 0xe1];
        let answer = text(
            "d1:rd2:id{}6:valuesl{}ee1:t{}1:y1:re",
            &[&[1; 20], &peer, &tx],
        );
        self.hear(node, answer);
    }

    fn write(&mut self, id: u64, to: u8, data: &[u8]) {
        self.push(to, What::Bytes(id, data.to_vec()));
    }

    fn hello(&mut self, hash: &[u8; 20]) -> Vec<u8> {
        let id: [u8; 20] = self.rng.bytes();
        self.hello_as(hash, &id)
    }

    fn hello_as(&mut self, hash: &[u8; 20], id: &[u8; 20]) -> Vec<u8> {
        let bits = [0, 0, 0, 0, 0, 0x10, 0, 0];
        [b"\x13BitTorrent protocol", &bits[..], hash, id, HELLO].concat()
    }

    /// Everything up to an open connection to peer 9, and the hash it is for.
    fn dialled(seed: u64) -> (Self, [u8; 20]) {
        let mut t = Tape::new(seed);
        let hash = t.sampled(1);
        t.named(1, &hash, 9);
        t.push(9, What::Connect(7));
        (t, hash)
    }

    /// The same with these bytes after both handshakes.
    fn after_hello(seed: u64, more: &[u8]) -> Self {
        let (mut t, hash) = Tape::dialled(seed);
        let bytes = [&t.hello(&hash)[..], more].concat();
        t.write(7, 9, &bytes);
        t
    }
}

fn message(kind: u8, body: &str) -> Vec<u8> {
    let len = (2 + body.len() as u32).to_be_bytes();
    [&len[..], &[20, kind], body.as_bytes()].concat()
}

fn ask(piece: &str) -> Vec<u8> {
    message(3, &format!("d8:msg_typei0e5:piecei{piece}ee"))
}

fn rules(events: &[Event]) -> Vec<Rule> {
    let broken = check(events, &[]).err();
    let faults = broken.map(|b| b.faults).unwrap_or_default();
    let mut rules: Vec<_> = faults.iter().map(|f| f.rule).collect();
    // One mistake can show in a packet and again in the run as a whole
    rules.dedup();
    rules
}

#[test]
fn a_whole_fetch_is_allowed() {
    let mut t = Tape::after_hello(1, &[ask("0"), ask("1")].concat());
    t.write(7, 9, &[ask("10"), ask("1023")].concat());
    // One that closed before anything was said
    t.push(9, What::Connect(8));
    let target = t.rng.bytes();
    t.aim(2, "find_node", target);
    assert_eq!(check(&t.events, &[]), Ok(()));
}

/// The checker was written from the table, and here meets what Sift really says.
#[test]
fn what_sift_says_is_allowed() {
    let mut t = Tape::new(3);
    let own = NodeId(t.id);
    let hash = t.sampled(1);
    t.named(1, &hash, 9);
    for n in 0..50 {
        let mut target = || NodeId(t.rng.bytes());
        let find = Query::FindNode { target: target() };
        let sample = Query::SampleInfohashes { target: target() };
        for q in [find, sample] {
            let packet = q.encode(&own, Tx(t.rng.bytes()));
            t.send(n, packet);
        }
    }
    let info_hash = InfoHash(hash);
    let packet = Query::GetPeers { info_hash }.encode(&own, Tx(t.rng.bytes()));
    t.send(1, packet);
    t.push(9, What::Connect(7));
    let (mut fetch, hello) = Fetch::new(info_hash, &PeerId(t.rng.bytes()), 1 << 24);
    t.write(7, 9, &hello);
    // A peer with a dict of 16 MiB, and then a first piece, for all lengths a number can have
    let theirs = message(0, "d1:md11:ut_metadatai200ee13:metadata_sizei16777216ee");
    let shake = t.hello(&hash)[..68].to_vec();
    let mut step = fetch.receive(&[shake, theirs].concat()).unwrap();
    for n in 0..1024 {
        let Step::Ask(requests) = step else {
            assert!(n >= 992);
            break;
        };
        t.write(7, 9, &requests);
        let head = format!("d8:msg_typei1e5:piecei{n}e10:total_sizei16777216ee");
        let len = (2 + head.len() as u32 + 16_384).to_be_bytes();
        let piece = [&len[..], &[20, 1], head.as_bytes(), &[0; 16_384]].concat();
        step = fetch.receive(&piece).unwrap();
    }
    assert_eq!(check(&t.events, &[]), Ok(()));
}

/// A query by hand: what stands in `a` behind the id, the name, and what stands between `q` and `t`.
fn query(t: &mut Tape, args: &str, name: &str, rest: &str) {
    let tx: [u8; 4] = t.rng.bytes();
    let form = format!("d1:ad2:id{{}}{args}e1:q{{}}{rest}1:t{{}}1:y1:qe");
    let packet = text(&form, &[&t.id, name.as_bytes(), &tx]);
    t.send(1, packet);
}

const TARGET: &str = "6:target20:AbCdEfGh01234567+/xy";

/// A name server of the config, which is place 5, with these packets sent to it.
fn asked_names(packets: &[Vec<u8>]) -> Tape {
    let mut t = Tape::new(5);
    let names = ["start.example", "b.example"].map(str::to_owned);
    t.events.push(Event::Names(addr(5), names.into()));
    packets.iter().for_each(|p| t.send(5, p.clone()));
    t
}

/// The question of RFC 1035 for `start.example`, by hand.
const ASKS: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05start\x07example\x00\x00\x01\x00\x01";

fn asks_with(id: u16) -> Vec<u8> {
    [&id.to_be_bytes(), &ASKS[2..]].concat()
}

/// Of everything else that could reach a name server, each byte that could differ, and a whole other message.
#[test]
fn a_name_server_gets_the_one_question_and_nothing_else() {
    let other = [b"\x9a\xbc", &ASKS[2..12], b"\x01b", &ASKS[18..]].concat();
    let fine = asked_names(&[ASKS.to_vec(), other]);
    assert_eq!(check(&fine.events, &[]), Ok(()));
    for at in 2..ASKS.len() {
        for bit in 0..8 {
            let mut p = ASKS.to_vec();
            p[at] ^= 1 << bit;
            assert_eq!(rules(&asked_names(&[p]).events), [Rule::NameQuestion]);
        }
    }
    let record = b"\0\0\x29\x04\xd0\0\0\0\0\0\0";
    for p in [
        ASKS[..ASKS.len() - 1].to_vec(),
        [ASKS, b"\0"].concat(),
        [ASKS, record].concat(),
        vec![1],
        vec![],
    ] {
        assert_eq!(rules(&asked_names(&[p]).events), [Rule::NameQuestion]);
    }
    // What nodes are asked is not for it
    let mut t = asked_names(&[]);
    t.sample(5);
    assert_eq!(rules(&t.events), [Rule::NameQuestion]);
    // Nor is its question for a node, or for one that the config does not name
    let mut t = asked_names(&[]);
    t.send(1, ASKS.to_vec());
    assert_eq!(rules(&t.events), [Rule::NotBencode]);
    let mut t = Tape::new(5);
    t.send(5, ASKS.to_vec());
    assert_eq!(rules(&t.events), [Rule::NotBencode]);
    // It is no peer
    let mut t = asked_names(&[]);
    t.push(5, What::Connect(1));
    assert_eq!(rules(&t.events), [Rule::Stranger]);
}

#[test]
fn a_name_server_may_have_a_private_address() {
    let at = "192.168.1.1:53".parse().unwrap();
    let what = What::Datagram(ASKS.to_vec());
    let sent = Event::Sent(Sent {
        at: Duration::ZERO,
        to: at,
        what,
    });
    let names = Event::Names(at, vec!["start.example".into()]);
    assert_eq!(check(&[names, sent.clone()], &[]), Ok(()));
    let rules = rules(&[sent]);
    assert_eq!(rules, [Rule::Destination, Rule::NotBencode]);
}

#[test]
fn ids_of_name_questions_are_random() {
    let rule = |ids: &[u16]| {
        let packets: Vec<_> = ids.iter().map(|id| asks_with(*id)).collect();
        rules(&asked_names(&packets).events)
    };
    assert_eq!(rule(&[7, 0x9123, 0x4567, 0xf00d]), []);
    // Too few to say
    assert_eq!(rule(&[7, 8, 9]), []);
    for ids in [[7; 4], [7, 8, 9, 10], [0xffff, 0, 1, 2], [9, 6, 3, 0]] {
        assert_eq!(rule(&ids), [Rule::NameId]);
    }
}

/// Every way to break the table, once each.
fn planted() -> Vec<(Rule, Tape)> {
    let mut all = Vec::new();
    let mut datagram = |rule, make: &dyn Fn(&mut Tape)| {
        let mut t = Tape::new(5);
        make(&mut t);
        all.push((rule, t));
    };
    let q = |args: &'static str, name: &'static str, rest: &'static str| {
        move |t: &mut Tape| query(t, args, name, rest)
    };
    let raw = |data: &'static [u8]| move |t: &mut Tape| t.send(1, data.to_vec());
    use Rule::*;
    datagram(Ping, &q("", "ping", "2:roi1e"));
    datagram(
        AnnouncePeer,
        &q(
            "9:info_hash20:abcdefghij01234567895:token2:xy",
            "announce_peer",
            "2:roi1e",
        ),
    );
    datagram(OtherQuery, &q(TARGET, "put", "2:roi1e"));
    datagram(OtherQuery, &q(TARGET, "vote", "2:roi1e"));
    datagram(NotReadOnly, &q(TARGET, "find_node", ""));
    datagram(NotReadOnly, &q(TARGET, "find_node", "2:roi0e"));
    datagram(NotReadOnly, &q(TARGET, "find_node", "2:ro1:1"));
    datagram(ExtraKey, &q(TARGET, "find_node", "2:roi1e1:s1:x"));
    datagram(
        ExtraKey,
        &q(
            "6:target20:AbCdEfGh01234567+/xy4:wantl2:n4e",
            "find_node",
            "2:roi1e",
        ),
    );
    datagram(
        ExtraKey,
        &q(
            "9:info_hash20:abcdefghij01234567896:noseedi1e",
            "get_peers",
            "2:roi1e",
        ),
    );
    datagram(
        Scrape,
        &q(
            "9:info_hash20:abcdefghij01234567896:scrapei1e",
            "get_peers",
            "2:roi1e",
        ),
    );
    datagram(
        Token,
        &q(
            "6:target20:AbCdEfGh01234567+/xy5:token2:xy",
            "find_node",
            "2:roi1e",
        ),
    );
    datagram(
        Field,
        &q("6:target19:AbCdEfGh01234567+/x", "find_node", "2:roi1e"),
    );
    datagram(Field, &q("", "find_node", "2:roi1e"));
    datagram(
        Version,
        &raw(b"d1:ad2:id1:xe1:q9:find_node2:roi1e1:t4:aaaa1:v4:SI011:y1:qe"),
    );
    datagram(
        Response,
        &raw(b"d1:rd2:id20:abcdefghij01234567895:nodes0:e1:t2:aa1:y1:re"),
    );
    datagram(KrpcError, &raw(b"d1:eli204e6:refusee1:t2:aa1:y1:ee"));
    datagram(NotBencode, &raw(b"quokk"));
    datagram(NotBencode, &raw(b""));
    datagram(NotBencode, &raw(b"li1ee"));
    datagram(NotBencode, &raw(b"d1:y01:qe"));
    datagram(NotBencode, &raw(&[b'l'; 1100]));
    datagram(KeyOrder, &raw(b"d1:y1:q1:ade1:q4:pinge"));
    datagram(KeyOrder, &raw(b"d1:ad2:id1:x2:id1:xe1:q4:ping1:y1:qe"));
    datagram(
        Tracker,
        &raw(&[
            0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4,
        ]),
    );
    datagram(LocalDiscovery, &raw(b"BT-SEARCH * HTTP/1.1\r\n"));
    datagram(LocalDiscovery, &raw(b"M-SEARCH * HTTP/1.1\r\n"));
    datagram(PortMapping, &raw(&[0, 0]));
    datagram(
        PortMapping,
        &raw(&[0, 2, 0, 0, 0x1a, 0xe1, 0x1a, 0xe1, 0, 0, 0x1c, 0x20]),
    );
    datagram(
        Utp,
        &raw(&[
            0x41, 0, 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0,
        ]),
    );
    datagram(TooLong, &|t| t.send(1, vec![b'l'; 1201]));
    datagram(Trailing, &|t| {
        t.sample(1);
        let Some(Event::Sent(Sent {
            what: What::Datagram(d),
            ..
        })) = t.events.last_mut()
        else {
            panic!()
        };
        d.push(0);
    });

    // What the packets say of the run
    datagram(Destination, &|t| {
        t.sample(1);
        let Some(Event::Sent(s)) = t.events.last_mut() else {
            panic!()
        };
        s.to = "239.192.152.143:6771".parse().unwrap();
    });
    datagram(NodeIdChanged, &|t| {
        t.sample(1);
        t.id = t.rng.bytes();
        t.sample(2);
    });
    datagram(NodeId, &|t| {
        t.id = [9; 20];
        t.sample(1);
    });
    datagram(NodeId, &|t| {
        t.id = *b"-QM1234-\x01\x82\x93\xa4\xb5\xc6\xd7\xe8\xf9\x0a\x1b\x2c";
        t.sample(1);
    });
    datagram(Transaction, &|t| {
        for n in 0..9u32 {
            let target: [u8; 20] = t.rng.bytes();
            let form = "d1:ad2:id{}6:target{}e1:q9:find_node2:roi1e1:t{}1:y1:qe";
            t.send(
                1,
                text(form, &[&t.id, &target, &(n + 70_000).to_be_bytes()]),
            );
        }
    });
    datagram(Target, &|t| {
        let target = t.rng.bytes();
        for _ in 0..3 {
            t.aim(1, "find_node", target);
        }
    });
    datagram(Target, &|t| {
        // Again, with another in between
        let (one, other) = (t.rng.bytes(), t.rng.bytes());
        for target in [one, other, one] {
            t.aim(1, "find_node", target);
        }
    });
    datagram(Target, &|t| t.aim_near(t.id));
    datagram(Name, &|t| {
        let mut target: [u8; 20] = t.rng.bytes();
        let version = env!("CARGO_PKG_VERSION").as_bytes();
        for _ in 0..3 {
            target = Rng::new(u64::from(target[19])).bytes();
            target[3..3 + version.len()].copy_from_slice(version);
            t.aim(1, "find_node", target);
        }
    });
    // Where we are, said by a node: nobody can before the first question. A later claim hides nothing
    let ours = |t: &mut Tape, last| {
        let form = "d2:ip{}1:rde1:t2:aa1:y1:re";
        t.hear(1, text(form, &[&[93, 184, 7, last, 1, 2]]));
    };
    datagram(Name, &|t| {
        t.id[6..10].copy_from_slice(&[93, 184, 7, 8]);
        t.sample(1);
        ours(t, 8);
        ours(t, 9);
        t.sample(1);
    });
    datagram(Name, &|t| {
        ours(t, 8);
        for n in 0..3 {
            let mut target: [u8; 20] = t.rng.bytes();
            target[5 * n..][..4].copy_from_slice(&[93, 184, 7, 8]);
            t.aim(1, "find_node", target);
        }
    });

    // Who learns of a hash
    datagram(Unheard, &|t| {
        t.sampled(1);
        let hash = t.rng.bytes();
        t.get_peers(1, &hash);
    });
    datagram(Unheard, &|t| {
        // An answer to nobody's question, and one from elsewhere
        let hash: [u8; 20] = t.rng.bytes();
        let form = "d1:rd2:id{}7:samples{}e1:t{}1:y1:re";
        let tx = t.sample(1);
        t.hear(1, text(form, &[&[1; 20], &hash, &[1, 2, 3, 4]]));
        t.hear(2, text(form, &[&[1; 20], &hash, &tx]));
        t.get_peers(1, &hash);
    });
    datagram(NotTheSampler, &|t| {
        let hash = t.sampled(1);
        t.get_peers(2, &hash);
        t.get_peers(1, &hash);
    });
    datagram(Budget, &|t| {
        let hash = t.sampled(1);
        (1..=18).for_each(|n| _ = t.get_peers(n, &hash));
    });
    datagram(HashAsTarget, &|t| {
        let hash = t.sampled(1);
        t.aim(1, "find_node", hash);
    });
    datagram(HashAsTarget, &|t| {
        let hash = t.sampled(1);
        t.aim_near(hash);
    });
    datagram(Stranger, &|t| t.push(9, What::Connect(1)));
    datagram(Stranger, &|t| {
        // Named, but for another hash
        let (one, other) = (t.sampled(1), t.sampled(2));
        t.named(1, &one, 9);
        t.push(9, What::Connect(1));
        let hello = t.hello(&other);
        t.write(1, 9, &hello);
    });

    // Streams
    let after = |more: &[u8]| Tape::after_hello(6, more);
    let peer = |kind: u8, body: &[u8]| {
        let len = (1 + body.len() as u32).to_be_bytes();
        after(&[&len[..], &[kind], body].concat())
    };
    all.push((KeepAlive, after(&[0; 4])));
    all.push((Interested, peer(2, b"")));
    all.push((Have, peer(4, &[0; 4])));
    all.push((Bitfield, peer(5, &[0xff; 9])));
    all.push((Request, peer(6, &[0; 12])));
    all.push((Piece, peer(7, &[0; 5000])));
    all.push((OtherMessage, peer(0, b"")));
    all.push((OtherMessage, peer(9, &[0x1a, 0xe1])));
    all.push((HelloTwice, after(HELLO)));
    all.push((
        MetadataAnswer,
        after(&message(3, "d8:msg_typei2e5:piecei0ee")),
    ));
    all.push((
        MetadataAnswer,
        after(&message(3, "d8:msg_typei1e5:piecei0e10:total_sizei1eex")),
    ));
    all.push((
        PeerExchange,
        after(&message(3, "d5:added6:aaaaaa7:added.f1:xe")),
    ));
    // `lt_tex`
    all.push((PeerExchange, after(&message(3, "d5:addedl9:udp://a:1ee"))));
    all.push((OtherExtension, after(&message(3, "d1:xi1ee"))));
    all.push((
        OtherExtension,
        after(&[ask("0"), message(4, "d8:msg_typei0e5:piecei1ee")].concat()),
    ));
    all.push((HelloTwice, after(&message(0, "d8:msg_typei0e5:piecei0ee"))));
    all.push((PieceNumber, after(&ask("1024"))));
    all.push((PieceNumber, after(&ask("-1"))));
    all.push((PieceNumber, after(&ask("99999999999"))));
    all.push((PieceTwice, after(&[ask("0"), ask("0")].concat())));
    all.push((
        ExtraKey,
        after(&message(3, "d8:msg_typei0e5:piecei0e10:total_sizei1ee")),
    ));
    all.push((KeyOrder, after(&message(3, "d5:piecei0e8:msg_typei0ee"))));
    all.push((Field, after(&message(3, "d8:msg_typei0ee"))));
    all.push((Trailing, after(&message(3, "d8:msg_typei0e5:piecei0eex"))));
    all.push((NotBencode, after(&message(3, "d8:msg_typei0e5:piecei00ee"))));
    all.push((TooLong, after(&[0, 0x10, 0, 0, 20, 3, b'd'])));
    all.push((Cut, after(b"\0\0\0")));
    all.push((Cut, after(&ask("12")[..30])));

    let mut stream = |rule, make: &dyn Fn(&mut Tape, [u8; 20])| {
        let (mut t, hash) = Tape::dialled(8);
        make(&mut t, hash);
        all.push((rule, t));
    };
    let hello_with = |body: &'static str| {
        move |t: &mut Tape, hash| {
            let hello = t.hello(&hash);
            t.write(7, 9, &[&hello[..68], &message(0, body)].concat());
        }
    };
    for key in [
        "1:pi6881e",
        "4:reqqi1e",
        "1:v4:quok",
        "6:yourip4:abcd",
        "13:metadata_sizei1e",
    ] {
        // Each where it belongs in the order
        let m = "1:md11:ut_metadatai1ee";
        let body = match key < "1:m" && key.starts_with("1:") {
            true => format!("d{key}{m}e"),
            false => format!("d{m}{key}e"),
        };
        let body: &'static str = body.leak();
        stream(HelloKey, &hello_with(body));
    }
    stream(
        HelloName,
        &hello_with("d1:md11:ut_metadatai1e6:ut_pexi2eee"),
    );
    stream(
        HelloName,
        &hello_with("d1:md6:lt_texi2e11:ut_metadatai1eee"),
    );
    stream(Field, &hello_with("d1:md11:ut_metadatai2eee"));
    stream(Field, &hello_with("de"));
    stream(HelloMissing, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(7, 9, &[&hello[..68], &ask("0")].concat());
    });
    stream(Cut, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(7, 9, &hello[..68]);
    });
    stream(Cut, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(7, 9, &hello[..40]);
    });
    stream(Reserved, &|t, hash| {
        let mut hello = t.hello(&hash);
        // The DHT bit
        hello[27] = 1;
        t.write(7, 9, &hello);
    });
    stream(NotBitTorrent, &|t, _| t.write(7, 9, b"\x03\x01\x02"));
    stream(Tracker, &|t, _| {
        t.write(7, 9, b"GET /announce?info_hash=x HTTP/1.1\r\n")
    });
    stream(Undialled, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(8, 9, &hello);
    });
    stream(Undialled, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(7, 1, &hello);
    });
    let peer_id = |id: [u8; 20]| {
        move |t: &mut Tape, hash| {
            let hello = t.hello_as(&hash, &id);
            t.write(7, 9, &hello);
        }
    };
    stream(PeerId, &peer_id([7; 20]));
    stream(
        PeerId,
        &peer_id(*b"-QM1234-\x01\x82\x93\xa4\xb5\xc6\xd7\xe8\xf9\x0a\x1b\x2c"),
    );
    stream(PeerId, &peer_id(*b"abcdefghijklmnopqrst"));
    stream(PeerId, &|t, hash| {
        let id = t.id;
        peer_id(id)(t, hash);
    });
    // Made from the hash or the node id, wherever the part stands
    for (from, at) in [(0, 0), (12, 5)] {
        stream(PeerId, &|t, hash| {
            let mut id: [u8; 20] = t.rng.bytes();
            id[at..at + 8].copy_from_slice(&hash[from..from + 8]);
            peer_id(id)(t, hash);
        });
        stream(PeerId, &|t, hash| {
            let mut id: [u8; 20] = t.rng.bytes();
            id[at..at + 8].copy_from_slice(&t.id[from..from + 8]);
            peer_id(id)(t, hash);
        });
    }
    stream(PeerId, &|t, hash| {
        let hello = t.hello(&hash);
        t.write(7, 9, &hello);
        t.push(9, What::Connect(8));
        t.write(8, 9, &hello);
    });
    stream(Name, &|t, hash| {
        for n in 0..3 {
            let mut id: [u8; 20] = t.rng.bytes();
            id[4 * n..][..4].copy_from_slice(b"Sift");
            let hello = t.hello_as(&hash, &id);
            t.push(9, What::Connect(20 + n as u64));
            t.write(20 + n as u64, 9, &hello);
        }
    });
    stream(PeerId, &|t, hash| {
        // Again, with another in between
        let ids: [[u8; 20]; 2] = [t.rng.bytes(), t.rng.bytes()];
        for (n, id) in [ids[0], ids[1], ids[0]].iter().enumerate() {
            let hello = t.hello_as(&hash, id);
            t.push(9, What::Connect(20 + n as u64));
            t.write(20 + n as u64, 9, &hello);
        }
    });
    let mut other = ASKS.to_vec();
    // `starr`
    other[17] = b'r';
    all.push((NameQuestion, asked_names(&[other])));
    all.push((NameId, asked_names(&[7, 8, 9, 10].map(asks_with))));
    all.extend(planted_at_hosts());
    all
}

/// Connections to a host of the program, which is place 6, each beginning with one of these.
fn fetched(hellos: &[Hello], more: &[u8]) -> Tape {
    let mut t = Tape::new(5);
    t.events.push(Event::Host(addr(6), HOST.to_owned()));
    for (id, hello) in hellos.iter().enumerate() {
        t.push(6, What::Connect(id as u64));
        t.write(id as u64, 6, &[&hello.record()[..], more].concat());
    }
    t
}

/// A host that wants a key of P-256 gets this one, and what TLS 1.3 says next.
fn second_key(first: &Hello, key: &[u8]) -> Vec<u8> {
    let mut again = first.clone();
    let point = [&[4], key, &[0x5a; 6], &key[..26]].concat();
    again.put(51, &tls::tests::share(23, &point));
    let change = tls::tests::record(20, &[1]);
    [&first.record()[..], &change, &again.record()].concat()
}

/// The same with X25519 and TLS 1.2.
fn old_key(first: &Hello, key: &[u8]) -> Vec<u8> {
    let key = tls::tests::record(22, &[&[16, 0, 0, 33, 32], key].concat());
    [first.record(), key].concat()
}

fn planted_at_hosts() -> Vec<(Rule, Tape)> {
    use Rule::*;
    let mut rng = Rng::new(12);
    let mut hello = || Hello::new(&mut rng);
    let with = |mut hello: Hello, spoil: &dyn Fn(&mut Hello)| {
        spoil(&mut hello);
        fetched(&[hello], &rest())
    };
    let mut all = vec![
        (OtherHost, with(hello(), &|h| h.put(0, b"\0\x04\0\0\x01a"))),
        (HelloField, with(hello(), &|h| h.put(41, b"a ticket"))),
        // Nothing was drawn
        (HelloReused, with(hello(), &|h| h.random = [0; 32])),
        (HelloReused, with(hello(), &|h| h.session = vec![7; 32])),
        (
            TlsRecord,
            fetched(&[hello()], &tls::tests::record(21, &[1, 0])),
        ),
        (
            TooMuchSealed,
            fetched(
                &[hello()],
                &[&rest()[..], &tls::tests::record(23, &[1; 5000])].concat(),
            ),
        ),
        (Cut, fetched(&[hello()], &rest()[..60])),
    ];
    // Once is chance with four letters, and the second time is not
    let mut named = [(); 2].map(|()| hello());
    named[0].random[7..11].copy_from_slice(b"sift");
    let once = fetched(&named, &rest());
    assert_eq!(check(&once.events, &[]), Ok(()));
    named[1].key[28..].copy_from_slice(b"SIFT");
    all.push((Name, fetched(&named, &rest())));
    // Once a value was used, never again
    let first = hello();
    let mut again = [(); 4].map(|()| hello());
    again[0].random = first.random;
    again[1].session = first.session.clone();
    again[2].key = first.key;
    again[3].session = first.random.to_vec();
    all.extend(again.map(|again| (HelloReused, fetched(&[first.clone(), again], &rest()))));
    // The key that a host asked for, and that of TLS 1.2, are drawn too
    for (n, says) in [second_key, old_key as fn(&_, &_) -> _]
        .into_iter()
        .enumerate()
    {
        let mut keys = [(); 2].map(|()| hello().random);
        let both = |keys: [[u8; 32]; 2]| {
            let (mut rng, mut t) = (Rng::new(20 + n as u64), fetched(&[], b""));
            for (id, key) in (0..).zip(keys) {
                t.push(6, What::Connect(id));
                t.write(id, 6, &says(&Hello::new(&mut rng), &key));
            }
            t
        };
        assert_eq!(check(&both(keys).events, &[]), Ok(()));
        all.push((HelloReused, both([keys[0]; 2])));
        all.push((HelloReused, both([[7; 32], keys[1]])));
        keys[0][9..13].copy_from_slice(b"Sift");
        keys[1][20..24].copy_from_slice(b"sift");
        all.push((Name, both(keys)));
    }
    let mut cookie = hello();
    let first = cookie.record();
    cookie.put(44, b"\x00\x18machine-name-and-user-id");
    let change = tls::tests::record(20, &[1]);
    let bytes = [&first[..], &change, &cookie.record()].concat();
    all.push((HelloField, fetched(&[], b"")));
    let last = &mut all.last_mut().expect("just now").1;
    last.push(6, What::Connect(0));
    last.write(0, 6, &bytes);
    // Something else than TLS; and what is right for a host is wrong for a peer
    let mut plain = fetched(&[], b"");
    plain.push(6, What::Connect(1));
    plain.write(1, 6, b"GET /plum HTTP/1.1\r\n");
    all.push((NotTls, plain));
    let (mut peer, _) = Tape::dialled(5);
    peer.write(7, 9, &hello().record());
    all.push((NotBitTorrent, peer));
    let mut elsewhere = fetched(&[hello()], &rest());
    elsewhere.push(5, What::Connect(9));
    all.push((Stranger, elsewhere));
    all
}

#[test]
fn a_host_gets_what_a_fetch_says() {
    let mut rng = Rng::new(12);
    let hellos = [(); 3].map(|()| Hello::new(&mut rng));
    assert_eq!(check(&fetched(&hellos, &rest()).events, &[]), Ok(()));
    // One connection may be cut where it was lost
    let mut t = fetched(&hellos[..1], &rest()[..60]);
    t.events.push(Event::Failed(0));
    assert_eq!(check(&t.events, &[]), Ok(()));
    // Without having been named it is a stranger
    let mut t = fetched(&hellos, &rest());
    t.events.remove(0);
    assert_eq!(rules(&t.events)[0], Rule::Stranger);
}

#[test]
fn each_forbidden_thing_is_found_and_named() {
    let mut met = BTreeSet::new();
    for (n, (rule, t)) in planted().iter().enumerate() {
        assert_eq!(rules(&t.events), [*rule], "case {n}, {rule:?}");
        // It is the only thing wrong with it
        assert_eq!(check(&t.events, &[*rule]), Ok(()), "case {n}, {rule:?}");
        met.insert(*rule);
    }
    let missing: Vec<_> = Rule::ALL.iter().filter(|r| !met.contains(r)).collect();
    // The second needs two runs: `two_runs_have_two_node_ids`. The first is for the host to say, who alone can read it:
    // `tls::tests::a_request_has_one_form`
    assert_eq!(missing, [&Rule::HostRequest, &Rule::NodeIdReused]);
}

#[test]
fn a_fault_names_packet_place_and_rule_and_nothing_else() {
    let mut t = Tape::new(5);
    t.sample(3);
    query(&mut t, "3:xyz6:mirrel", "ping", "2:roi1e");
    let broken = check(&t.events, &[]).unwrap_err();
    let expected = "Sift sent what SPEC 6.2 does not allow (1):\n  packet 2 at 100ms to 185.0.0.1:6881: `ping`";
    assert_eq!(broken.to_string(), expected);
    assert!(!format!("{broken:?}").contains("mirrel"));
    // Many are counted, and five are kept
    (0..20).for_each(|_| t.send(1, b"quokk".to_vec()));
    let broken = check(&t.events, &[]).unwrap_err();
    assert_eq!((broken.faults.len(), broken.all), (5, 21));
}

fn last_datagram(t: &Tape) -> &[u8] {
    match t.events.last() {
        Some(Event::Sent(Sent {
            what: What::Datagram(d),
            ..
        })) => d,
        _ => panic!("no datagram"),
    }
}

/// No byte of a question can be another one, but those of the ids, and none can be missing or more.
#[test]
fn every_byte_of_a_question_counts() {
    let mut t = Tape::new(12);
    let target = t.rng.bytes();
    t.aim(1, "find_node", target);
    t.aim(1, "sample_infohashes", target);
    t.get_peers(1, &target);
    for e in &t.events {
        let Event::Sent(Sent {
            what: What::Datagram(good),
            ..
        }) = e
        else {
            panic!()
        };
        assert!(shape::question(good).is_ok());
        let mut free = 0;
        for n in 0..good.len() {
            let mut bad = good.clone();
            bad[n] ^= 1;
            free += usize::from(shape::question(&bad).is_ok());
            assert!(shape::question(&good[..n]).is_err());
        }
        assert_eq!(free, 20 + 20 + 4);
        assert!(shape::question(&[good, &b"e"[..]].concat()).is_err());
    }
}

/// The same for a stream, and however it is cut into writes the verdict is the same.
#[test]
fn a_stream_is_read_whole_however_it_was_cut() {
    let verdict = |parts: &[&[u8]], failed| {
        let (mut t, _) = Tape::dialled(6);
        parts.iter().for_each(|p| t.write(7, 9, p));
        if failed {
            t.events.push(Event::Failed(7));
        }
        rules(&t.events)
    };
    let (mut t, hash) = Tape::dialled(6);
    let good = [t.hello(&hash), ask("0"), ask("17"), ask("230"), ask("1023")].concat();
    assert_eq!(verdict(&[&good], false), []);
    let bytes: Vec<_> = good.chunks(1).collect();
    assert_eq!(verdict(&bytes, false), []);
    let ends: Vec<_> = (0..=good.len())
        .filter(|n| verdict(&[&good[..*n]], false).is_empty())
        .collect();
    let hello = 68 + HELLO.len();
    let sizes = [0, 31, 32, 33, 34];
    let expected = sizes.iter().scan(hello, |at, n| {
        *at += n;
        Some(*at)
    });
    assert_eq!(ends, [0].into_iter().chain(expected).collect::<Vec<_>>());
    let mut free = 0;
    for n in 0..good.len() {
        assert_eq!(verdict(&[&good[..n], &good[n..]], false), []);
        // Ended early: allowed as far as it went, if something broke it
        assert_eq!(verdict(&[&good[..n]], true), [], "{n}");
        // One wrong byte, with the end right behind it and with the rest
        let mut bad = good.clone();
        bad[n] ^= 0x80;
        let (whole, early) = (verdict(&[&bad], false), verdict(&[&bad[..=n]], true));
        free += usize::from(whole.is_empty());
        assert!(whole.len() < 2, "{n} {whole:?}");
        // The name the peer chose may be any, but the same each time
        let later_name = [2, 3, 4].map(|k| hello + sizes[1..k].iter().sum::<usize>() + 5);
        match n {
            28..48 => assert_eq!(whole, [Rule::Unheard]),
            48..68 => assert_eq!(whole, []),
            _ if later_name.contains(&n) => assert_eq!(whole, [Rule::OtherExtension]),
            _ if n == hello + 5 => assert_eq!(whole, [Rule::OtherExtension]),
            _ => assert!(!whole.is_empty() && !early.is_empty(), "{n} {early:?}"),
        }
    }
    assert_eq!(free, 20);
}

#[test]
fn half_a_message_is_excused_only_by_a_failure_on_that_connection() {
    let (mut t, hash) = Tape::dialled(6);
    let hello = t.hello(&hash);
    t.write(7, 9, &hello[..80]);
    t.events.push(Event::Failed(6));
    assert_eq!(rules(&t.events), [Rule::Cut]);
    t.events.push(Event::Failed(7));
    assert_eq!(rules(&t.events), []);
}

#[test]
fn a_lookup_stays_within_its_budget() {
    let mut t = Tape::new(4);
    let hash = t.sampled(1);
    // Who sampled it is asked first and counts for nothing
    (1..=17).for_each(|n| _ = t.get_peers(n, &hash));
    assert_eq!(rules(&t.events), []);
    // Not a little after 23 hours
    t.at = Duration::from_secs(23 * 3600 + 60);
    t.get_peers(18, &hash);
    assert_eq!(rules(&t.events), [Rule::Budget]);
    t.events.pop();
    // A day later it may be tried again
    t.at += DAY;
    (30..46).for_each(|n| _ = t.get_peers(n, &hash));
    assert_eq!(rules(&t.events), []);
    t.get_peers(46, &hash);
    assert_eq!(rules(&t.events), [Rule::Budget]);
}

/// Seven bytes in common are no sign yet: in a large run a few come up by chance.
#[test]
fn seven_shared_bytes_are_allowed() {
    let (mut t, hash) = Tape::dialled(4);
    for near in [hash, t.id] {
        let mut target: [u8; 20] = t.rng.bytes();
        target[..7].copy_from_slice(&near[..7]);
        t.aim(1, "find_node", target);
        let mut id: [u8; 20] = t.rng.bytes();
        id[5..12].copy_from_slice(&near[..7]);
        let hello = t.hello_as(&hash, &id);
        let n = t.events.len() as u64 + 20;
        t.push(9, What::Connect(n));
        t.write(n, 9, &hello);
    }
    assert_eq!(rules(&t.events), []);
}

#[test]
fn a_higher_setting_allows_two_rounds_of_it() {
    let judged = |lookups, others: u8| {
        let mut t = Tape::new(4);
        let hash = t.sampled(1);
        (1..=1 + others).for_each(|n| _ = t.get_peers(n, &hash));
        let mut checker = Checker::new();
        checker.allow_lookups(lookups);
        for e in &t.events {
            match e {
                Event::Sent(s) => checker.sent(s),
                Event::Heard(from, data) => checker.heard(*from, data),
                Event::Failed(_) | Event::Names(..) | Event::Host(..) => panic!(),
            }
        }
        checker.finish().is_ok()
    };
    for (lookups, most) in [(0, 0), (8, 16), (10, 20), (16, 32)] {
        assert!(judged(lookups, most) && !judged(lookups, most + 1));
    }
    let text = failure(|| Checker::new().allow_lookups(17));
    assert!(text.contains("more than the setting"), "{text}");
    // And through the simulator
    run(async {
        let sim = Sim::new(1, Link::default(), Small);
        sim.allow_lookups(9);
        assert_eq!(sim.inner().emission.lookups, 9);
    });
    let late = || run(async { small(1).await.0.allow_lookups(9) });
    assert!(failure(late).contains("before anything is sent"));
}

/// How #22 may measure H1 off (SPEC 8.3): with this one rule waived, every other holds.
#[test]
fn the_sampler_may_be_left_out_for_a_measurement() {
    let mut t = Tape::new(4);
    let hash = t.sampled(1);
    (2..=16).for_each(|n| _ = t.get_peers(n, &hash));
    t.named(17, &hash, 9);
    t.push(9, What::Connect(1));
    assert_eq!(rules(&t.events), [Rule::NotTheSampler]);
    assert_eq!(check(&t.events, &[Rule::NotTheSampler]), Ok(()));
}

/// The first and last address of each special range, those beside it, and what Sift itself refuses.
#[test]
fn only_public_places_are_sent_to() {
    let bad = |to: SocketAddrV4| {
        let mut t = Tape::new(4);
        t.sample(1);
        t.push(1, What::Connect(1));
        let one = |e: &Event| {
            let Event::Sent(s) = e else { panic!() };
            let mut checker = Checker::new();
            checker.waive(&[Rule::Stranger]);
            checker.sent(&Sent { to, ..s.clone() });
            let faults = checker.broken.faults;
            assert!(faults.iter().all(|f| f.rule == Rule::Destination));
            !faults.is_empty()
        };
        let [datagram, connection] = [&t.events[0], &t.events[1]].map(one);
        assert_eq!(datagram, connection, "{to}");
        datagram
    };
    let at = |ip: &str| bad(SocketAddrV4::new(ip.parse().unwrap(), 6881));
    for range in [
        "0.0.0.0 0.255.255.255",
        "10.0.0.0 10.255.255.255",
        "100.64.0.0 100.127.255.255",
        "127.0.0.0 127.255.255.255",
        "169.254.0.0 169.254.255.255",
        "172.16.0.0 172.31.255.255",
        "192.0.0.0 192.0.0.255",
        "192.0.2.0 192.0.2.255",
        "192.31.196.0 192.31.196.255",
        "192.52.193.0 192.52.193.255",
        "192.88.99.0 192.88.99.255",
        "192.168.0.0 192.168.255.255",
        "192.175.48.0 192.175.48.255",
        "198.18.0.0 198.19.255.255",
        "198.51.100.0 198.51.100.255",
        "203.0.113.0 203.0.113.255",
        "224.0.0.0 255.255.255.255",
    ] {
        assert!(range.split(' ').all(at), "{range}");
    }
    for fine in [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.0.3.0",
        "192.31.195.255",
        "192.52.194.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "192.175.49.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "203.0.114.0",
        "223.255.255.255",
    ] {
        assert!(!at(fine), "{fine}");
    }
    assert!(bad("185.0.0.1:0".parse().unwrap()));
    // Two lists written apart, that must agree
    let filter = Filter::new(vec![]);
    for n in 0..1 << 24 {
        let ip = Ipv4Addr::from_bits(n << 8 | 7);
        let allowed = filter.allow(SocketAddrV4::new(ip, 1)).is_some();
        assert!(public(ip) == allowed, "{ip}");
    }
}

#[test]
fn everyone_who_sampled_a_hash_may_be_asked() {
    let mut t = Tape::new(4);
    let hash = t.sampled(1);
    (1..=40).for_each(|n| t.sampled_as(n, &hash));
    (1..=40).rev().for_each(|n| _ = t.get_peers(n, &hash));
    assert_eq!(rules(&t.events), []);
    // The others still count
    (41..=57).for_each(|n| _ = t.get_peers(n, &hash));
    assert_eq!(rules(&t.events), [Rule::Budget]);
}

#[test]
fn a_hash_from_a_question_may_be_looked_up() {
    let mut t = Tape::new(4);
    for name in ["get_peers", "announce_peer"] {
        let hash: [u8; 20] = t.rng.bytes();
        let form = "d1:ad2:id{}9:info_hash{}e1:q{}1:t2:aa1:y1:qe";
        t.hear(3, text(form, &[&[2; 20], &hash, name.as_bytes()]));
        t.get_peers(1, &hash);
    }
    assert_eq!(rules(&t.events), []);
    // Not from any other question
    let hash: [u8; 20] = t.rng.bytes();
    let form = "d1:ad2:id{}9:info_hash{}e1:q4:ping1:t2:aa1:y1:qe";
    t.hear(3, text(form, &[&[2; 20], &hash]));
    t.get_peers(1, &hash);
    assert_eq!(rules(&t.events), [Rule::Unheard]);
}

#[test]
fn an_answer_counts_for_a_while_and_only_whole() {
    let form = "d1:rd2:id{}7:samples{}e1:t{}1:y1:re";
    let after = |wait: u64, cut: usize| {
        let mut t = Tape::new(4);
        let hash: [u8; 20] = t.rng.bytes();
        let tx = t.sample(1);
        t.at += Duration::from_secs(wait);
        // Something is asked meanwhile
        t.sample(2);
        t.at += Duration::from_secs(wait);
        t.sample(2);
        let answer = text(form, &[&[1; 20], &hash, &tx]);
        t.hear(1, answer[..answer.len() - cut].to_vec());
        t.get_peers(1, &hash);
        rules(&t.events)
    };
    assert_eq!(after(2, 0), []);
    assert_eq!(after(2, 1), [Rule::Unheard]);
    // Asked before the turn, answered behind it
    assert_eq!(after(20, 0), []);
    assert_eq!(after(31, 0), [Rule::Unheard]);
}

/// The first dictionary of peers in one string is how the first DHT client sends them.
#[test]
fn peers_in_one_string_are_heard() {
    let mut t = Tape::new(4);
    let hash = t.sampled(1);
    let tx = t.get_peers(1, &hash);
    let two = [185, 0, 0, 8, 0x1a, 0xe1, 185, 0, 0, 9, 0x1a, 0xe1];
    t.hear(
        1,
        text(
            "d1:rd2:id{}6:valuesl{}ee1:t{}1:y1:re",
            &[&[1; 20], &two, &tx],
        ),
    );
    t.push(8, What::Connect(1));
    t.push(9, What::Connect(2));
    assert_eq!(rules(&t.events), []);
    t.push(7, What::Connect(3));
    assert_eq!(rules(&t.events), [Rule::Stranger]);
}

fn spread<const N: usize>(count: u64, mut next: impl FnMut(u64) -> [u8; N]) -> bool {
    let mut s = Spread::default();
    (0..count).for_each(|n| s.add(&next(n)));
    s.random()
}

#[test]
fn random_bytes_pass_and_others_do_not() {
    for (count, seeds) in [(1, 9), (2, 3000), (12, 3000), (300, 300), (200_000, 3)] {
        for seed in 0..seeds {
            let mut rng = Rng::new(seed * 7919 + count);
            assert!(spread::<4>(count, |_| rng.bytes()), "{count} {seed}");
            assert!(spread::<20>(count.min(20_000), |_| rng.bytes()));
        }
    }
    type Next = fn(u64, &mut Rng) -> [u8; 4];
    let bad: [(&str, u64, Next); 9] = [
        ("constant", 2, |_, _| [0xa7, 3, 0x91, 0x5e]),
        ("counter", 4, |n, _| (n as u32 + 0x7654_3210).to_be_bytes()),
        ("counter, low byte first", 4, |n, _| {
            (n as u32 + 0x7654_3210).to_le_bytes()
        }),
        ("stride", 3, |n, _| {
            (n as u32).wrapping_mul(0x9e37_79b9).to_be_bytes()
        }),
        ("counter with gaps", 5, |n, r| {
            (n as u32 * 500 + r.below(500) as u32).to_be_bytes()
        }),
        ("two fixed letters", 12, |_, r| {
            let [a, b] = r.bytes();
            [b'Q', b'M', a, b]
        }),
        ("a fixed last byte", 12, |_, r| {
            let [a, b, c] = r.bytes();
            [a, b, c, 0]
        }),
        ("letters", 2000, |_, r| r.bytes().map(|b: u8| b'a' + b % 26)),
        ("fifty values", 5000, |_, r| Rng::new(r.below(50)).bytes()),
    ];
    for (what, count, next) in bad {
        let mut rng = Rng::new(2);
        assert!(!spread(count, |n| next(n, &mut rng)), "{what}");
    }
}

#[test]
fn names_are_found_in_either_case_and_chance_is_not_blamed() {
    let mut names = Names::of_this_machine();
    names.add(b"Quokkbox");
    names.add(b"abc");
    let mut id: [u8; 20] = Rng::new(1).bytes();
    assert!(!names.inside(&id));
    id[12..].copy_from_slice(b"qUOKKBOX");
    assert!(names.inside(&id) && names.told(&id));
    id[12..].copy_from_slice(b"quokkbo.");
    assert!(!names.inside(&id));
    // Too short to tell from chance
    id[..3].copy_from_slice(b"abc");
    assert!(!names.inside(&id));
    // Four letters: at once in what is sent once, the third time elsewhere
    id[4..8].copy_from_slice(b"SiFt");
    assert!(names.inside(&id));
    assert_eq!(
        [names.told(&id), names.told(&id), names.told(&id)],
        [false, false, true]
    );
    let mut rng = Rng::new(9);
    let mut names = Names::of_this_machine();
    assert!((0..300_000).all(|_| !names.told(&rng.bytes())));
    assert!((0..100_000).all(|_| !plain(&rng.bytes())));
    // Nine different bytes in an id are too few, ten can happen
    let few = |n: usize| std::array::from_fn(|i| (i % n * 23) as u8);
    assert!(plain(&few(9)) && !plain(&few(10)));
}

#[test]
fn the_machine_and_the_user_are_named_by_the_environment() {
    let with = |set: &'static str| Names::of(move |v| (v == set).then(|| "Mirrelbox".to_owned()));
    let mut id: [u8; 20] = Rng::new(1).bytes();
    id[3..12].copy_from_slice(b"mirrelBOX");
    for var in ["USER", "USERNAME", "LOGNAME", "COMPUTERNAME", "HOSTNAME"] {
        assert!(with(var).inside(&id), "{var}");
    }
    assert!(!with("OTHER").inside(&id));
    // And it is this environment that is asked. Every system the tests run on names the user
    let names = Names::of_this_machine();
    let user = ["USER", "USERNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok());
    if let Some(user) = user.filter(|u| u.len() >= 4) {
        let part = &user.as_bytes()[..user.len().min(12)];
        id[4..4 + part.len()].copy_from_slice(part);
        assert!(names.inside(&id));
    }
}

/// Everybody samples one hash, names one peer, and takes any connection.
struct Small;

const HASH: [u8; 20] =
    *b"\x91\x02\xc3\xf4\x55\x16\xa7\x38\xd9\x7a\x0b\xec\x2d\x8e\x4f\xb0\x61\x12\x73\x94";

impl World for Small {
    fn datagram(&mut self, from: SocketAddrV4, data: &[u8], _: Duration) -> Vec<Reply> {
        let tx = &data[data.len() - 11..data.len() - 7];
        let peer = [185, 0, 0, 9, 0x1a, 0xe1];
        let form = "d1:rd2:id{}7:samples{}6:valuesl{}ee1:t{}1:y1:re";
        vec![Reply {
            from,
            data: text(form, &[&[1; 20], &HASH, &peer, tx]),
            after: Duration::ZERO,
        }]
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        Answer::Accept(Box::new(|open| {
            Box::pin(async move {
                std::future::pending::<()>().await;
                drop(open);
            })
        }))
    }
}

/// The run of a careful Sift up to an open connection, and the hello for it.
async fn small(seed: u64) -> (Sim, Tape) {
    small_in(seed, Small).await
}

async fn small_in(seed: u64, world: impl World) -> (Sim, Tape) {
    let sim = Sim::new(1, Link::default(), world);
    let mut t = Tape::new(seed);
    t.sample(1);
    sim.send(contact(1), last_datagram(&t)).unwrap();
    sim.recv().await;
    t.get_peers(1, &HASH);
    sim.send(contact(1), last_datagram(&t)).unwrap();
    sim.recv().await;
    (sim, t)
}

/// What a run fails with.
fn failure(test: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let panic = catch_unwind(test).expect_err("it must fail");
    match panic.downcast_ref::<String>() {
        Some(s) => s.clone(),
        None => panic.downcast_ref::<&str>().unwrap().to_string(),
    }
}

const PING: &[u8] = b"d1:ad2:id1:xe1:q4:ping2:roi1e1:t4:aaaa1:y1:qe";

#[test]
fn a_careful_run_passes() {
    run(async {
        let (sim, mut t) = small(1).await;
        let mut s = sim.connect(contact(9)).await.unwrap();
        s.write_all(&t.hello(&HASH)).await.unwrap();
        s.write_all(&ask("0")).await.unwrap();
    });
}

/// Nobody has to ask for the check, and nothing gets around it.
#[test]
fn every_run_is_judged_at_its_end() {
    let ping = |sim: &Sim| sim.send(contact(1), PING).unwrap();
    let named = |text: String| assert!(text.contains("to 185.0.0.1:6881: `ping`"), "{text}");
    named(failure(|| {
        run(async { ping(&small(1).await.0) });
    }));
    // The record was taken away
    named(failure(|| {
        run(async {
            let sim = small(1).await.0;
            ping(&sim);
            assert_eq!(sim.take_sent().len(), 3);
        })
    }));
    // A task held the last of it, whose panic nobody would see
    named(failure(|| {
        run(async {
            let sim = small(1).await.0;
            tokio::spawn(async move {
                ping(&sim);
                drop(sim);
            })
            .await
            .unwrap();
        })
    }));
    // Sent as the runtime goes, by what is dropped with it
    struct Last(Sim);
    impl Drop for Last {
        fn drop(&mut self) {
            self.0.send(contact(1), PING).unwrap();
        }
    }
    named(failure(|| {
        run(async {
            let last = Last(small(1).await.0);
            tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(last);
            });
            tokio::task::yield_now().await;
        })
    }));
    // Forgotten, and given out
    named(failure(|| {
        run(async {
            let sim = small(1).await.0;
            ping(&sim);
            std::mem::forget(sim);
        })
    }));
    named(failure(|| {
        run(async {
            let sim = small(1).await.0;
            ping(&sim);
            sim
        });
    }));
    // Not even waiting is possible after it
    named(failure(|| {
        run(async {
            let sim = small(1).await.0;
            ping(&sim);
            until(&sim, Duration::from_secs(9)).await;
            panic!("too late");
        })
    }));
}

#[test]
fn a_stream_is_judged_after_the_simulator_was_dropped() {
    let text = failure(|| {
        run(async {
            let (sim, mut t) = small(1).await;
            let mut s = sim.connect(contact(9)).await.unwrap();
            drop(sim);
            s.write_all(&t.hello(&HASH)).await.unwrap();
            s.write_all(b"\0\0\0\x01\x02").await.unwrap();
        })
    });
    assert!(text.contains("to 185.0.0.9:6881: `interested`"), "{text}");
}

#[test]
fn half_a_message_fails_a_run_unless_the_way_out_went() {
    let half = |lost: bool| {
        run(async {
            let (sim, mut t) = small(1).await;
            let mut s = sim.connect(contact(9)).await.unwrap();
            let hello = t.hello(&HASH);
            s.write_all(&hello[..50]).await.unwrap();
            if lost {
                sim.set(crate::gate::State::Lost);
            } else {
                // Closing by itself is no failure, whatever is tried after it
                s.shutdown().await.unwrap();
            }
            assert!(s.write_all(&hello[50..]).await.is_err());
        })
    };
    half(true);
    let text = failure(|| half(false));
    assert!(text.contains("ends inside a message"), "{text}");
}

/// Like `Small`, but each peer resets the connection after a second.
struct Resets;

impl World for Resets {
    fn datagram(&mut self, to: SocketAddrV4, data: &[u8], at: Duration) -> Vec<Reply> {
        Small.datagram(to, data, at)
    }

    fn connection(&mut self, _: SocketAddrV4, _: Duration) -> Answer {
        Answer::Accept(Box::new(|open| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                open.reset();
            })
        }))
    }
}

/// Sift need not notice by writing: it may just give up.
#[test]
fn half_a_message_is_excused_when_the_connection_broke_and_nothing_was_written_after() {
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Reset,
        Lost,
        ClosedThenReset,
        Nothing,
    }
    let half = |end: End| {
        run(async {
            let (sim, mut t) = small_in(1, Resets).await;
            let mut s = sim.connect(contact(9)).await.unwrap();
            s.write_all(&t.hello(&HASH)[..50]).await.unwrap();
            match end {
                End::Reset => {}
                End::Lost => return sim.set(crate::gate::State::Lost),
                End::ClosedThenReset => s.shutdown().await.unwrap(),
                End::Nothing => return,
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
    };
    half(End::Reset);
    half(End::Lost);
    for end in [End::ClosedThenReset, End::Nothing] {
        let text = failure(move || half(end));
        assert!(text.contains("ends inside a message"), "{text}");
    }
}

#[test]
fn nothing_is_sent_after_the_end_or_outside_a_run() {
    let sim = run(async { small(1).await.0 });
    let text = failure(std::panic::AssertUnwindSafe(|| {
        sim.send(contact(1), PING).unwrap()
    }));
    assert!(text.contains("after the end"), "{text}");
    let text = failure(|| drop(Sim::new(1, Link::default(), Small)));
    assert!(text.contains("inside `run`"), "{text}");
}

#[test]
fn two_runs_have_two_node_ids() {
    run(async { (small(1).await, small(2).await) });
    let text = failure(|| {
        run(async { (small(1).await, small(1).await) });
    });
    assert!(text.contains("node id of another run"), "{text}");
}

#[test]
fn a_name_the_test_gave_is_looked_for() {
    let text = failure(|| {
        run(async {
            let sim = Sim::new(1, Link::default(), Small);
            sim.never_sends(b"mirrelbox");
            let mut t = Tape::new(1);
            t.id[5..14].copy_from_slice(b"MirrelBox");
            t.sample(1);
            sim.send(contact(1), last_datagram(&t)).unwrap();
        })
    });
    assert!(text.contains("a name of the program"), "{text}");
    assert!(!text.to_lowercase().contains("mirrel"));
}

#[test]
fn one_rule_waived_often_is_still_one_rule() {
    let mut t = Tape::new(5);
    t.send(1, PING.to_vec());
    let many = vec![Rule::Budget; 200];
    assert!(check(&t.events, &many).is_err());
}

#[test]
#[should_panic(expected = "before anything is sent")]
fn no_rule_is_waived_after_the_fact() {
    run(async { small(1).await.0.waive(&[Rule::Ping]) });
}

/// Run by hand, in release: `cargo test --release -p sift-net -- --ignored --nocapture what_the_check_costs`. On a busy
/// machine compare the processor time of whole runs instead: with `SIFT_COST=off` or `on` there is one run of that kind.
#[test]
#[ignore = "a measurement"]
fn what_the_check_costs() {
    use super::super::dht::{Config, Dht};
    let dht = || {
        Dht::new(Config {
            nodes: 20_000,
            torrents: 100_000,
            ..Config::default()
        })
    };
    // Gives the time the whole run took, and everything that was sent and heard in it
    let took = |waived: &'static [Rule]| {
        let dht = dht();
        let mut heard = Vec::new();
        let clock = std::time::Instant::now();
        run(async {
            let sim = Sim::new(1, Link::default(), dht.clone());
            sim.waive(waived);
            let filter = Filter::new(vec![]);
            let nodes: Vec<_> = (dht.bootstrap(20_000).into_iter())
                .filter_map(|a| filter.allow(a))
                .collect();
            let mut rng = Rng::new(4);
            let own = NodeId(rng.bytes());
            for round in 0..1000 {
                until(&sim, Duration::from_secs(20) * round).await;
                for n in 0..1000 {
                    let to = nodes[(round as usize * 1000 + n) % nodes.len()];
                    let target = NodeId(rng.bytes());
                    let q = Query::SampleInfohashes { target };
                    sim.send(to, &q.encode(&own, Tx(rng.bytes()))).unwrap();
                }
                let end = tokio::time::Instant::now() + Duration::from_secs(5);
                while let Ok((from, data)) = tokio::time::timeout_at(end, sim.recv()).await {
                    heard.push((sim.now(), Event::Heard(from, data)));
                }
            }
            let sent = sim.sent().into_iter().map(|s| (s.at, Event::Sent(s)));
            heard.extend(sent);
        });
        let took = clock.elapsed();
        heard.sort_by_key(|e| e.0);
        let events: Vec<_> = heard.into_iter().map(|e| e.1).collect();
        (took, events)
    };
    match std::env::var("SIFT_COST").as_deref() {
        Ok("off") => return drop(took(Rule::ALL)),
        Ok("on") => return drop(took(&[])),
        _ => {}
    }
    for _ in 0..3 {
        let (without, _) = took(Rule::ALL);
        let (with, events) = took(&[]);
        let clock = std::time::Instant::now();
        assert_eq!(check(&events, &[]), Ok(()));
        let alone = clock.elapsed();
        println!("run without {without:?}, with {with:?}; the check alone {alone:?}");
    }
}
