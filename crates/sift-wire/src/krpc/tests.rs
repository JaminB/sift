use super::*;
use std::net::SocketAddrV4;

const OWN: NodeId = NodeId(*b"abcdefghij0123456789");
const TX: Tx = Tx(*b"aa\x00\xff");

fn filter() -> Filter {
    Filter::new(vec![])
}

fn addr(c: Contact) -> SocketAddrV4 {
    c.addr()
}

/// A packet around the inside of `r`, with the keys before and after `r` given.
fn answer(r: &[u8], after: &[u8]) -> Vec<u8> {
    [
        &b"d1:rd2:id20:mnopqrstuvwxyz123456"[..],
        r,
        b"e1:t4:aa\x00\xff",
        after,
        b"1:y1:re",
    ]
    .concat()
}

fn read(r: &[u8]) -> Result<Response, Dropped> {
    match parse(&answer(r, b""), &filter())? {
        Message::Response(tx, r) => {
            assert_eq!(tx, TX);
            Ok(r)
        }
        other => panic!("{other:?}"),
    }
}

/// `n` compact nodes at 185.0.0.x, each with the id `[x; 20]`.
fn node_bytes(n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|x| [&[x as u8; 20][..], &[185, 0, 0, x as u8, 0x1a, 0xe1]].concat())
        .collect()
}

fn field(key: &str, value: &[u8]) -> Vec<u8> {
    [
        format!("{}:{key}{}:", key.len(), value.len()).as_bytes(),
        value,
    ]
    .concat()
}

#[test]
fn the_three_queries_byte_for_byte() {
    let target = NodeId(*b"mnopqrstuvwxyz123456");
    assert_eq!(
        Query::FindNode { target }.encode(&OWN, TX),
        b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e\
          1:q9:find_node2:roi1e1:t4:aa\x00\xff1:y1:qe"
    );
    assert_eq!(
        Query::SampleInfohashes { target }.encode(&OWN, TX),
        b"d1:ad2:id20:abcdefghij01234567896:target20:mnopqrstuvwxyz123456e\
          1:q17:sample_infohashes2:roi1e1:t4:aa\x00\xff1:y1:qe"
    );
    let info_hash = InfoHash(*b"mnopqrstuvwxyz123456");
    assert_eq!(
        Query::GetPeers { info_hash }.encode(&OWN, TX),
        b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz1234566:scrapei1ee\
          1:q9:get_peers2:roi1e1:t4:aa\x00\xff1:y1:qe"
    );
}

#[test]
fn sift_can_say_nothing_else() {
    let target = NodeId([0; 20]);
    let info_hash = InfoHash([0; 20]);
    for q in [
        Query::FindNode { target },
        Query::SampleInfohashes { target },
        Query::GetPeers { info_hash },
    ] {
        // A new kind of query does not compile here until someone has thought about SPEC 6.2
        let name: &[u8] = match q {
            Query::FindNode { .. } => b"find_node",
            Query::SampleInfohashes { .. } => b"sample_infohashes",
            Query::GetPeers { .. } => b"get_peers",
        };
        let packet = q.encode(&OWN, TX);
        let doc = bencode::parse(&packet, &Limits::PACKET).unwrap();
        let root = doc.root();
        let keys: Vec<_> = root.dict().unwrap().map(|(k, _)| k).collect();
        assert_eq!(keys, [&b"a"[..], b"q", b"ro", b"t", b"y"]);
        assert_eq!(text(root, b"y"), Some(&b"q"[..]));
        assert_eq!(text(root, b"q"), Some(name));
        assert_eq!(root.get(b"ro").unwrap().int(), Some(1));
    }
}

#[test]
fn reads_an_answer_to_sample_infohashes() {
    let hashes: Vec<u8> = (0..3).flat_map(|x| [x; 20]).collect();
    let r = [
        &b"8:intervali300e"[..],
        &field("nodes", &node_bytes(2)),
        b"3:numi4000e",
        &field("samples", &hashes),
    ]
    .concat();
    let r = read(&r).unwrap();
    assert_eq!(r.id, NodeId(*b"mnopqrstuvwxyz123456"));
    assert_eq!(r.nodes.len(), 2);
    assert_eq!(r.nodes[1].id, NodeId([1; 20]));
    assert_eq!(addr(r.nodes[1].contact), "185.0.0.1:6881".parse().unwrap());
    let s = r.samples.unwrap();
    assert_eq!(s.hashes, [0, 1, 2].map(|x| InfoHash([x; 20])));
    assert_eq!((s.interval, s.total), (300, Some(4000)));
    assert!(r.peers.is_empty() && r.seeds.is_none() && r.downloaders.is_none());
}

#[test]
fn reads_an_answer_to_get_peers() {
    let r = [
        &field("BFpe", &[2; 256])[..],
        &field("BFsd", &[1; 256]),
        b"5:token2:xy6:valuesl6:\xb9\x01\x02\x03\x1a\xe16:\xc0\xa8\x01\x01\x1a\xe118:0123456789abcdefgh",
        b"6:\xb9\x01\x02\x04\x00\x006:\xb9\x01\x02\x05\x00\x01i1ee",
    ]
    .concat();
    let r = read(&r).unwrap();
    // The home address, the IPv6 entry, port 0 and the number are passed over
    let peers: Vec<_> = r.peers.iter().map(|p| addr(*p).to_string()).collect();
    assert_eq!(peers, ["185.1.2.3:6881", "185.1.2.5:1"]);
    assert_eq!(r.seeds.unwrap()[0], 1);
    assert_eq!(r.downloaders.unwrap()[0], 2);
    assert!(r.samples.is_none());
}

#[test]
fn half_an_entry_drops_the_answer() {
    for bad in [
        field("samples", &[0; 19]),
        field("samples", &[0; 41]),
        b"7:samplesi1e".to_vec(),
        b"7:samplesle".to_vec(),
        field("nodes", &[0; 25]),
        field("nodes", &[0; 27]),
        b"5:nodesle".to_vec(),
        field("values", &[0; 6]),
    ] {
        assert_eq!(read(&bad).err(), Some(Dropped::Malformed));
    }
    // None is no half
    let r = read(&[field("nodes", b""), field("samples", b"")].concat()).unwrap();
    assert!(r.nodes.is_empty());
    assert!(r.samples.unwrap().hashes.is_empty());
}

#[test]
fn what_is_over_a_limit_is_ignored() {
    let n = |n| read(&field("nodes", &node_bytes(n))).unwrap().nodes.len();
    assert_eq!((n(15), n(16), n(17), n(60)), (15, 16, 16, 16));
    let s = |n: usize| {
        let r = read(&field("samples", &vec![7; n * 20])).unwrap();
        r.samples.unwrap().hashes.len()
    };
    assert_eq!((s(20), s(90)), (20, 90));
    // 100 samples nearly fill a packet, so more than that come only without anything else
    let packet = answer(&field("samples", &[7; 1920]), b"");
    assert!(packet.len() <= 2048);
    let packet = answer(&field("samples", &[7; 2020]), b"");
    let too_large = Dropped::Bencode(bencode::Error::TooLarge);
    assert_eq!(parse(&packet, &filter()).err(), Some(too_large));
}

#[test]
fn unusable_nodes_do_not_use_up_the_limit() {
    let mut bytes = Vec::new();
    for x in 0..20 {
        bytes.extend([&[x; 20][..], &[10, 0, 0, x, 0x1a, 0xe1]].concat());
    }
    bytes.extend(node_bytes(3));
    assert_eq!(read(&field("nodes", &bytes)).unwrap().nodes.len(), 3);
}

#[test]
fn an_interval_only_ever_slows_sift_down() {
    let interval = |text: &str| {
        let r = [text.as_bytes(), &field("samples", b"")].concat();
        read(&r).unwrap().samples.unwrap().interval
    };
    assert_eq!(interval("8:intervali0e"), 0);
    assert_eq!(interval("8:intervali21600e"), 21_600);
    for odd in [
        "",
        "8:intervali21601e",
        "8:intervali9999999999e",
        "8:intervali-1e",
        "8:interval1:5",
    ] {
        assert_eq!(interval(odd), MAX_INTERVAL, "{odd}");
    }
}

#[test]
fn a_count_below_zero_is_none() {
    let r = read(&[&b"3:numi-5e"[..], &field("samples", b"")].concat()).unwrap();
    assert_eq!(r.samples.unwrap().total, None);
}

#[test]
fn blooms_of_another_size_are_ignored() {
    let r = read(&[field("BFpe", &[0; 255]), field("BFsd", &[0; 257])].concat()).unwrap();
    assert!(r.seeds.is_none() && r.downloaders.is_none());
}

#[test]
fn our_address_and_the_program_of_the_node() {
    let with = |ip: &[u8], v: &[u8]| {
        // `ip` sorts before `r`, `v` between `t` and `y`; the reader does not mind the order
        match parse(
            &answer(b"", &[field("ip", ip), field("v", v)].concat()),
            &filter(),
        ) {
            Ok(Message::Response(_, r)) => (r.seen_as.map(|s| s.0.to_string()), r.client),
            other => panic!("{other:?}"),
        }
    };
    let home = Some("192.168.1.7".to_owned());
    assert_eq!(
        with(&[192, 168, 1, 7, 0x1a, 0xe1], b"LT\x01\x02"),
        (home.clone(), Some(*b"LT"))
    );
    assert_eq!(with(&[192, 168, 1, 7], b"UT"), (home, Some(*b"UT")));
    assert_eq!(with(&[1, 2, 3], b"L"), (None, None));
    assert_eq!(with(&[0; 18], b"\x1b[31m"), (None, None));
}

#[test]
fn what_strangers_ask_is_heard_for_its_hash() {
    let ask = |q: &str, args: &[u8]| {
        let head = format!("1:q{}:{q}1:t2:xx1:y1:qe", q.len());
        let packet = [
            &b"d1:ad2:id20:abcdefghij0123456789"[..],
            args,
            b"e",
            head.as_bytes(),
        ]
        .concat();
        match parse(&packet, &filter()) {
            Ok(Message::Query(h)) => h,
            other => panic!("{other:?}"),
        }
    };
    let hash = field("info_hash", b"mnopqrstuvwxyz123456");
    let heard = Some(InfoHash(*b"mnopqrstuvwxyz123456"));
    assert_eq!(ask("get_peers", &hash), heard);
    assert_eq!(ask("announce_peer", &hash), heard);
    assert_eq!(ask("find_node", &hash), None);
    assert_eq!(ask("ping", b""), None);
    assert_eq!(ask("get_peers", &field("info_hash", b"short")), None);
    assert_eq!(ask("get_peers", b""), None);
}

#[test]
fn reads_a_refusal_without_its_text() {
    let e = |inside: &str| {
        let packet = [&b"d1:e"[..], inside.as_bytes(), b"1:t4:aa\x00\xff1:y1:ee"].concat();
        match parse(&packet, &filter()) {
            Ok(Message::Error(tx, code)) => {
                assert_eq!(tx, TX);
                code
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(e("li204e14:Method Unknowne"), Some(204));
    assert_eq!(e("le"), None);
    assert_eq!(e("i204e"), None);
}

#[test]
fn what_is_no_message_is_dropped() {
    let why = |p: &[u8]| parse(p, &filter()).err();
    assert_eq!(why(b""), Some(Dropped::Bencode(bencode::Error::Truncated)));
    assert_eq!(
        why(b"dex"),
        Some(Dropped::Bencode(bencode::Error::Trailing))
    );
    for p in [
        &b"de"[..],
        b"le",
        b"i1e",
        b"d1:t4:aaaa1:y1:xe",
        b"d1:t4:aaaa1:y1:re",
        b"d1:rde1:t4:aaaa1:y1:re",
        b"d1:rle1:t4:aaaa1:y1:re",
        b"d1:rd2:id19:abcdefghij012345678e1:t4:aaaa1:y1:re",
        b"d1:rd2:id20:abcdefghij0123456789e1:y1:re",
    ] {
        assert_eq!(why(p), Some(Dropped::Malformed), "{p:?}");
    }
    for t in ["0:", "2:aa", "5:aaaaa"] {
        let p = format!("d1:rd2:id20:abcdefghij0123456789e1:t{t}1:y1:re");
        assert_eq!(why(p.as_bytes()), Some(Dropped::NotOurs), "{t}");
    }
}

#[test]
fn debug_shows_no_address_and_no_hash() {
    let r = [
        field("nodes", &node_bytes(1)),
        field("samples", &[0x41; 20]),
    ]
    .concat();
    let packet = answer(&r, &field("ip", &[185, 9, 9, 9]));
    let text = format!("{:?}", parse(&packet, &filter()).unwrap());
    assert!(text.contains("Contact") && text.contains("InfoHash") && text.contains("Seen"));
    for leak in ["185", "65, 65", "AAAA"] {
        assert!(!text.contains(leak), "{text}");
    }
}
