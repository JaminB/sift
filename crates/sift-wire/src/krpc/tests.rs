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
    match parse(&answer(r, b""), &filter()).message? {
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
        b"d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e\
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
    assert_eq!((r.interval, s.total), (300, Some(4000)));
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
    assert_eq!(r.seeds.unwrap().0[0], 1);
    assert_eq!(r.downloaders.unwrap().0[0], 2);
    assert!(r.samples.is_none());
}

#[test]
fn half_a_hash_drops_the_answer() {
    for bad in [
        field("samples", &[0; 19]),
        field("samples", &[0; 41]),
        b"7:samplesi1e".to_vec(),
        b"7:samplesle".to_vec(),
    ] {
        assert_eq!(read(&bad).err(), Some(Dropped::Malformed));
    }
    assert!(
        read(&field("samples", b""))
            .unwrap()
            .samples
            .unwrap()
            .hashes
            .is_empty()
    );
}

#[test]
fn what_is_no_entry_of_the_other_lists_is_passed_over() {
    let r = [
        field("nodes", &[&node_bytes(2)[..], b"x"].concat()),
        b"6:valuesl5:123456:\xb9\x01\x02\x03\x1a\xe1e".to_vec(),
    ];
    let r = read(&r.concat()).unwrap();
    assert_eq!((r.nodes.len(), r.peers.len()), (2, 1));
    let r = read(&[&b"5:nodesle"[..], &field("values", &[185; 6])].concat()).unwrap();
    assert_eq!((r.nodes.len(), r.peers.len()), (0, 0));
}

#[test]
fn all_peers_in_one_string() {
    let count = |len| {
        let r = [
            &b"6:valuesl"[..],
            format!("{len}:").as_bytes(),
            &vec![185; len],
            b"e",
        ]
        .concat();
        read(&r).unwrap().peers.len()
    };
    assert_eq!([0, 6, 12, 24, 13].map(count), [0, 1, 2, 4, 0]);
    assert_eq!(count(18), 0);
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
    // 100 samples do not fit in a packet, so that limit is looked at without one
    let long = [b"d", &field("samples", &[7; 2020])[..], b"e"].concat();
    let doc = bencode::parse(&long, &Limits::info(4096)).unwrap();
    assert_eq!(samples(doc.root()).unwrap().unwrap().hashes.len(), 100);
    let packet = answer(&field("samples", &[7; 2020]), b"");
    let too_large = Dropped::Bencode(bencode::Error::TooLarge);
    assert_eq!(parse(&packet, &filter()).message.err(), Some(too_large));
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
        read(&r).unwrap().interval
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
fn our_address_is_read_whatever_else_is_wrong() {
    let ip = |ip: &[u8], rest: &[u8]| {
        let packet = [b"d", &field("ip", ip)[..], rest, b"e"].concat();
        parse(&packet, &filter()).seen_as.map(|s| s.0.to_string())
    };
    let home = Some("192.168.1.7".to_owned());
    let refused = b"1:eli203e10:invalid ide1:t4:aaaa1:y1:e";
    assert_eq!(ip(&[192, 168, 1, 7, 0x1a, 0xe1], refused), home);
    assert_eq!(ip(&[192, 168, 1, 7], refused), home);
    assert_eq!(ip(&[192, 168, 1, 7], b"1:rde1:t4:aaaa1:y1:r"), home);
    assert_eq!(ip(&[192, 168, 1, 7], b""), home);
    assert_eq!(ip(&[1, 2, 3], refused), None);
    assert_eq!(ip(&[0; 18], refused), None);
}

#[test]
fn the_program_of_the_node() {
    let v = |v: &[u8]| match parse(&answer(b"", &field("v", v)), &filter()).message {
        Ok(Message::Response(_, r)) => r.client,
        other => panic!("{other:?}"),
    };
    assert_eq!(v(b"LT\x01\x02"), Some(*b"LT"));
    assert_eq!(v(b"UT"), Some(*b"UT"));
    for odd in [&b"L"[..], b"", b"\x1b[31m", b"A1xx", b"1Axx"] {
        assert_eq!(v(odd), None, "{odd:?}");
    }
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
        match parse(&packet, &filter()).message {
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
        match parse(&packet, &filter()).message {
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
    let why = |p: &[u8]| parse(p, &filter()).message.err();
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
        b"d1:eli201ee1:y1:ee",
    ] {
        assert_eq!(why(p), Some(Dropped::Malformed), "{p:?}");
    }
    for t in ["0:", "2:aa", "5:aaaaa"] {
        let p = format!("d1:rd2:id20:abcdefghij0123456789e1:t{t}1:y1:re");
        assert_eq!(why(p.as_bytes()), Some(Dropped::NotOurs), "{t}");
        let p = format!("d1:eli201ee1:t{t}1:y1:ee");
        assert_eq!(why(p.as_bytes()), Some(Dropped::NotOurs), "{t}");
    }
}

#[test]
fn debug_shows_no_address_and_no_hash() {
    let r = [
        field("BFsd", &[0x42; 256]),
        field("nodes", &node_bytes(1)),
        field("samples", &[0x41; 20]),
    ]
    .concat();
    let packet = answer(&r, &field("ip", &[185, 9, 9, 9]));
    let text = format!("{:?}", parse(&packet, &filter()));
    assert!(
        text.contains("Bloom")
            && text.contains("Contact")
            && text.contains("InfoHash")
            && text.contains("Seen")
    );
    for leak in ["185", "65, 65", "66, 66", "AAAA"] {
        assert!(!text.contains(leak), "{text}");
    }
}

#[test]
fn an_answer_is_told_from_a_question_by_its_kind_and_id() {
    let t = Some(Tx(*b"aaaa"));
    assert_eq!(asked(b"d1:t4:aaaa1:y1:qe"), t);
    let seen = Some(Seen([192, 0, 2, 7].into()));
    for kind in [b"r", b"e"] {
        let packet = [b"d2:ip4:\xc0\x00\x02\x071:t4:aaaa1:y1:", &kind[..], b"e"].concat();
        assert_eq!(answered(&packet), t.map(|t| (t, seen)));
        assert_eq!(asked(&packet), None);
        let packet = [b"d1:t4:aaaa1:y1:", &kind[..], b"e"].concat();
        assert_eq!(answered(&packet), t.map(|t| (t, None)));
    }
    for neither in [
        &b"d1:t4:aaaa1:y1:qe"[..],
        b"d1:t3:aaa1:y1:re",
        b"d1:y1:re",
        b"d1:t4:aaaae",
        b"d1:t4:aaaa1:y1:r",
        b"",
    ] {
        assert_eq!(answered(neither), None);
    }
    for neither in [&b"d1:t3:aaa1:y1:qe"[..], b"d1:y1:qe", b"x"] {
        assert_eq!(asked(neither), None);
    }
}
