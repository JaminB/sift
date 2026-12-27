use super::*;

const ID: u16 = 0x1234;
/// Points at the name in the question.
const ASKED: [u8; 2] = [0xc0, 12];

fn name() -> Name {
    Name::new("Start.example").unwrap()
}

fn wire(name: &str) -> Vec<u8> {
    Name::new(name).unwrap().0
}

fn record(owner: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend(kind.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 60]);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

/// The answer to our question with these records.
fn reply(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = question(ID, &name());
    out[2] = 0x81;
    out[3] = 0x80;
    out[7] = records.len() as u8;
    out.extend(records.concat());
    out
}

fn read(packet: &[u8]) -> Option<Answer> {
    answer(packet, ID, &name())
}

fn addresses(last: &[u8]) -> Option<Answer> {
    let ips = last.iter().map(|n| Ipv4Addr::new(192, 0, 2, *n));
    Some(Answer::Addresses(ips.collect()))
}

#[test]
fn the_question_is_the_one_of_rfc_1035() {
    let want =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05start\x07example\x00\x00\x01\x00\x01";
    assert_eq!(question(ID, &name()), want);
    assert_eq!(format!("{:?}", name()), "Name");
}

#[test]
fn only_host_names_are_names() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    for good in [
        "a",
        "start.example.",
        "x-1._udp.example",
        "4u.example",
        &long,
    ] {
        assert!(Name::new(good).is_some(), "{good}");
    }
    let longer = format!("{long}a");
    let label = format!("{label}a.example");
    for bad in [
        "",
        ".",
        "a..b",
        ".a",
        "a b",
        "bücher.example",
        "a/b",
        "a\0b",
        "192.0.2.1",
        "1",
        &longer,
        &label,
    ] {
        assert!(Name::new(bad).is_none(), "{bad}");
    }
}

#[test]
fn addresses_are_read_also_behind_aliases() {
    let a = |owner: &[u8], n| record(owner, TYPE_A, &[192, 0, 2, n]);
    assert_eq!(
        read(&reply(&[a(&ASKED, 1), a(&ASKED, 2)])),
        addresses(&[1, 2])
    );
    // Twice the same counts once
    assert_eq!(read(&reply(&[a(&ASKED, 1), a(&ASKED, 1)])), addresses(&[1]));
    let (one, two) = (wire("one.example"), wire("two.example"));
    let chain = [
        record(&ASKED, TYPE_CNAME, &one),
        record(&one, TYPE_CNAME, &two),
        a(&two, 7),
    ];
    assert_eq!(read(&reply(&chain)), addresses(&[7]));
    // `ONE` and a pointer to `example` in the question
    let short = record(&ASKED, TYPE_CNAME, b"\x03ONE\xc0\x12");
    assert_eq!(read(&reply(&[short, a(&one, 8)])), addresses(&[8]));
}

/// Records have no order (RFC 1034, 3.6), and not every server puts an alias first.
#[test]
fn the_order_of_the_records_does_not_matter() {
    let (one, two, other) = (wire("one.example"), wire("two.example"), wire("x.example"));
    let records = [
        record(&ASKED, TYPE_CNAME, &one),
        record(&one, TYPE_CNAME, &two),
        record(&two, TYPE_A, &[192, 0, 2, 7]),
        record(&other, TYPE_A, &[192, 0, 2, 9]),
    ];
    for n in 0..256 {
        let order = [n & 3, n >> 2 & 3, n >> 4 & 3, n >> 6];
        if (0..4).all(|i| order.contains(&i)) {
            let records = order.map(|i| records[i].clone());
            assert_eq!(read(&reply(&records)), addresses(&[7]), "{order:?}");
        }
    }
    // Aliases that lead back to the start, or to themselves
    let round = [
        record(&one, TYPE_CNAME, &name().0),
        record(&ASKED, TYPE_CNAME, &one),
        record(&two, TYPE_CNAME, &two),
        record(&two, TYPE_A, &[192, 0, 2, 9]),
    ];
    assert_eq!(read(&reply(&round)), Some(Answer::Nothing));
}

/// What stands behind the answers is not used, but a packet that lacks what it promises was damaged on the way.
#[test]
fn records_that_are_promised_have_to_be_there() {
    let found = [record(&ASKED, TYPE_A, &[192, 0, 2, 1])];
    let extra = record(&wire("example"), 6, &[0; 30]);
    for (code, answers, want) in [
        (0x80, &found[..], addresses(&[1])),
        (0x80, &[], Some(Answer::Nothing)),
        (0x83, &[], Some(Answer::Nothing)),
    ] {
        for (authority, additional) in [(1, 0), (0, 1), (2, 1)] {
            let mut packet = reply(answers);
            (packet[3], packet[9], packet[11]) = (code, authority, additional);
            for _ in 0..authority + additional {
                assert_eq!(read(&packet), None);
                assert_eq!(
                    read(&[&packet[..], &extra[..extra.len() - 1]].concat()),
                    None
                );
                packet.extend(&extra);
            }
            assert_eq!(read(&packet), want);
        }
    }
    let mut packet = reply(&found);
    packet[8] = 1;
    assert_eq!(read(&packet), None);
    let mut packet = reply(&found);
    packet[10] = 1;
    assert_eq!(read(&packet), None);
}

#[test]
fn what_was_not_asked_for_is_passed_over() {
    let other = wire("other.example");
    let mut class = record(&ASKED, TYPE_A, &[192, 0, 2, 9]);
    class[5] = 3;
    let records = [
        record(&other, TYPE_A, &[192, 0, 2, 9]),
        record(&other, TYPE_CNAME, &wire("x.example")),
        class,
        record(&ASKED, 28, &[0; 16]),
    ];
    assert_eq!(read(&reply(&records)), Some(Answer::Nothing));
    let mut records = records.to_vec();
    records.push(record(&ASKED, TYPE_A, &[192, 0, 2, 5]));
    assert_eq!(read(&reply(&records)), addresses(&[5]));
}

#[test]
fn only_so_many_addresses_are_taken() {
    let records: Vec<_> = (0..40)
        .map(|n| record(&ASKED, TYPE_A, &[192, 0, 2, n]))
        .collect();
    let first: Vec<u8> = (0..MAX_ADDRESSES as u8).collect();
    assert_eq!(read(&reply(&records)), addresses(&first));
}

#[test]
fn what_the_server_says_of_itself() {
    let with = |hi, lo| {
        let mut r = reply(&[record(&ASKED, TYPE_A, &[192, 0, 2, 1])]);
        (r[2], r[3]) = (hi, lo);
        read(&r)
    };
    assert_eq!(with(0x81, 0x80), addresses(&[1]));
    assert_eq!(with(0x81, 0x83), Some(Answer::Nothing));
    for code in [1, 2, 4, 5, 15] {
        assert_eq!(with(0x81, 0x80 | code), Some(Answer::Failed));
    }
    // Cut short, also when it says that there is no such name
    assert_eq!(with(0x83, 0x80), Some(Answer::Failed));
    assert_eq!(with(0x83, 0x83), Some(Answer::Failed));
}

#[test]
fn an_answer_to_something_else_is_none() {
    let good = reply(&[record(&ASKED, TYPE_A, &[192, 0, 2, 1])]);
    assert!(read(&good).is_some());
    let end = HEADER + name().0.len();
    // The id, a question instead, another opcode, no or two questions, another name, type and class
    for (at, to) in [
        (0, 0x13),
        (1, 0x35),
        (2, 0x01),
        (2, 0x89),
        (5, 0),
        (5, 2),
        (13, b'z'),
        (end + 1, 28),
        (end + 3, 3),
    ] {
        let mut bad = good.clone();
        assert_ne!(bad[at], to);
        bad[at] = to;
        assert_eq!(read(&bad), None, "{at}");
    }
    let mut capitals = good;
    capitals[13] = b'S';
    assert!(read(&capitals).is_some());
}

#[test]
fn damaged_answers_end_and_give_nothing() {
    let good = reply(&[
        record(&ASKED, TYPE_CNAME, &wire("one.example")),
        record(&wire("one.example"), TYPE_A, &[192, 0, 2, 1]),
    ]);
    assert!(read(&good).is_some());
    for n in 0..good.len() {
        assert_eq!(read(&good[..n]), None, "{n}");
    }
    // An address that is too short or too long, an alias with something behind it, or longer than its record
    for bad in [
        record(&ASKED, TYPE_A, &[1, 2, 3]),
        record(&ASKED, TYPE_A, &[1, 2, 3, 4, 5]),
        record(&ASKED, TYPE_CNAME, b"\x01a\x00x"),
        [record(&ASKED, TYPE_CNAME, b"\x01"), vec![b'a', 0]].concat(),
    ] {
        assert_eq!(read(&reply(&[bad])), None);
    }
    let behind = good.len() as u8;
    let start = HEADER as u8 + name().0.len() as u8 + 4;
    // Pointers to themselves, forwards, past the end, and labels of a kind that does not exist
    for owner in [
        vec![0xc0, start],
        vec![0xc0, behind],
        vec![0xff, 0xff],
        vec![0x40, 0],
        vec![0x80, 0],
        vec![1, b'a', 0xc0, start],
    ] {
        let bad = reply(&[record(&owner, TYPE_A, &[1, 2, 3, 4])]);
        assert_eq!(read(&bad), None, "{owner:?}");
    }
    // Longer than a name may be
    let long = [
        b"\x3faaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".repeat(5),
        vec![0],
    ]
    .concat();
    assert_eq!(read(&reply(&[record(&long, TYPE_A, &[1, 2, 3, 4])])), None);
}

/// Every byte of a good answer changed to every value, and noise behind a good start: no panic, no endless loop.
#[test]
fn noise_does_no_harm() {
    let good = reply(&[
        record(&ASKED, TYPE_CNAME, b"\x03one\xc0\x12"),
        record(&wire("one.example"), TYPE_A, &[192, 0, 2, 1]),
    ]);
    for at in 0..good.len() {
        for to in 0..=255 {
            let mut bad = good.clone();
            bad[at] = to;
            read(&bad);
        }
    }
    let mut n = 1u32;
    for _ in 0..20_000 {
        let mut bad = reply(&[]);
        bad[6] = 0xff;
        bad.extend((0..60).map(|_| {
            n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (n >> 24) as u8
        }));
        read(&bad);
    }
}

#[test]
fn a_giant_answer_is_not_read() {
    let mut packet = reply(&[record(&name().0, TYPE_A, &[9, 9, 9, 9])]);
    packet.resize(MAX_ANSWER, 0);
    assert!(read(&packet).is_some());
    packet.push(0);
    assert_eq!(read(&packet), None);
}
