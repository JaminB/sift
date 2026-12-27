use super::*;

const LOGIN: Option<(&[u8], &[u8])> = Some((b"plum", b"pear"));
const NOTHING: Agreed = Agreed {
    login: None,
    asks: false,
    names: &[],
};
const PEER: &[u8] = &[5, 1, 0, 1, 185, 0, 0, 1, 0x1a, 0xe1];
const RELAY: &[u8] = &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

fn peer() -> SocketAddrV4 {
    "185.0.0.1:6881".parse().unwrap()
}

/// What one connection comes to that sends this, however it is cut into pieces.
fn stream(parts: &[&[u8]], agreed: &Agreed) -> Result<Vec<What>, Wrong> {
    let all = parts.concat();
    let whole = read(&[&all], agreed);
    let bytes: Vec<_> = all.chunks(1).collect();
    let one_by_one = read(&bytes, agreed);
    assert_eq!(joined(whole.clone()), joined(one_by_one));
    whole
}

fn read(pieces: &[&[u8]], agreed: &Agreed) -> Result<Vec<What>, Wrong> {
    let bytes = pieces.iter().map(|p| Reached::Bytes(7, p.to_vec()));
    let all = std::iter::once(Reached::Connect(7)).chain(bytes);
    unwrapped(all.collect(), agreed)
}

fn unwrapped(all: Vec<Reached>, agreed: &Agreed) -> Result<Vec<What>, Wrong> {
    let all: Vec<_> = all.into_iter().map(|r| (Duration::ZERO, r)).collect();
    let events = unwrap(&all, agreed).map_err(|fault| fault.wrong)?;
    let what = events.into_iter().map(|e| match e {
        Event::Sent(sent) => {
            assert_eq!(sent.to, peer());
            sent.what
        }
        _ => panic!("nothing was sent"),
    });
    Ok(what.collect())
}

fn joined(all: Result<Vec<What>, Wrong>) -> Result<(usize, Vec<u8>), Wrong> {
    let all = all?;
    let opened = all.iter().filter(|w| **w == What::Connect(7)).count();
    let bytes = all.iter().flat_map(|w| match w {
        What::Bytes(7, b) => b.clone(),
        _ => Vec::new(),
    });
    Ok((opened, bytes.collect()))
}

#[test]
fn what_is_allowed_comes_out_without_the_proxys_part() {
    let hello = || vec![What::Connect(7), What::Bytes(7, b"hello".to_vec())];
    let plain = stream(&[&[5, 1, 0], PEER, b"hello"], &NOTHING);
    assert_eq!(plain, Ok(hello()));
    assert_eq!(stream(&[&[5, 1, 0], RELAY], &NOTHING), Ok(vec![]));
    // Given up at any point
    assert_eq!(stream(&[&[5, 1, 0], &PEER[..8]], &NOTHING), Ok(vec![]));

    let mut agreed = Agreed {
        login: LOGIN,
        asks: true,
        names: &[("plum.example", peer())],
    };
    let login = b"\x01\x04plum\x04pear";
    let name = b"\x05\x01\x00\x03\x0cplum.example\x1a\xe1";
    let with = stream(&[&[5, 2, 0, 2], login, name, b"hello"], &agreed);
    assert_eq!(with, Ok(hello()));
    agreed.asks = false;
    let without = stream(&[&[5, 2, 0, 2], PEER, b"hello"], &agreed);
    assert_eq!(without, Ok(hello()));

    // It may end anywhere in it
    for n in 0..name.len() {
        let cut = stream(&[&[5, 2, 0, 2], &name[..n]], &agreed);
        assert_eq!(cut, Ok(vec![]));
    }

    for front in [&PEER[3..], &name[3..]] {
        let datagram = [&[0, 0, 0], front, b"question"].concat();
        let want = What::Datagram(b"question".to_vec());
        assert_eq!(
            unwrapped(vec![Reached::Datagram(datagram)], &agreed),
            Ok(vec![want])
        );
    }
}

/// Else a recording of anything would pass.
#[test]
fn what_is_not_allowed_is_named() {
    let login = Agreed {
        login: LOGIN,
        asks: true,
        names: &[("plum.example", peer())],
    };
    let not_asked = Agreed {
        asks: false,
        ..login
    };
    let begin: &[u8] = &[5, 1, 0];
    let both: &[u8] = &[5, 2, 0, 2];
    for (parts, agreed, wrong) in [
        (&[&b"\x04"[..]][..], &NOTHING, Wrong::Greeting),
        (&[both], &NOTHING, Wrong::Greeting),
        (&[begin], &login, Wrong::Greeting),
        (&[&[5, 1, 2]], &login, Wrong::Greeting),
        (&[both, b"\x01\x04plum\x04figs"], &login, Wrong::Login),
        (&[both, PEER], &login, Wrong::Login),
        // Not asked for, so nobody's business
        (&[both, b"\x01\x04plum\x04pear"], &not_asked, Wrong::Request),
        // To wait for a connection from outside
        (&[begin, &[5, 2, 0, 1]], &NOTHING, Wrong::Request),
        (&[begin, &[5, 1, 1, 1]], &NOTHING, Wrong::Request),
        (&[begin, &[5, 1, 0, 4]], &NOTHING, Wrong::Destination),
        (
            &[begin, b"\x05\x01\x00\x03\x03fig\x00\x01"],
            &NOTHING,
            Wrong::Destination,
        ),
        (
            &[both, b"\x05\x01\x00\x03\x0cfigs.example\x1a\xe1"],
            &not_asked,
            Wrong::Destination,
        ),
        // The connection ended before it was whole
        (&[begin, b"\x05\x01\x00\x03"], &NOTHING, Wrong::Destination),
        (
            &[both, b"\x05\x01\x00\x03\x0cplum.exom"],
            &not_asked,
            Wrong::Destination,
        ),
        (
            &[both, b"\x05\x01\x00\x03\x0cplum.example\x00"],
            &not_asked,
            Wrong::Destination,
        ),
        (
            &[both, b"\x05\x01\x00\x03\x0cplum.example\x00\x50"],
            &not_asked,
            Wrong::Destination,
        ),
        (
            &[begin, &[5, 3, 0, 1, 192, 168, 1, 2, 0, 0]],
            &NOTHING,
            Wrong::Told,
        ),
        (
            &[begin, &[5, 3, 0, 1, 0, 0, 0, 0, 0x1a, 0xe1]],
            &NOTHING,
            Wrong::Told,
        ),
        (&[begin, &[5, 3, 0, 3]], &NOTHING, Wrong::Request),
        (&[begin, RELAY, b"x"], &NOTHING, Wrong::AfterRelay),
    ] {
        assert_eq!(stream(parts, agreed), Err(wrong), "{parts:?}");
    }
    for (datagram, wrong) in [
        (&b"d1:ad2:id20:"[..], Wrong::Front),
        (&[0, 0, 1, 1, 185, 0, 0, 1, 0x1a, 0xe1], Wrong::Front),
        (&[0, 1, 0, 1, 185, 0, 0, 1, 0x1a, 0xe1], Wrong::Front),
        (&[0, 0, 0, 1, 185, 0, 0, 1, 0x1a], Wrong::Front),
        (&[0, 0, 0, 4, 185, 0, 0, 1, 0x1a, 0xe1], Wrong::Destination),
    ] {
        let sent = Reached::Datagram(datagram.to_vec());
        assert_eq!(unwrapped(vec![sent], &NOTHING), Err(wrong));
    }
    let nobody = Reached::Bytes(8, vec![5]);
    assert_eq!(unwrapped(vec![nobody], &NOTHING), Err(Wrong::Unopened));
}

#[test]
fn a_fault_says_which_packet_and_nothing_of_it() {
    let bytes = |b: &[u8]| (Duration::ZERO, Reached::Bytes(1, b.to_vec()));
    let all = [
        (Duration::ZERO, Reached::Connect(1)),
        bytes(&[5, 1, 0]),
        bytes(b"plum"),
    ];
    let fault = unwrap(&all, &NOTHING).unwrap_err();
    assert_eq!(
        fault.to_string(),
        "packet 3 to the proxy is not in SPEC 6.2: Request"
    );
}
