use super::*;
use crate::addr::Filter;

fn at(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

fn contact(s: &str) -> Contact {
    Filter::new(vec![]).allow(at(s)).unwrap()
}

#[test]
fn a_proxy_is_an_address_something_can_be_sent_to() {
    for fine in ["192.0.2.1:1080", "127.0.0.1:1", "10.0.0.1:1080"] {
        assert_eq!(Proxy::new(at(fine)).unwrap().addr(), at(fine));
    }
    for bad in [
        "0.0.0.0:1080",
        "0.1.2.3:1",
        "192.0.2.1:0",
        "224.0.0.1:1",
        "255.255.255.255:9",
    ] {
        assert_eq!(Proxy::new(at(bad)), None, "{bad}");
    }
}

/// The address the proxy names is hostile input: nothing but the proxy itself can come out.
#[test]
fn the_relay_is_at_the_proxy_or_nowhere() {
    let proxy = Proxy::new(at("198.51.100.7:1080")).unwrap();
    let relay = |s| proxy.relay(at(s)).map(Relay::addr);
    assert_eq!(relay("198.51.100.7:4000"), Some(at("198.51.100.7:4000")));
    assert_eq!(relay("0.0.0.0:4000"), Some(at("198.51.100.7:4000")));
    for bad in [
        "198.51.100.7:0",
        "0.0.0.0:0",
        "198.51.100.8:4000",
        "127.0.0.1:4000",
        "192.168.1.1:4000",
        "255.255.255.255:4000",
        "0.0.0.1:4000",
    ] {
        assert_eq!(relay(bad), None, "{bad}");
    }
}

#[test]
fn a_login_is_two_lines() {
    let want = b"\x01\x04plum\x05pe ar";
    for file in [
        "plum\npe ar",
        "plum\npe ar\n",
        "plum\r\npe ar\r\n",
        "\u{feff}plum\npe ar\n",
    ] {
        assert_eq!(Login::read(file.as_bytes()).unwrap().message(), want);
    }
    let long = "ü".repeat(128);
    for (file, why) in [
        ("", NoLogin::NotTwoLines),
        ("plum", NoLogin::NotTwoLines),
        ("plum\n", NoLogin::NotTwoLines),
        ("plum\npear\n\n", NoLogin::NotTwoLines),
        ("plum\npear\nfig", NoLogin::NotTwoLines),
        ("\npear", NoLogin::Length),
        ("plum\n\n", NoLogin::Length),
        (&format!("plum\n{long}"), NoLogin::Length),
        (&format!("{long}\nplum"), NoLogin::Length),
        ("plum\npe\0ar", NoLogin::NotText),
        ("pl\rum\npear", NoLogin::NotText),
    ] {
        assert_eq!(Login::read(file.as_bytes()), Err(why), "{file:?}");
    }
    // As the older PowerShell writes it
    let wide: Vec<u8> = "\u{feff}plum\npear"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(Login::read(&wide), Err(NoLogin::NotText));
}

#[test]
fn the_longest_login_fits() {
    let line = "a".repeat(255);
    let file = format!("\u{feff}{line}\r\n{line}\r\n");
    assert_eq!(file.len(), MAX_LOGIN_FILE);
    let login = Login::read(file.as_bytes()).unwrap();
    assert_eq!(login.message().len(), MAX_LOGIN);
    assert_eq!(Login::from_message(login.message()), Some(login));
}

#[test]
fn a_login_comes_back_from_its_message_only_whole() {
    let message = b"\x01\x04plum\x04pear";
    let login = Login::from_message(message).unwrap();
    assert_eq!(login.message(), message);
    for end in 0..message.len() {
        assert_eq!(Login::from_message(&message[..end]), None);
    }
    for bad in [
        &b"\x01\x04plum\x04pears"[..],
        b"\x05\x04plum\x04pear",
        b"\x01\x00\x04pear",
        b"\x01\x04plum\x00",
        b"\x01\x04pl\nm\x04pear",
    ] {
        assert_eq!(Login::from_message(bad), None);
    }
}

#[test]
fn nothing_shows_a_login_or_an_address() {
    let login = Login::read(b"plum\npear").unwrap();
    let proxy = Proxy::new(at("198.51.100.7:1080")).unwrap();
    let relay = proxy.relay(at("0.0.0.0:4000"));
    let shown = format!("{login:?} {proxy:?} {relay:?}");
    assert_eq!(shown, "Login Proxy Some(Relay)");
    for why in [NoLogin::NotTwoLines, NoLogin::Length, NoLogin::NotText] {
        assert!(!why.to_string().contains("plum"));
    }
}

#[test]
fn a_login_is_offered_only_when_there_is_one() {
    assert_eq!(greeting(false), [5, 1, 0]);
    assert_eq!(greeting(true), [5, 2, 0, 2]);
    assert_eq!(wants_login([5, 0], false), Ok(false));
    assert_eq!(wants_login([5, 0], true), Ok(false));
    assert_eq!(wants_login([5, 2], true), Ok(true));
    assert_eq!(wants_login([5, 0xff], true), Err(Bad::Login));
    assert_eq!(wants_login([5, 0xff], false), Err(Bad::Login));
    // Not offered
    assert_eq!(wants_login([5, 2], false), Err(Bad::Nonsense));
    assert_eq!(wants_login([5, 1], true), Err(Bad::Nonsense));
    assert_eq!(wants_login([4, 0], true), Err(Bad::Nonsense));
    assert_eq!(wants_login(*b"HT", true), Err(Bad::Nonsense));

    assert_eq!(logged_in([1, 0]), Ok(()));
    assert_eq!(logged_in([1, 1]), Err(Bad::Login));
    assert_eq!(logged_in([1, 0xff]), Err(Bad::Login));
    assert_eq!(logged_in([5, 0]), Err(Bad::Nonsense));
}

#[test]
fn requests_name_a_contact_or_a_host() {
    let to = To::Address {
        of: contact("185.1.2.3:6881"),
    };
    assert_eq!(connect(to), [5, 1, 0, 1, 185, 1, 2, 3, 0x1a, 0xe1]);
    assert_eq!(front(to), [0, 0, 0, 1, 185, 1, 2, 3, 0x1a, 0xe1]);
    let name = Name::new("Plum.example.").unwrap();
    let to = To::Name(&name, 443);
    assert_eq!(connect(to), b"\x05\x01\x00\x03\x0cplum.example\x01\xbb");
    assert_eq!(front(to), b"\x00\x00\x00\x03\x0cplum.example\x01\xbb");
    // The longest there is
    let label = "a".repeat(63);
    let long = [&label[..], &label, &label, &label[..61]].join(".");
    let name = Name::new(&long).unwrap();
    let request = connect(To::Name(&name, 1));
    assert_eq!(request.len(), 4 + 1 + 253 + 2);
    assert_eq!(request[4], 253);
}

#[test]
fn an_answer_is_read_or_named() {
    use Refusal::*;
    assert_eq!(answer([5, 0, 0, 1]), Ok(Follows::Address));
    assert_eq!(answer([5, 0, 0, 4]), Ok(Follows::Other(18)));
    assert_eq!(answer([5, 0, 0, 3]), Ok(Follows::Name));
    // Whatever the third byte is
    assert_eq!(answer([5, 0, 7, 1]), Ok(Follows::Address));
    for bad in [[5, 0, 0, 0], [5, 0, 0, 2], [4, 0, 0, 1], [0, 90, 0, 1]] {
        assert_eq!(answer(bad), Err(Bad::Nonsense));
    }
    for (code, why) in [
        (1, Other),
        (2, Rules),
        (3, NoNetwork),
        (4, NoHost),
        (5, Connection),
        (6, TimedOut),
        (7, Unsupported),
        (8, Unsupported),
        (9, Other),
        (255, Other),
    ] {
        // Also with nothing behind it that makes sense
        assert_eq!(answer([5, code, 0, 0]), Err(Bad::Refused(why)), "{code}");
    }
    assert_eq!(bound([198, 51, 100, 7, 1, 2]), at("198.51.100.7:258"));
}

#[test]
fn a_datagram_is_taken_whole_and_from_an_address() {
    let fine = [0, 0, 0, 1, 185, 1, 2, 3, 0x1a, 0xe1, b'x', b'y'];
    assert_eq!(open(&fine), Some((at("185.1.2.3:6881"), &b"xy"[..])));
    assert_eq!(open(&fine[..10]), Some((at("185.1.2.3:6881"), &b""[..])));
    for end in 0..10 {
        assert_eq!(open(&fine[..end]), None);
    }
    let with = |at: usize, byte: u8| {
        let mut packet = fine;
        packet[at] = byte;
        open(&packet).is_some()
    };
    // The two reserved bytes, a piece, the last piece, a name, a long address
    for (at, byte) in [(0, 1), (1, 1), (2, 1), (2, 0x80), (3, 3), (3, 4), (3, 0)] {
        assert!(!with(at, byte), "{at}");
    }
    assert_eq!(open(&[0, 0, 0, 1, 0, 0, 0, 0, 1, 1, b'x']), None);
    assert_eq!(open(&[0, 0, 0, 1, 185, 1, 2, 3, 0, 0, b'x']), None);
}
