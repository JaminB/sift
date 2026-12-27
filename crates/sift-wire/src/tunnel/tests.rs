use super::*;
use std::iter;

/// Base64 of `bytes`, so that no key stands in the repository.
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let n = (0..3).fold(0, |n, i| n << 8 | u32::from(*three.get(i).unwrap_or(&0)));
        for i in 0..4 {
            out.push(match i <= three.len() {
                true => ABC[(n >> (18 - 6 * i)) as usize & 63] as char,
                false => '=',
            });
        }
    }
    out
}

/// Bytes that take every value of a base64 character somewhere.
fn raw(seed: u8) -> [u8; 32] {
    std::array::from_fn(|i| {
        seed.wrapping_mul(37)
            .wrapping_add((i as u8).wrapping_mul(29))
    })
}

fn key(seed: u8) -> String {
    base64(&raw(seed))
}

const INTERFACE: &str = "Address = 10.64.1.2/32\nDNS = 10.64.0.1";
const PEER: &str = "Endpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0";

/// A file with these lines beside the keys. The first line of `peer` is line 5 for an `interface` of one line.
fn file(interface: &str, peer: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\n{interface}\n[Peer]\n{peer}\nPublicKey = {}\n",
        key(1),
        key(2)
    )
}

fn fine(text: &str) -> (Tunnel, Vec<Note>) {
    parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn refused(text: &str) -> Error {
    parse(text.as_bytes())
        .err()
        .unwrap_or_else(|| panic!("{text}"))
}

#[test]
fn a_whole_file_is_read() {
    let more = format!(
        "{PEER}\nPresharedKey = {}\nPersistentKeepalive = 25",
        key(3)
    );
    let (t, notes) = fine(&file(&format!("{INTERFACE}\nMTU = 1380"), &more));
    assert_eq!(t.private_key.bytes(), &raw(1));
    assert_eq!(t.public_key.bytes(), &raw(2));
    assert_eq!(t.preshared_key.unwrap().bytes(), &raw(3));
    assert_eq!(t.address, Ipv4Addr::new(10, 64, 1, 2));
    assert_eq!(t.endpoint.addr(), "192.0.2.7:51820".parse().unwrap());
    let dns: Vec<_> = t.dns.iter().map(|r| r.addr().to_string()).collect();
    assert_eq!(dns, ["10.64.0.1:53"]);
    assert_eq!(
        format!("{:?} {:?}", t.endpoint, t.dns),
        "Endpoint [Resolver]"
    );
    assert_eq!((t.mtu, t.keepalive), (1380, Some(25)));
    assert_eq!(notes, []);
}

#[test]
fn what_is_not_said_has_a_default() {
    let (t, notes) = fine(&file("Address = 10.64.1.2", PEER));
    assert_eq!((t.mtu, t.keepalive, t.preshared_key), (1420, None, None));
    assert!(t.dns.is_empty());
    assert_eq!(notes, [Note::NoDns]);
}

/// The forms providers and tools write.
#[test]
fn the_ways_a_file_is_written() {
    let plain = file(INTERFACE, PEER);
    let want = fine(&plain);
    let dense = plain.replace(" = ", "=");
    let forms = [
        format!("\u{feff}{plain}"),
        plain.replace('\n', "\r\n"),
        plain.replace(" = ", "\t =  "),
        dense.clone(),
        dense.trim_end().to_owned(),
        plain.replace('\n', "\n\n"),
        plain.replace('\n', " # Bärenfels, key = none [Peer]\n"),
        format!("# NAME = marble\n#PostUp = nothing\n{plain}"),
        plain
            .replace("[Interface]", "[INTERFACE]")
            .replace("[Peer]", "[peer]")
            .replace("PrivateKey", "privatekey")
            .replace("AllowedIPs", "ALLOWEDIPS"),
        plain.replace("0.0.0.0/0", "0.0.0.0/1, 128.0.0.0/1"),
        plain.replace("0.0.0.0/0", "0.0.0.0/1\nAllowedIPs = 128.0.0.0/1"),
        plain.replace(&key(2), &format!("{}\nPersistentKeepalive = 0", key(2))),
        plain.replace(&key(2), &format!("{}\nPersistentKeepalive = off", key(2))),
    ];
    for form in forms {
        assert_eq!(fine(&form), want, "{form}");
    }
    // The peer first
    let (interface, peer) = plain.split_at(plain.find("[Peer]").unwrap());
    assert_eq!(fine(&format!("{peer}{interface}")), want);
}

#[test]
fn lists_are_parted_as_the_tools_do() {
    let one = "Address = 10.64.1.2\nDNS = 10.64.0.1, 10.64.0.2, 10.64.0.3";
    let want = fine(&file(one, PEER));
    for dns in [
        "10.64.0.1 10.64.0.2\t10.64.0.3",
        "10.64.0.1,10.64.0.2 10.64.0.3 ,",
        ",10.64.0.1,,10.64.0.2,10.64.0.3",
    ] {
        let text = file(&format!("Address = 10.64.1.2,\nDNS = {dns}"), PEER);
        assert_eq!(fine(&text), want, "{dns}");
    }
    let peer = "Endpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0,";
    assert_eq!(fine(&file(one, peer)), want);
    let two = fine(&file(
        "Address = 10.64.1.2 10.64.1.3\nDNS = 10.64.0.1",
        PEER,
    ));
    assert_eq!(
        (two.0.address, two.1),
        (want.0.address, vec![Note::MoreAddresses])
    );
}

/// They are shown on one line, above a question.
#[test]
fn more_resolvers_than_eight_are_refused() {
    let dns = |n: usize| {
        let all: Vec<_> = (1..=n).map(|i| format!("10.64.0.{i}")).collect();
        parse(
            file(
                &format!(
                    "Address = 10.64.1.2\nDNS = {}, lan.example, fc00::1",
                    all.join(", ")
                ),
                PEER,
            )
            .as_bytes(),
        )
    };
    assert_eq!(dns(8).unwrap().0.dns.len(), 8);
    assert_eq!(
        dns(9),
        Err(Error {
            line: Some(4),
            why: Why::TooManyDns
        })
    );
    let lines = "DNS = 10.64.0.1\n".repeat(9);
    assert_eq!(
        refused(&file(&lines, PEER)),
        Error {
            line: Some(11),
            why: Why::TooManyDns
        }
    );
}

#[test]
fn a_preshared_key_of_zeros_is_none() {
    let line = format!("PresharedKey = {}", base64(&[0; 32]));
    let (t, notes) = fine(&file(INTERFACE, &format!("{PEER}\n{line}")));
    assert_eq!((t.preshared_key, notes), (None, vec![]));
    let twice = refused(&file(INTERFACE, &format!("{line}\n{line}")));
    assert_eq!(twice.why, Why::Twice("PresharedKey"));
    for empty in ["PresharedKey =", "PresharedKey = # none"] {
        let e = refused(&file(INTERFACE, empty));
        assert_eq!(e.why, Why::EmptyPresharedKey);
        assert!(e.to_string().contains("delete this line"));
    }
}

#[test]
fn a_relay_on_this_machine_is_said() {
    let (t, notes) = fine(&file(
        INTERFACE,
        "Endpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0",
    ));
    assert!(t.endpoint.addr().ip().is_loopback());
    assert_eq!(notes, [Note::LocalEndpoint]);
}

/// Such a line has the private key where the name of a key belongs.
#[test]
fn a_key_on_the_wrong_side_is_not_repeated() {
    for line in [
        format!("PrivateKey: {}", key(1)),
        key(1),
        format!("{}=", key(1)),
    ] {
        let e = refused(&format!("[Interface]\n{line}"));
        assert_eq!(
            e,
            Error {
                line: Some(2),
                why: Why::UnknownKey
            }
        );
    }
}

#[test]
fn ipv6_is_passed_over_and_said_once() {
    let text = file(
        "Address = fc00::2/128, 10.64.1.2/32\nDNS = 10.64.0.1,fc00::1",
        "Endpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0,::/0",
    );
    let (t, notes) = fine(&text);
    assert_eq!(notes, [Note::Ipv6]);
    assert_eq!((t, vec![]), fine(&file(INTERFACE, PEER)));
}

#[test]
fn what_sift_does_not_use_is_said() {
    let cases = [
        (
            "Address = 10.64.1.2, 10.64.1.3\nDNS = 10.64.0.1",
            Note::MoreAddresses,
        ),
        (
            "Address = 10.64.1.2\nAddress = 10.64.1.3\nDNS = 10.64.0.1",
            Note::MoreAddresses,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1, lan.example",
            Note::SearchDomain,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nMTU = 1421",
            Note::LargeMtu,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nListenPort = 51820",
            Note::SystemKey,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nExcludedApplications = com.example.a",
            Note::Apps,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nIncludedApplications = com.example.a, b",
            Note::Apps,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nTable = off",
            Note::SystemKey,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nFwMark = 0xca6c",
            Note::SystemKey,
        ),
        (
            "Address = 10.64.1.2\nDNS = 10.64.0.1\nSaveConfig = true",
            Note::SystemKey,
        ),
        ("Address = 10.64.1.2", Note::NoDns),
        ("Address = 10.64.1.2\nDNS =", Note::NoDns),
    ];
    for (interface, note) in cases {
        let (t, notes) = fine(&file(interface, PEER));
        assert_eq!(notes, [note], "{interface}");
        assert_eq!((t.address, t.mtu), (Ipv4Addr::new(10, 64, 1, 2), 1420));
    }
    let (t, _) = fine(&file("Address = 10.64.1.2\nDNS = 10.64.0.1, 9.9.9.9", PEER));
    assert_eq!(
        t.dns.iter().map(|r| *r.addr().ip()).collect::<Vec<_>>(),
        ["10.64.0.1", "9.9.9.9"].map(|a| a.parse::<Ipv4Addr>().unwrap())
    );
}

#[test]
fn commands_are_refused_wherever_they_stand() {
    for name in ["PreUp", "PostUp", "PreDown", "postdown"] {
        let line = format!("{name} = marble --drop %i");
        for text in [file(&line, PEER), file(INTERFACE, &line), line.clone()] {
            assert_eq!(refused(&text).why, Why::Hook, "{text}");
        }
    }
}

#[test]
fn values_out_of_bounds_are_refused() {
    let wrong = |interface: &str, peer: &str| match refused(&file(interface, peer)) {
        Error {
            line: Some(line),
            why: Why::Wrong { key, .. },
        } => (line, key),
        other => panic!("{other:?}"),
    };
    for address in [
        "10.64.1.2/33",
        "10.64.1.2/",
        "10.64.1.2/+8",
        "10.64.1.256",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "marble",
        "fc00::1/129",
    ] {
        assert_eq!(
            wrong(&format!("Address = {address}"), PEER),
            (3, "Address"),
            "{address}"
        );
    }
    for dns in [
        "127.0.0.1",
        "0.0.0.0",
        "10.64.0.256",
        "10.64.0.1/32",
        "a..b",
        "ä.example",
    ] {
        assert_eq!(wrong(&format!("DNS = {dns}"), PEER), (3, "DNS"), "{dns}");
    }
    for mtu in ["", "0", "575", "65536", "+1400", "0x500", "auto"] {
        assert_eq!(wrong(&format!("MTU = {mtu}"), PEER), (3, "MTU"), "{mtu}");
    }
    for seconds in ["", "-1", "65536", "on"] {
        let line = format!("PersistentKeepalive = {seconds}");
        assert_eq!(
            wrong("MTU = 576", &line),
            (5, "PersistentKeepalive"),
            "{seconds}"
        );
    }
    for allowed in [
        "0.0.0.0/33",
        "marble",
        "0.0.0.0/0,,",
        "0.0.0.0/0 ::/0",
        "::/129",
    ] {
        let line = format!("AllowedIPs = {allowed}");
        assert_eq!(wrong("MTU = 65535", &line), (5, "AllowedIPs"), "{allowed}");
    }
    for endpoint in [
        "",
        "192.0.2.7",
        "192.0.2.7:0",
        "192.0.2.7:65536",
        "192.0.2.256:51820",
        "0.0.0.0:51820",
        "255.255.255.255:51820",
        "marble.example",
        "marble.example:",
        "marble.example:x",
        "mar ble:1",
        ":51820",
    ] {
        let line = format!("Endpoint = {endpoint}");
        assert_eq!(wrong("MTU = 1280", &line), (5, "Endpoint"), "{endpoint}");
    }
}

#[test]
fn an_endpoint_must_be_an_ipv4_address() {
    for (endpoint, why) in [
        ("marble.example:51820", Why::EndpointName),
        ("gw_1.marble.example.:51820", Why::EndpointName),
        ("localhost:51820", Why::EndpointName),
        ("[2001:db8::1]:51820", Why::EndpointIpv6),
    ] {
        let e = refused(&file("MTU = 1420", &format!("Endpoint = {endpoint}")));
        assert_eq!(e, Error { line: Some(5), why }, "{endpoint}");
    }
}

#[test]
fn a_tunnel_must_carry_everything() {
    let allowed = |lines: &str| {
        let peer = format!("Endpoint = 192.0.2.7:51820\n{lines}");
        parse(file(INTERFACE, &peer).as_bytes()).map(|_| ())
    };
    for fine in [
        "AllowedIPs = 0.0.0.0/0",
        "AllowedIPs = 10.0.0.0/8, 0.0.0.0/0",
        "AllowedIPs = 192.0.0.0/2, 0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2",
        "AllowedIPs = 77.1.2.3/0",
    ] {
        assert_eq!(allowed(fine), Ok(()), "{fine}");
    }
    for part in [
        "",
        "AllowedIPs =",
        "AllowedIPs = ::/0",
        "AllowedIPs = 0.0.0.0",
        "AllowedIPs = 0.0.0.0/1",
        "AllowedIPs = 128.0.0.0/1",
        "AllowedIPs = 0.0.0.0/2, 128.0.0.0/1",
        "AllowedIPs = 10.0.0.0/8, 192.0.2.0/24",
    ] {
        assert_eq!(allowed(part), Err(error(Why::NotEverything)), "{part}");
    }
    // All but one address
    let all_but_the_last: Vec<_> = (1..=32)
        .map(|bits| {
            let first = u32::MAX.checked_shl(33 - bits).unwrap_or(0);
            format!("{}/{bits}", Ipv4Addr::from(first))
        })
        .collect();
    let lines = format!("AllowedIPs = {}", all_but_the_last.join(","));
    assert_eq!(allowed(&lines), Err(error(Why::NotEverything)));
    assert_eq!(allowed(&format!("{lines}, 255.255.255.255")), Ok(()));
    // One in the middle, 128.0.0.0
    let above: Vec<_> = (0..31)
        .map(|n| format!("{}/{}", Ipv4Addr::from((1 << 31) + (1 << n)), 32 - n))
        .collect();
    let lines = format!("AllowedIPs = 0.0.0.0/1, {}", above.join(","));
    assert_eq!(allowed(&lines), Err(error(Why::NotEverything)));
    assert_eq!(allowed(&format!("{lines}, 128.0.0.0")), Ok(()));
}

#[test]
fn only_a_real_key_is_taken() {
    let good = key(1);
    let odd_bits = {
        // The same 32 bytes to a careless reader: the last character has bits that mean nothing
        let mut c: Vec<_> = base64(&[7; 32]).into_bytes();
        c[42] += 1;
        String::from_utf8(c).unwrap()
    };
    assert_eq!(Key::parse(&good).unwrap().bytes(), &raw(1));
    for seed in 0..=255 {
        assert_eq!(Key::parse(&key(seed)).unwrap().bytes(), &raw(seed));
    }
    for bad in [
        "".into(),
        base64(&[1; 31]),
        base64(&[1; 33]),
        base64(&[1; 35]),
        base64(&[0; 32]),
        odd_bits,
        good.replace('=', ""),
        format!("{good}="),
        format!("{} {}", &good[..20], &good[20..]),
        format!("-{}", &good[1..]),
        "0123456789abcdef".repeat(4),
        "(put your key here)".into(),
    ] {
        assert!(Key::parse(&bad).is_none(), "{bad}");
        for name in ["PrivateKey", "PublicKey", "PresharedKey"] {
            if name == "PresharedKey" && (bad.is_empty() || bad == ZEROS) {
                // These mean something else, see a_preshared_key_of_zeros_is_none
                continue;
            }
            let text = match name {
                "PrivateKey" => format!("[Interface]\n{name} = {bad}"),
                _ => format!("[Peer]\n{name} = {bad}"),
            };
            let e = refused(&text);
            assert_eq!(e.line, Some(2));
            assert!(
                matches!(e.why, Why::Wrong { key, .. } if key == name),
                "{e:?}"
            );
        }
    }
}

#[test]
fn the_shape_of_the_file_is_held_to() {
    let whole = file(INTERFACE, PEER);
    let with = |more: &str| format!("{whole}{more}");
    let twice = |line: &str| format!("{line}\n{line}");
    let cases = [
        (with("[Peer]"), Why::SecondPeer),
        (with("[Interface]"), Why::Twice("[Interface]")),
        (with("[Marble]"), Why::UnknownSection),
        (with("[Peer"), Why::UnknownSection),
        (with("marble"), Why::NotALine),
        (with("; a comment of another kind"), Why::NotALine),
        (with("Marble = 1"), Why::UnknownKey),
        // Another protocol, which would never shake hands
        (file("Jc = 4", PEER), Why::UnknownKey),
        (with("MTU = 1400"), Why::Misplaced("Interface")),
        (file(PEER, ""), Why::Misplaced("Peer")),
        ("Address = 10.64.1.2".into(), Why::Misplaced("Interface")),
        (
            with(&format!("PublicKey = {}", key(4))),
            Why::Twice("PublicKey"),
        ),
        (with(PEER), Why::Twice("Endpoint")),
        (file(&twice("MTU = 1400"), PEER), Why::Twice("MTU")),
        (
            file(INTERFACE, &twice("PersistentKeepalive = 0")),
            Why::Twice("PersistentKeepalive"),
        ),
        (
            file(&format!("PrivateKey = {}", key(1)), PEER),
            Why::Twice("PrivateKey"),
        ),
        (
            with(&twice(&format!("PresharedKey = {}", key(4)))),
            Why::Twice("PresharedKey"),
        ),
    ];
    for (text, why) in cases {
        let e = refused(&text);
        assert!(e.line.is_some());
        assert_eq!(e.why, why, "{text}");
    }
}

#[test]
fn what_is_missing_is_named() {
    let whole = file(INTERFACE, PEER);
    let without = |name: &str| -> String {
        whole
            .lines()
            .filter(|l| !l.starts_with(name))
            .flat_map(|l| [l, "\n"])
            .collect()
    };
    for (name, why) in [
        ("PrivateKey", Why::Missing("PrivateKey")),
        ("Address", Why::Missing("Address")),
        ("PublicKey", Why::Missing("PublicKey")),
        ("Endpoint", Why::Missing("Endpoint")),
        ("AllowedIPs", Why::NotEverything),
    ] {
        assert_eq!(refused(&without(name)), error(why));
    }
    assert_eq!(refused("").why, Why::Missing("PrivateKey"));
    assert_eq!(
        refused(&file("Address =", PEER)).why,
        Why::Missing("Address")
    );
    let (interface, _) = whole.split_once("[Peer]").unwrap();
    assert_eq!(refused(interface).why, Why::Missing("[Peer]"));
    let v6 = file("Address = fc00::2/128", PEER);
    assert_eq!(refused(&v6).why, Why::OnlyIpv6);
}

/// Notepad and the older PowerShell write UTF-16.
#[test]
fn utf16_is_read_with_its_mark_in_front() {
    let text = format!("# Bärenfels \u{1f33f}\n{}", file(INTERFACE, PEER));
    let units: Vec<u16> = iter::once(0xfeff).chain(text.encode_utf16()).collect();
    let little: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    let big: Vec<u8> = units.iter().flat_map(|u| u.to_be_bytes()).collect();
    for form in [&little, &big] {
        assert_eq!(parse(form).unwrap(), fine(&text));
        assert!(parse(&form[2..]).is_err());
        // Cut off in the middle of a character
        assert_eq!(parse(&form[..form.len() - 1]), Err(error(Why::NotText)));
    }
    let half_a_pair = [0xff, 0xfe, 0x3c, 0xd8, b'a', 0];
    assert_eq!(parse(&half_a_pair), Err(error(Why::NotText)));
    assert_eq!(
        parse(&[0xff, 0xfe]).unwrap_err().why,
        Why::Missing("PrivateKey")
    );
}

/// The largest text three bytes can take for two, so the memory never moves.
#[test]
fn text_made_utf8_stays_where_it_is() {
    let bytes: Vec<u8> = iter::once(0xfeffu16)
        .chain(iter::repeat_n(0x20ac, 500))
        .flat_map(u16::to_le_bytes)
        .collect();
    let out = utf16(&bytes).unwrap().unwrap();
    assert_eq!((out.len(), out.capacity()), (1500, 1500));
}

#[test]
fn other_text_forms_are_refused() {
    // An older Windows encoding
    let old = [&b"# B\xe4renfels\n"[..], file(INTERFACE, PEER).as_bytes()].concat();
    for bytes in [&old[..], &[0xff; 40]] {
        let e = parse(bytes).unwrap_err();
        assert_eq!(e, error(Why::NotText));
        assert!(e.to_string().contains("encoding UTF-8"));
    }
}

/// Damages a file in every place in several ways. Whatever comes of it, no word shown holds a part of a key or a
/// character that moves a terminal's cursor.
#[test]
fn nothing_shown_holds_a_part_of_the_file() {
    let keys = [1, 2, 3].map(key);
    let whole = file(
        &format!("{INTERFACE}\nMTU = 1380"),
        &format!("{PEER}\nPresharedKey = {}", keys[2]),
    );
    let mut refusals = 0;
    for at in 0..whole.len() {
        for new in ["", "=", "\n", "\u{1b}[31m", "[", "#", "\u{202e}"] {
            for skip in [0, 1, 9] {
                let end = (at + skip).min(whole.len());
                let text = format!("{}{new}{}", &whole[..at], &whole[end..]);
                let shown = match parse(text.as_bytes()) {
                    Ok((t, notes)) => {
                        let notes: String = notes.iter().map(|n| format!("{n} ")).collect();
                        format!("{t:?} {notes}")
                    }
                    Err(e) => {
                        refusals += 1;
                        format!("{e} {e:?}")
                    }
                };
                assert!(!shown.contains(|c: char| !c.is_ascii() || c.is_control()));
                for k in &keys {
                    let parts = (0..=k.len() - 8).map(|i| &k[i..i + 8]);
                    assert!(!parts.into_iter().any(|p| shown.contains(p)), "{shown}");
                }
            }
        }
    }
    assert!(refusals > 1_000);
}

#[test]
fn debug_shows_no_key() {
    let (t, _) = fine(&file(INTERFACE, PEER));
    let shown = format!("{:?}", t.private_key);
    assert_eq!(shown, "Key(32 bytes)");
    let bytes = format!("{:?}", raw(1));
    assert!(!format!("{t:?}").contains(bytes.trim_matches(['[', ']'])));
}

#[test]
fn every_message_is_plain_text() {
    let whys = [
        Why::NotText,
        Why::NotALine,
        Why::UnknownSection,
        Why::UnknownKey,
        Why::Misplaced("Peer"),
        Why::Hook,
        Why::Twice("MTU"),
        Why::SecondPeer,
        Why::Wrong {
            key: "MTU",
            want: "a number",
        },
        Why::EndpointName,
        Why::EndpointIpv6,
        Why::Missing("PublicKey"),
        Why::OnlyIpv6,
        Why::NotEverything,
    ];
    for why in whys {
        let text = Error { line: Some(3), why }.to_string();
        assert!(
            text.starts_with("line 3: ") && !text.contains("  "),
            "{text}"
        );
    }
    let name = error(Why::EndpointName).to_string();
    assert!(name.contains("Look up its IPv4 address yourself"));
}
