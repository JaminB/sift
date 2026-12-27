use super::*;
use sift_core::routes::{Seen, look};

fn a_card(id: u16, wire: u8, flags: u32, name: &str) -> Vec<u8> {
    let mut message = vec![0; 112];
    message[2..4].copy_from_slice(&[5, 0xe]);
    message[8..12].copy_from_slice(&flags.to_ne_bytes());
    message[12..14].copy_from_slice(&id.to_ne_bytes());
    message[16] = wire;
    message.extend_from_slice(name.as_bytes());
    let len = message.len() as u16;
    message[..2].copy_from_slice(&len.to_ne_bytes());
    message
}

/// `addresses` as the kernel writes them, for the bits of `there`.
fn a_route(card: u16, flags: u32, there: u32, addresses: &[&[u8]]) -> Vec<u8> {
    let mut message = vec![0; 92];
    message[2..4].copy_from_slice(&[5, 4]);
    message[4..6].copy_from_slice(&card.to_ne_bytes());
    message[8..12].copy_from_slice(&flags.to_ne_bytes());
    message[12..16].copy_from_slice(&there.to_ne_bytes());
    for address in addresses {
        message.extend_from_slice(address);
        message.resize(message.len().next_multiple_of(4), 0);
    }
    let len = message.len() as u16;
    message[..2].copy_from_slice(&len.to_ne_bytes());
    message
}

fn address(ip: [u8; 4]) -> Vec<u8> {
    [&[16, 2, 0, 0][..], &ip, &[0; 8]].concat()
}

/// A gateway that is a card and no address.
const LINK: [u8; 20] = [20; 20];
/// A mask of no bits is 4 zeros.
const NONE: [u8; 4] = [0; 4];
const UP: u32 = 0x803;
const SCOPED: u32 = UP | 0x100_0000;

fn default(card: u16, flags: u32) -> Vec<u8> {
    a_route(card, flags, 7, &[&address([0; 4]), &LINK, &NONE])
}

fn half(card: u16, first: u8) -> Vec<u8> {
    a_route(
        card,
        UP,
        7,
        &[&address([first, 0, 0, 0]), &LINK, &[5, 0, 0, 0, 0x80]],
    )
}

fn seen(vpn: Vec<u8>, routes: &[Vec<u8>]) -> Option<Seen> {
    let cards = [
        a_card(1, 0x18, 0x8049, "lo0"),
        a_card(4, 6, 0x8863, "en0"),
        vpn,
        // Another kind of message, as for an address of a card
        vec![8, 0, 5, 0xc, 0, 0, 0, 0],
    ];
    let local = a_route(1, UP | 4, 3, &[&address([127, 0, 0, 1]), &LINK]);
    let routes = [&[local], routes].concat().concat();
    lists(&cards.concat(), &routes).map(|(cards, routes)| look(&cards, &routes))
}

fn utun() -> Vec<u8> {
    a_card(9, 1, 0x8051, "utun4")
}

#[test]
fn a_vpn_is_seen_by_its_default_route_or_both_halves() {
    let home = default(4, UP);
    assert_eq!(
        seen(utun(), std::slice::from_ref(&home)),
        Some(Seen::NotSeen)
    );
    let on = [default(9, UP), default(4, SCOPED)];
    assert_eq!(seen(utun(), &on), Some(Seen::On));
    let halves = [home.clone(), half(9, 0), half(9, 128)];
    assert_eq!(seen(utun(), &halves), Some(Seen::On));
    // Its own network only, with a mask of 10 bits
    let mask = [6, 0, 0, 0, 0xff, 0xc0];
    let own = a_route(9, UP, 7, &[&address([100, 64, 0, 0]), &LINK, &mask]);
    assert_eq!(seen(utun(), &[home.clone(), own]), Some(Seen::NotSeen));
    // Dropped, switched off, and nothing at all
    for drops in [8, 0x1000] {
        let dropped = [default(9, UP | drops)];
        assert_eq!(seen(utun(), &dropped), Some(Seen::NotKnown));
    }
    assert_eq!(
        seen(utun(), &[home, default(9, UP & !1)]),
        Some(Seen::NotSeen)
    );
    assert_eq!(seen(utun(), &[]), Some(Seen::NotKnown));
}

#[test]
fn what_kind_of_card_it_is_never_follows_from_its_name() {
    for (wire, flags, want) in [
        (6, 0x41, Kind::Plain),
        (0xd1, 0x41, Kind::Plain),
        (0x18, 0x41, Kind::Idle),
        (1, 0x51, Kind::Tunnel),
        (1, 0x41, Kind::Unclear),
        (0x17, 0x51, Kind::Unclear),
        (1, 0x50, Kind::Down),
        (1, 0x11, Kind::Idle),
    ] {
        assert_eq!(kind(wire, flags), want);
    }
    for name in ["utun0", "en0", "接続"] {
        let ether = a_card(9, 6, 0x8863, name);
        assert_eq!(seen(ether, &[default(9, UP)]), Some(Seen::NotSeen));
    }
}

#[test]
fn an_answer_that_is_not_understood_is_none() {
    let cards = utun();
    let routes = [default(9, UP), half(9, 128)].concat();
    assert!(lists(&cards, &routes).is_some());
    let first = default(9, UP).len();
    for len in (1..routes.len()).filter(|len| *len != first) {
        assert!(lists(&cards, &routes[..len]).is_none(), "{len}");
    }
    for len in 1..cards.len() {
        assert!(lists(&cards[..len], &routes).is_none(), "{len}");
    }
    for at in 0..routes.len() {
        for value in [0, 1, 7, 0x80, 0xff] {
            let mut odd = routes.clone();
            odd[at] = value;
            if let Some((cards, routes)) = lists(&cards, &odd) {
                look(&cards, &routes);
            }
        }
    }
    // A mask with a hole, and a destination that says nothing of its length
    let hole = a_route(
        9,
        UP,
        7,
        &[&address([9, 0, 0, 0]), &LINK, &[7, 0, 0, 0, 255, 0, 255]],
    );
    assert!(lists(&cards, &hole).is_none());
    let bare = a_route(9, UP, 3, &[&address([9, 0, 0, 0]), &LINK]);
    assert!(lists(&cards, &bare).is_none());
}
