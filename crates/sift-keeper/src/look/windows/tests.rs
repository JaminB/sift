use super::*;
use sift_core::routes::{Seen, look};

fn card(index: u32, kind: u32, medium: i32, hardware: bool, about: &str) -> Interface {
    Interface {
        index,
        kind,
        medium,
        hardware,
        up: true,
        about: about.to_owned(),
    }
}

fn way(first: [u8; 4], bits: u8, interface: u32, cost: u32) -> Way {
    Way {
        first: first.into(),
        bits,
        interface,
        cost,
    }
}

const fn rule(interface: u32, cost: u32) -> Rule {
    Rule {
        interface,
        cost,
        no_default: false,
    }
}

const RULES: [Rule; 4] = [rule(1, 75), rule(4, 25), rule(9, 5), rule(12, 5000)];

/// Loopback 1, a card 4 with the default route, and `other`, which has index 9.
fn seen(other: Interface, routes: &[Way]) -> Option<Seen> {
    by(&RULES, other, routes)
}

fn by(rules: &[Rule], other: Interface, routes: &[Way]) -> Option<Seen> {
    let cards = [
        card(1, 24, 0, false, "Software Loopback Interface 1"),
        card(4, 6, 0, true, "Очень быстрый сетевой адаптер"),
        // What sits on top of a card has rows of its own
        card(30, 6, 0, false, "Filter-0000"),
        other,
    ];
    let home = [
        way([127, 0, 0, 0], 8, 1, 256),
        way([0; 4], 0, 4, 0),
        way([192, 168, 1, 0], 24, 4, 256),
    ];
    let routes = [&home, routes].concat();
    lists(&cards, &routes, rules).map(|(cards, routes)| look(&cards, &routes))
}

fn wintun() -> Interface {
    card(9, 53, 19, false, "Invented Tunnel")
}

const DEFAULT: Way = Way {
    first: std::net::Ipv4Addr::UNSPECIFIED,
    bits: 0,
    interface: 9,
    cost: 0,
};

#[test]
fn a_vpn_is_seen_by_its_default_route_or_both_halves() {
    assert_eq!(seen(wintun(), &[]), Some(Seen::NotSeen));
    assert_eq!(seen(wintun(), &[DEFAULT]), Some(Seen::On));
    let halves = [way([0; 4], 1, 9, 9000), way([128, 0, 0, 0], 1, 9, 9000)];
    assert_eq!(seen(wintun(), &halves), Some(Seen::On));
    let own = [way([100, 64, 0, 0], 10, 9, 0)];
    assert_eq!(seen(wintun(), &own), Some(Seen::NotSeen));
    let down = Interface {
        up: false,
        ..wintun()
    };
    assert_eq!(seen(down, &[DEFAULT]), Some(Seen::NotSeen));
}

/// Windows lists the default route of such a card and does not use it.
#[test]
fn a_card_whose_default_routes_are_off_has_only_its_others() {
    let off = |card| {
        RULES.map(|rule| Rule {
            no_default: rule.interface == card,
            ..rule
        })
    };
    assert_eq!(by(&off(9), wintun(), &[DEFAULT]), Some(Seen::NotSeen));
    // What a VPN does that lets nothing by it
    let dear = [way([0; 4], 0, 9, 9000)];
    assert_eq!(by(&off(4), wintun(), &dear), Some(Seen::On));
    assert_eq!(seen(wintun(), &dear), Some(Seen::NotSeen));
    let halves = [way([0; 4], 1, 9, 0), way([128, 0, 0, 0], 1, 9, 0)];
    assert_eq!(by(&off(9), wintun(), &halves), Some(Seen::On));
}

/// The route alone says 0 for both.
#[test]
fn the_cost_of_the_card_counts() {
    let dearer = way([0; 4], 0, 9, 21);
    assert_eq!(seen(wintun(), &[dearer]), Some(Seen::NotSeen));
    let cheaper = way([0; 4], 0, 9, 19);
    assert_eq!(seen(wintun(), &[cheaper]), Some(Seen::On));
    // A card whose cost is not listed
    assert_eq!(seen(wintun(), &[way([0; 4], 0, 77, 0)]), None);
}

#[test]
fn virtual_cards_are_no_vpn() {
    let switch = || card(9, 6, 0, false, "Hyper-V Virtual Ethernet Adapter");
    // WSL's network, and a switch that all of the machine goes through
    let wsl = [way([172, 28, 0, 0], 20, 9, 0)];
    assert_eq!(seen(switch(), &wsl), Some(Seen::NotSeen));
    assert_eq!(seen(switch(), &[DEFAULT]), Some(Seen::NotKnown));
    // The VPNs built into Windows, and a line at home
    let ppp = card(9, 23, 3, false, "Пример");
    assert_eq!(seen(ppp, &[DEFAULT]), Some(Seen::NotKnown));
}

#[test]
fn the_kinds_of_cards() {
    for (wire, medium, hardware, about, want) in [
        (6, 0, true, "Kabel", Kind::Plain),
        (244, 9, false, "", Kind::Plain),
        (71, 16, true, "無線", Kind::Plain),
        (71, 16, false, "Wi-Fi Direct", Kind::Unclear),
        (243, 9, true, "", Kind::Plain),
        (24, 17, false, "", Kind::Idle),
        (53, 19, false, "", Kind::Tunnel),
        (53, 0, false, "", Kind::Unclear),
        (6, 0, false, "TAP-Windows Adapter V9 #2", Kind::Tunnel),
        // The driver's name says it, not a word somewhere in it
        (6, 0, false, "VPN TAP-", Kind::Unclear),
        (6, 0, true, "TAP-", Kind::Plain),
        (131, 15, false, "", Kind::Unclear),
    ] {
        assert_eq!(
            kind(&card(9, wire, medium, hardware, about)),
            want,
            "{wire}"
        );
    }
}
