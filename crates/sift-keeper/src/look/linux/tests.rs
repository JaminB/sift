use super::*;
use sift_core::routes::{Seen, look};

type Attribute<'a> = (u16, &'a [u8]);

fn attribute((kind, bytes): &Attribute) -> Vec<u8> {
    let len = (bytes.len() + 4) as u16;
    let mut out = [&len.to_ne_bytes()[..], &kind.to_ne_bytes(), bytes].concat();
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn message(kind: u16, flags: u16, head: &[u8], attributes: &[Attribute]) -> Vec<u8> {
    let body = [
        head.to_vec(),
        attributes.iter().flat_map(attribute).collect(),
    ]
    .concat();
    let len = (16 + body.len()) as u32;
    let zeros = [0; 8];
    let parts = [
        &len.to_ne_bytes()[..],
        &kind.to_ne_bytes(),
        &flags.to_ne_bytes(),
        &zeros,
        &body,
    ];
    parts.concat()
}

fn a_card(id: u32, wire: u16, flags: u32, driver: Option<&str>, name: &str) -> Vec<u8> {
    let mut head = [0; 16];
    head[2..4].copy_from_slice(&wire.to_ne_bytes());
    head[4..8].copy_from_slice(&id.to_ne_bytes());
    head[8..12].copy_from_slice(&flags.to_ne_bytes());
    let driver = driver.map(|d| attribute(&(1, format!("{d}\0").as_bytes())));
    let name = format!("{name}\0");
    let mut about = vec![(3, name.as_bytes())];
    // As the kernel marks one that holds others
    about.extend(driver.iter().map(|d| (18 | 0x8000, &d[..])));
    message(16, 2, &head, &about)
}

const MAIN: u32 = 254;

fn a_route(kind: u8, to: [u8; 4], bits: u8, table: u32, more: &[Attribute]) -> Vec<u8> {
    let head = [2, bits, 0, 0, table as u8, 0, 0, kind, 0, 0, 0, 0];
    let table = table.to_ne_bytes();
    let mut about = vec![(15, &table[..])];
    if bits > 0 {
        about.push((1, &to));
    }
    message(24, 2, &head, &[&about, more].concat())
}

fn via(to: [u8; 4], bits: u8, table: u32, card: u32) -> Vec<u8> {
    a_route(1, to, bits, table, &[(4, &card.to_ne_bytes())])
}

fn a_rule(action: u8, flags: u32, table: u32, more: &[(u16, u32)]) -> Vec<u8> {
    let head = [
        &[2, 0, 0, 0, table as u8, 0, 0, action][..],
        &flags.to_ne_bytes(),
    ]
    .concat();
    let table = table.to_ne_bytes();
    let none = u32::MAX.to_ne_bytes();
    let more: Vec<_> = more.iter().map(|(k, n)| (*k, n.to_ne_bytes())).collect();
    let mut about = vec![(15, &table[..])];
    if !more.iter().any(|(k, _)| *k == 14) {
        about.push((14, &none));
    }
    about.extend(more.iter().map(|(k, n)| (*k, &n[..])));
    message(32, 2, &head, &about)
}

/// The rules every Linux has.
fn usual(before: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut rules = vec![a_rule(1, 0, 255, &[])];
    rules.extend_from_slice(before);
    rules.extend([a_rule(1, 0, MAIN, &[]), a_rule(1, 0, 253, &[])]);
    rules
}

const DONE_NOW: [u8; 20] = {
    let mut done = [0; 20];
    done[0] = 20;
    done[4] = 3;
    done
};

struct Machine {
    cards: Vec<Vec<u8>>,
    routes: Vec<Vec<u8>>,
    rules: Vec<Vec<u8>>,
}

impl Machine {
    fn answers(&self) -> [Vec<u8>; 3] {
        [&self.cards, &self.routes, &self.rules]
            .map(|list| [&list.concat()[..], &DONE_NOW].concat())
    }

    fn lists(&self) -> Option<Lists> {
        read(&self.answers())
    }

    fn seen(&self) -> Option<Seen> {
        self.lists().map(|(cards, routes)| look(&cards, &routes))
    }
}

fn read(answers: &[Vec<u8>; 3]) -> Option<Lists> {
    lists(|request| {
        let len = u32::from_ne_bytes(request[..4].try_into().unwrap());
        assert_eq!(len as usize, request.len());
        Some(
            answers[match request[4] {
                18 => 0,
                26 => 1,
                34 => 2,
                _ => panic!("another question"),
            }]
            .clone(),
        )
    })
}

const ON: u32 = 0x1_1043;
const NOARP: u32 = 0x1_00d1;

/// Loopback 1, a card 2 with the default route, and the VPN's card 3.
fn machine(vpn: Vec<u8>, routes: &[Vec<u8>], rules: &[Vec<u8>]) -> Machine {
    let usual_routes = [
        a_route(2, [127, 0, 0, 1], 32, 255, &[(4, &1u32.to_ne_bytes())]),
        via([0; 4], 0, MAIN, 2),
        via([192, 168, 1, 0], 24, MAIN, 2),
    ];
    Machine {
        cards: vec![
            a_card(1, 772, 0x1_0049, None, "lo"),
            a_card(2, 1, ON, None, "enp3s0"),
            vpn,
        ],
        routes: [&usual_routes, routes].concat(),
        rules: usual(rules),
    }
}

fn wireguard() -> Vec<u8> {
    a_card(3, 65534, NOARP, Some("wireguard"), "wg0")
}

/// `wg-quick` with `AllowedIPs = 0.0.0.0/0`, and NetworkManager likewise.
fn quick() -> [Vec<u8>; 2] {
    const MARK: u32 = 51820;
    [
        a_rule(1, 0, MAIN, &[(14, 0)]),
        a_rule(1, 2, MARK, &[(10, MARK), (16, u32::MAX)]),
    ]
}

#[test]
fn a_vpn_in_a_table_of_its_own_is_seen() {
    let on = machine(wireguard(), &[via([0; 4], 0, 51820, 3)], &quick());
    assert_eq!(on.seen(), Some(Seen::On));
    // The rules without the route, and the route without the rules
    let gone = machine(wireguard(), &[], &quick());
    assert_eq!(gone.seen(), Some(Seen::NotSeen));
    let gone = machine(wireguard(), &[via([0; 4], 0, 51820, 3)], &[]);
    assert_eq!(gone.seen(), Some(Seen::NotSeen));
}

#[test]
fn openvpn_with_its_two_halves_is_seen() {
    let halves = [via([0; 4], 1, MAIN, 3), via([128, 0, 0, 0], 1, MAIN, 3)];
    let tun = |flags| a_card(3, 65534, flags, Some("tun"), "tun0");
    assert_eq!(machine(tun(NOARP), &halves, &[]).seen(), Some(Seen::On));
    // The program is gone and left its card there; the card is switched off
    let idle = machine(tun(NOARP & !0x40), &halves, &[]);
    assert_eq!(idle.seen(), Some(Seen::NotKnown));
    let down = machine(tun(NOARP & !1), &halves, &[]);
    assert_eq!(down.seen(), Some(Seen::NotSeen));
}

/// Its rules pass over its own marked packets, and its table holds only its network.
#[test]
fn a_network_of_ones_own_is_not_a_vpn_for_sift() {
    let marked = [(10, 0x80000), (16, 0xff0000)];
    let rules = [
        a_rule(1, 0, MAIN, &marked),
        a_rule(7, 0, 0, &marked),
        a_rule(1, 0, 52, &[]),
    ];
    let own = a_route(1, [100, 64, 0, 0], 10, 52, &[(4, &3u32.to_ne_bytes())]);
    let card = || a_card(3, 65534, NOARP, Some("tun"), "tailscale0");
    let off = machine(card(), std::slice::from_ref(&own), &rules);
    assert_eq!(off.seen(), Some(Seen::NotSeen));
    // As an exit node
    let on = machine(card(), &[own, via([0; 4], 0, 52, 3)], &rules);
    assert_eq!(on.seen(), Some(Seen::On));
}

#[test]
fn what_kind_of_card_it_is_never_follows_from_its_name() {
    for name in ["wg0", "vpn", "Удалённая работа", "イーサネット", ""] {
        let card = a_card(3, 1, ON, Some("bridge"), name);
        let bridge = machine(
            card,
            &[via([0; 4], 1, MAIN, 3), via([128, 0, 0, 0], 1, MAIN, 3)],
            &[],
        );
        assert_eq!(bridge.seen(), Some(Seen::NotSeen), "{name}");
    }
    for (driver, wire, want) in [
        ("wireguard", 65534, Kind::Tunnel),
        ("tun", 65534, Kind::Tunnel),
        ("ovpn", 65534, Kind::Tunnel),
        ("ovpn-dco", 65534, Kind::Tunnel),
        ("xfrm", 65534, Kind::Tunnel),
        // Ethernet for another machine or a bridge
        ("tun", 1, Kind::Unclear),
        ("", 1, Kind::Plain),
        ("bridge", 1, Kind::Plain),
        ("vlan", 1, Kind::Plain),
        ("veth", 1, Kind::Unclear),
        ("dummy", 1, Kind::Unclear),
        ("ppp", 512, Kind::Unclear),
        ("", 512, Kind::Unclear),
        ("", 519, Kind::Unclear),
        ("", 772, Kind::Idle),
        ("wireguard2", 65534, Kind::Unclear),
    ] {
        assert_eq!(kind(wire, 0x41, driver.as_bytes()), want, "{driver} {wire}");
        assert_eq!(kind(wire, 0x40, driver.as_bytes()), Kind::Down);
        assert_eq!(kind(wire, 1, driver.as_bytes()), Kind::Idle);
    }
}

#[test]
fn a_rule_that_depends_on_something_else_leaves_it_not_known() {
    let with = |rule: Vec<u8>| machine(wireguard(), &[via([0; 4], 0, 7, 3)], &[rule]).seen();
    let raw = |head: [u8; 8], flags: u32, about: &[Attribute]| {
        let head = [&head[..], &flags.to_ne_bytes()].concat();
        message(32, 2, &head, about)
    };
    let all = [2, 0, 0, 0, 7, 0, 0, 1];
    assert_eq!(with(raw(all, 0, &[])), Some(Seen::On));
    assert_eq!(with(raw(all, 0, &[(3, b"lo\0")])), Some(Seen::On));
    // From another machine, tied to a card, a kind of service
    assert_eq!(with(raw(all, 0, &[(3, b"docker0\0")])), Some(Seen::NotSeen));
    assert_eq!(with(raw(all, 0, &[(17, b"wg0\0")])), Some(Seen::NotSeen));
    let service = [2, 0, 0, 4, 7, 0, 0, 1];
    assert_eq!(with(raw(service, 0, &[])), Some(Seen::NotSeen));
    // Not those: everybody else
    assert_eq!(with(raw(all, 2, &[(3, b"docker0\0")])), Some(Seen::On));
    // An account, a port, another rule
    let account = [0u8; 8];
    assert_eq!(with(raw(all, 0, &[(20, &account)])), None);
    assert_eq!(with(raw(all, 2, &[(20, &account), (17, b"wg0\0")])), None);
    assert_eq!(with(raw(all, 0, &[(24, &[0; 4])])), None);
    // A prefix without its address
    assert_eq!(with(raw([2, 0, 32, 0, 7, 0, 0, 1], 0, &[])), None);
    assert_eq!(with(raw([2, 8, 0, 0, 7, 0, 0, 1], 0, &[])), None);
    assert_eq!(
        with(raw([2, 0, 0, 0, 0, 0, 0, 2], 0, &[(4, &[0; 4])])),
        None
    );
    // An account whose rule does not fit for another reason
    let other = [(20, &account[..]), (17, b"wg0\0")];
    assert_eq!(with(raw(all, 0, &other)), Some(Seen::NotSeen));
    // No table is asked, or the packet is dropped
    assert_eq!(
        with(raw([2, 0, 0, 0, 0, 0, 0, 3], 0, &[])),
        Some(Seen::NotSeen)
    );
    assert_eq!(
        with(raw([2, 0, 0, 0, 0, 0, 0, 7], 0, &[])),
        Some(Seen::NotKnown)
    );
}

/// A rule for packets to (1) or from (2) a prefix.
fn for_prefix(which: u16, first: [u8; 4], bits: u8, action: u8, flags: u32, table: u8) -> Vec<u8> {
    let mut head = [2, 0, 0, 0, table, 0, 0, action, 0, 0, 0, 0];
    head[usize::from(which)] = bits;
    head[8..].copy_from_slice(&flags.to_ne_bytes());
    message(32, 2, &head, &[(which, &first)])
}

const TO: u16 = 1;
const FROM: u16 = 2;
const NOT: u32 = 2;

#[test]
fn a_rule_for_some_receivers_counts_for_them() {
    let home = 254;
    // The VPN has the default route of the main table, before that of the home network
    let vpn = a_route(1, [0; 4], 0, 7, &[(4, &3u32.to_ne_bytes())]);
    let own = via([8, 1, 0, 0], 16, 7, 2);
    let with = |rules: &[Vec<u8>]| {
        let rules = [rules, &[a_rule(1, 0, 7, &[])]].concat();
        machine(wireguard(), std::slice::from_ref(&vpn), &rules).seen()
    };
    assert_eq!(with(&[]), Some(Seen::On));
    // The home network, whatever is done with it
    let private = |action| for_prefix(TO, [192, 168, 0, 0], 16, action, 0, home);
    for action in [1, 2, 3, 7] {
        assert_eq!(with(&[private(action)]), Some(Seen::On), "{action}");
    }
    // As much as may be left out, and twice that
    let some = |bits| for_prefix(TO, [9, 8, 0, 0], bits, 1, 0, home);
    assert_eq!(with(&[some(16)]), Some(Seen::On));
    assert_eq!(with(&[some(15)]), Some(Seen::NotKnown));
    assert_eq!(
        with(&[for_prefix(TO, [128, 0, 0, 0], 1, 1, 0, home)]),
        Some(Seen::NotKnown)
    );
    let dropped = for_prefix(TO, [9, 0, 0, 0], 8, 7, 0, 0);
    assert_eq!(with(&[dropped]), Some(Seen::NotKnown));
    // All but some
    let all_but = |first, bits| for_prefix(TO, first, bits, 1, NOT, home);
    assert_eq!(with(&[all_but([192, 168, 0, 0], 16)]), Some(Seen::NotSeen));
    assert_eq!(with(&[all_but([0; 4], 1)]), Some(Seen::NotKnown));

    // Inside the prefix the table goes by the most exact route, as ever: here a part of it stays at home
    let only = |routes: &[Vec<u8>], bits| {
        let rule = for_prefix(TO, [8, 0, 0, 0], bits, 1, 0, 7);
        machine(wireguard(), routes, &[rule]).lists().unwrap().1
    };
    let routes = only(&[vpn.clone(), own.clone()], 8);
    let of_seven: Vec<_> = routes.iter().filter(|r| r.turn == 1).collect();
    assert_eq!(of_seven.len(), 2);
    assert!(
        of_seven
            .iter()
            .any(|r| (r.first.octets(), r.bits, r.to) == ([8, 0, 0, 0], 8, To::Card(3)))
    );
    assert!(
        of_seven
            .iter()
            .any(|r| (r.first.octets(), r.bits, r.to) == ([8, 1, 0, 0], 16, To::Card(2)))
    );
    // Two of the table hold the whole prefix, and only the more exact one counts
    let wide = via([8, 0, 0, 0], 7, 7, 2);
    let routes = only(&[vpn.clone(), wide], 8);
    let of_seven: Vec<_> = routes.iter().filter(|r| r.turn == 1).collect();
    assert_eq!(of_seven.len(), 1);
    assert_eq!((of_seven[0].bits, of_seven[0].to), (8, To::Card(2)));
}

/// Each rule brings in its table anew.
#[test]
fn a_table_that_many_rules_ask_has_a_limit() {
    let many: Vec<_> = (0..1u32 << 10)
        .map(|n| via((0x0900_0000 + n).to_be_bytes(), 32, 7, 3))
        .collect();
    let with = |rules| machine(wireguard(), &many, &vec![a_rule(1, 0, 7, &[]); rules]);
    let (_, routes) = with(255).lists().unwrap();
    assert!(routes.len() > 255 << 10);
    assert!(with(257).lists().is_none());
}

#[test]
fn a_rule_for_a_sender_counts_only_if_it_can_be_this_machine() {
    let with = |rule| {
        let vpn = [
            via([0; 4], 0, 7, 3),
            a_route(2, [10, 9, 0, 2], 32, 255, &[(4, &[3, 0, 0, 0])]),
        ];
        machine(wireguard(), &vpn, &[rule, a_rule(1, 0, 7, &[])]).seen()
    };
    // Containers and other machines behind this one
    let from = |first, bits, flags| for_prefix(FROM, first, bits, 1, flags, 254);
    assert_eq!(with(from([172, 17, 0, 0], 16, 0)), Some(Seen::On));
    // Everybody but them
    assert_eq!(with(from([172, 17, 0, 0], 16, NOT)), Some(Seen::NotSeen));
    // An address of this machine, or a network it is in
    assert_eq!(with(from([10, 9, 0, 2], 32, 0)), None);
    assert_eq!(with(from([10, 9, 0, 0], 24, 0)), None);
    assert_eq!(with(from([10, 9, 0, 2], 32, NOT)), None);
}

/// A packet of Sift's has the mark 0.
#[test]
fn a_mark_is_compared_under_its_mask() {
    let with = |more: &[(u16, u32)]| {
        machine(
            wireguard(),
            &[via([0; 4], 0, 7, 3)],
            &[a_rule(1, 0, 7, more)],
        )
        .seen()
    };
    assert_eq!(with(&[(10, 5)]), Some(Seen::NotSeen));
    assert_eq!(with(&[(10, 5), (16, 4)]), Some(Seen::NotSeen));
    assert_eq!(with(&[(10, 5), (16, 8)]), Some(Seen::On));
    assert_eq!(with(&[(10, 0), (16, 255)]), Some(Seen::On));
}

#[test]
fn every_address_is_in_a_prefix_or_beside_it() {
    for (first, bits) in [
        ([192, 168, 1, 77], 32),
        ([8, 0, 0, 0], 7),
        ([128, 0, 0, 0], 1),
        ([0; 4], 0),
    ] {
        let area = Area::new(first.into(), bits);
        let all = [area.others(), vec![area]].concat();
        let sum: u64 = all.iter().map(|a| 1u64 << (32 - a.bits)).sum();
        assert_eq!(sum, 1 << 32);
        for (n, a) in all.iter().enumerate() {
            assert!(all[n + 1..].iter().all(|b| !a.holds(*b) && !b.holds(*a)));
        }
    }
    assert!(Area::new([10, 1, 2, 3].into(), 8) == Area::new([10, 0, 0, 0].into(), 8));
    assert!(Area::new([10, 0, 0, 1].into(), 200) == Area::new([10, 0, 0, 1].into(), 32));
}

#[test]
fn every_form_of_route_is_read() {
    let hop = |card: u32| [&8u16.to_ne_bytes()[..], &[0, 0], &card.to_ne_bytes()].concat();
    let over = |cards: [u32; 2]| {
        let hops = cards.map(hop).concat();
        let route = a_route(1, [0; 4], 0, 9, &[(9, &hops), (6, &5u32.to_ne_bytes())]);
        machine(wireguard(), &[route], &[a_rule(1, 0, 9, &[])])
    };
    assert_eq!(over([3, 3]).seen(), Some(Seen::On));
    assert_eq!(over([2, 3]).seen(), Some(Seen::NotKnown));
    let (_, routes) = over([2, 3]).lists().unwrap();
    assert_eq!(routes.iter().filter(|r| r.cost == 5).count(), 2);

    let of = |kind| {
        machine(
            wireguard(),
            &[a_route(kind, [0; 4], 0, 9, &[])],
            &[a_rule(1, 0, 9, &[])],
        )
    };
    // Unreachable; asks the next table; one without a card is not understood
    assert_eq!(of(7).seen(), Some(Seen::NotKnown));
    assert_eq!(of(9).seen(), Some(Seen::NotSeen));
    assert_eq!(of(1).seen(), None);
    // IPv6 and a kind of service
    for (at, value) in [(16, 10), (19, 4)] {
        let mut other = via([0; 4], 0, 9, 3);
        other[at] = value;
        let odd = machine(wireguard(), &[other], &[a_rule(1, 0, 9, &[])]);
        assert_eq!(odd.seen(), Some(Seen::NotSeen));
    }
}

#[test]
fn an_answer_that_is_cut_off_or_changed_meanwhile_is_none() {
    let good = machine(wireguard(), &[via([0; 4], 0, 51820, 3)], &quick());
    let answers = good.answers();
    assert!(read(&answers).is_some());
    for list in 0..3 {
        for len in 0..answers[list].len() - 4 {
            let mut cut = answers.clone();
            cut[list].truncate(len);
            assert!(read(&cut).is_none(), "{list} {len}");
        }
        // Whatever stands there, it comes to an end and does not panic
        for at in 0..answers[list].len() {
            for value in [0, 1, 7, 0x80, 0xff] {
                let mut odd = answers.clone();
                odd[list][at] = value;
                if let Some((cards, routes)) = read(&odd) {
                    look(&cards, &routes);
                }
            }
        }
        let mut changed = answers.clone();
        changed[list][6] |= 0x10;
        assert!(read(&changed).is_none());
        let mut failed = answers.clone();
        let last = failed[list].len() - 4;
        failed[list][last..].copy_from_slice(&(-16i32).to_ne_bytes());
        assert!(read(&failed).is_none());
    }
    assert!(lists(|_| None).is_none());
}
