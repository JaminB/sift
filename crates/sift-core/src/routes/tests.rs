use super::{Kind::*, Seen::*, *};

const HOME: u32 = 1;
const VPN: u32 = 2;
const OTHER: u32 = 3;

fn cards(kinds: &[(u32, Kind)]) -> Vec<Card> {
    kinds.iter().map(|&(id, kind)| Card { id, kind }).collect()
}

/// `10.0.0.0/8`, to this card, of the first turn.
fn to(prefix: &str, card: u32, cost: u64) -> Route {
    let (first, bits) = prefix.split_once('/').unwrap();
    Route {
        first: first.parse().unwrap(),
        bits: bits.parse().unwrap(),
        turn: 0,
        cost,
        to: To::Card(card),
    }
}

/// A home network with its default route, and what else there is.
fn home(more: &[Route]) -> Vec<Route> {
    let home = [to("0.0.0.0/0", HOME, 50), to("192.168.1.0/24", HOME, 50)];
    [&home, more].concat()
}

fn seen(kinds: &[(u32, Kind)], routes: &[Route]) -> Seen {
    let mut routes = routes.to_vec();
    let one = look(&cards(kinds), &routes);
    // The order in which a system lists them is chance
    routes.reverse();
    assert_eq!(look(&cards(kinds), &routes), one);
    one
}

const BOTH: [(u32, Kind); 2] = [(HOME, Plain), (VPN, Tunnel)];

#[test]
fn without_a_vpn_none_is_seen() {
    assert_eq!(seen(&[(HOME, Plain)], &home(&[])), NotSeen);
    // One that is there and has no routes
    assert_eq!(seen(&BOTH, &home(&[])), NotSeen);
}

#[test]
fn a_vpn_with_the_default_route_is_seen() {
    let own_server = to("198.41.0.4/32", HOME, 0);
    assert_eq!(
        seen(&BOTH, &home(&[to("0.0.0.0/0", VPN, 5), own_server])),
        On
    );
    // It is there and costs more: packets go by the other
    assert_eq!(seen(&BOTH, &home(&[to("0.0.0.0/0", VPN, 51)])), NotSeen);
    // Nothing tells which of the two it is
    assert_eq!(seen(&BOTH, &home(&[to("0.0.0.0/0", VPN, 50)])), NotKnown);
}

#[test]
fn a_vpn_with_two_half_routes_is_seen() {
    let (lower, upper) = (to("0.0.0.0/1", VPN, 900), to("128.0.0.0/1", VPN, 900));
    assert_eq!(seen(&BOTH, &home(&[lower, upper])), On);
    // One half alone leaves about as much outside
    assert_ne!(seen(&BOTH, &home(&[lower])), On);
    assert_ne!(seen(&BOTH, &home(&[upper])), On);
}

/// Written out, as programs do that leave the private networks alone.
#[test]
fn a_vpn_that_leaves_out_what_sift_never_contacts_is_seen() {
    let mut routes = Vec::new();
    for first in 0..=255u8 {
        if ![10, 127, 172, 192].contains(&first) && first < 224 {
            routes.push(to(&format!("{first}.0.0.0/8"), VPN, 0));
        }
    }
    // 172 without 172.16.0.0/12, and 192 without 192.168.0.0/16
    for (first, skip, bits) in [(172u8, 16u8, 12u8), (192, 168, 16)] {
        for bit in 8..bits {
            let other = (skip ^ (0x80 >> (bit - 8))) & (0xffu8 << (15 - bit));
            routes.push(to(&format!("{first}.{other}.0.0/{}", bit + 1), VPN, 0));
        }
    }
    assert_eq!(seen(&BOTH, &home(&routes)), On);
    // One that is larger than the network of a school
    routes.remove(3);
    assert_ne!(seen(&BOTH, &home(&routes)), On);
}

#[test]
fn how_much_a_vpn_may_leave_out() {
    let all = to("0.0.0.0/0", VPN, 5);
    let out = |prefix| to(prefix, HOME, 0);
    assert_eq!(seen(&BOTH, &home(&[all, out("45.7.0.0/16")])), On);
    let one_more = [all, out("45.7.0.0/16"), out("45.9.0.1/32")];
    assert_eq!(seen(&BOTH, &home(&one_more)), NotKnown);
    assert_eq!(seen(&BOTH, &home(&[all, out("64.0.0.0/2")])), NotKnown);
}

#[test]
fn less_than_half_by_an_ordinary_card_is_not_known() {
    let some = [to("64.0.0.0/2", VPN, 0), to("192.0.0.0/2", VPN, 0)];
    let more = [&some[..], &[to("160.0.0.0/3", VPN, 0)]].concat();
    assert_eq!(seen(&BOTH, &home(&some)), NotSeen);
    assert_eq!(seen(&BOTH, &home(&more)), NotKnown);
}

#[test]
fn a_vpn_that_leaves_most_outside_is_not_one_for_sift() {
    let office = [to("9.0.0.0/8", VPN, 0), to("172.16.0.0/12", VPN, 0)];
    assert_eq!(seen(&BOTH, &home(&office)), NotSeen);
    // Tailscale and the like: only their own network
    assert_eq!(seen(&BOTH, &home(&[to("100.64.0.0/10", VPN, 0)])), NotSeen);
}

#[test]
fn virtual_cards_with_networks_of_their_own_change_nothing() {
    let kinds = [(HOME, Plain), (VPN, Unclear), (OTHER, Plain)];
    let theirs = [to("172.17.0.0/16", OTHER, 0), to("172.28.0.0/20", VPN, 0)];
    assert_eq!(seen(&kinds, &home(&theirs)), NotSeen);
    // A VPN goes before them all the same
    let kinds = [(HOME, Plain), (VPN, Tunnel), (OTHER, Unclear)];
    let both = [to("0.0.0.0/0", VPN, 0), to("172.28.0.0/20", OTHER, 0)];
    assert_eq!(seen(&kinds, &home(&both)), On);
}

/// PPP, a switch of Hyper-V, the card of a container, one the list of cards does not have.
#[test]
fn an_unclear_card_with_the_default_route_is_not_known() {
    let default = [to("0.0.0.0/0", VPN, 0)];
    assert_eq!(seen(&[(HOME, Plain), (VPN, Unclear)], &default), NotKnown);
    assert_eq!(seen(&[(HOME, Plain)], &default), NotKnown);
}

/// IPv6 alone gives an empty list too, since only IPv4 routes are in it.
#[test]
fn without_a_way_nothing_is_known() {
    assert_eq!(seen(&[], &[]), NotKnown);
    assert_eq!(seen(&BOTH, &[]), NotKnown);
    assert_eq!(seen(&BOTH, &[to("192.168.1.0/24", HOME, 0)]), NotKnown);
}

#[test]
fn a_card_that_is_down_has_no_routes_and_an_idle_one_no_way() {
    let routes = home(&[to("0.0.0.0/0", VPN, 0)]);
    assert_eq!(seen(&[(HOME, Plain), (VPN, Down)], &routes), NotSeen);
    // The program behind it is gone: packets still go there, and end
    assert_eq!(seen(&[(HOME, Plain), (VPN, Idle)], &routes), NotKnown);
}

#[test]
fn several_vpns_at_once_count_together() {
    let kinds = [(HOME, Plain), (VPN, Tunnel), (OTHER, Tunnel)];
    let halves = [to("0.0.0.0/1", VPN, 0), to("128.0.0.0/1", OTHER, 0)];
    assert_eq!(seen(&kinds, &home(&halves)), On);
    // One for all, and a network of one's own beside it
    let two = [to("0.0.0.0/0", VPN, 0), to("100.64.0.0/10", OTHER, 0)];
    assert_eq!(seen(&kinds, &home(&two)), On);
}

/// Linux: a VPN's table before the main one, of which only what is not the default route comes first.
#[test]
fn an_earlier_turn_decides_whatever_it_costs() {
    let turn = |route: Route, turn| Route { turn, ..route };
    let mut routes = vec![
        turn(to("192.168.1.0/24", HOME, 100), 0),
        turn(to("0.0.0.0/0", VPN, 100), 1),
        turn(to("0.0.0.0/0", HOME, 0), 2),
    ];
    assert_eq!(seen(&BOTH, &routes), On);
    routes[1].to = To::Onward;
    assert_eq!(seen(&BOTH, &routes), NotSeen);
    routes[1].to = To::Nowhere;
    assert_eq!(seen(&BOTH, &routes), NotKnown);
}

#[test]
fn no_list_brings_it_down() {
    let odd = Route {
        bits: 200,
        ..to("0.0.0.0/0", VPN, 0)
    };
    assert_eq!(seen(&BOTH, &home(&[odd])), NotSeen);
    // Bits beyond the prefix
    let odd = [to("1.2.3.4/0", VPN, 0)];
    assert_eq!(seen(&BOTH, &home(&odd)), On);
    let many: Vec<_> = (0..20_000u32)
        .map(|n| Route {
            first: Ipv4Addr::from_bits(n * 65_537),
            bits: 32,
            ..to("0.0.0.0/0", HOME, 0)
        })
        .collect();
    assert_eq!(seen(&BOTH, &home(&many)), NotSeen);
}

/// The addresses below this one, as prefixes.
fn below(end: u32) -> Vec<Route> {
    let set = (0..32u8).filter(|bit| end & (1 << bit) != 0);
    let prefix = |bit: u8| Route {
        first: Ipv4Addr::from_bits((end >> bit << bit) ^ (1 << bit)),
        bits: 32 - bit,
        ..to("0.0.0.0/0", HOME, 0)
    };
    set.map(prefix).collect()
}

#[test]
fn exactly_half_by_an_ordinary_card_is_enough() {
    // How many addresses below this one Sift may contact
    let public = |end: u32| {
        let refused = REFUSED.iter().map(|(first, bits)| {
            let first = u64::from(first.to_bits());
            let last = first + (1 << (32 - bits));
            last.min(end.into()).saturating_sub(first)
        });
        u64::from(end) - refused.sum::<u64>()
    };
    // Above 240.0.0.0 there is none
    let all = public(0xf000_0000);
    assert_eq!(all % 2, 0);
    let (mut low, mut high) = (0, u32::MAX);
    while low < high {
        let middle = low + (high - low) / 2;
        if public(middle) < all / 2 {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    assert_eq!(public(low), all / 2);
    let vpn = to("0.0.0.0/0", VPN, 0);
    assert_eq!(seen(&BOTH, &[below(low), vec![vpn]].concat()), NotSeen);
    assert_eq!(seen(&BOTH, &[below(low - 1), vec![vpn]].concat()), NotKnown);
}

/// Linux: many rules, each to a table that sends on. Looked through anew for each, this would take minutes.
#[test]
fn many_turns_that_send_on_are_gone_through_once() {
    let onward = |turn| Route {
        turn,
        to: To::Onward,
        ..to("0.0.0.0/0", HOME, 0)
    };
    let mut routes: Vec<_> = (0..100_000).map(onward).collect();
    routes.push(Route {
        turn: 100_000,
        ..to("0.0.0.0/0", VPN, 0)
    });
    assert_eq!(seen(&BOTH, &routes), On);
}
