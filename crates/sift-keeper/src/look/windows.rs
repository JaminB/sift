//! What Windows lists.

use super::Lists;
use sift_core::routes::{Card, Kind, Route, To};
use sift_sys::network::{Interface, Rule, Way};

/// None if a card with a route is missing in `rules`.
pub fn lists(cards: &[Interface], routes: &[Way], rules: &[Rule]) -> Option<Lists> {
    let route = |way: &Way| {
        let rule = rules.iter().find(|rule| rule.interface == way.interface)?;
        // Windows does not use it then
        let idle = way.bits == 0 && rule.no_default;
        Some((!idle).then(|| Route {
            first: way.first,
            bits: way.bits,
            turn: 0,
            cost: u64::from(way.cost) + u64::from(rule.cost),
            to: To::Card(way.interface),
        }))
    };
    let routes: Vec<_> = routes.iter().map(route).collect::<Option<_>>()?;
    let routes = routes.into_iter().flatten().collect();
    let card = |card: &Interface| Card {
        id: card.index,
        kind: kind(card),
    };
    Some((cards.iter().map(card).collect(), routes))
}

fn kind(card: &Interface) -> Kind {
    const ETHERNET: u32 = 6;
    const WIFI: u32 = 71;
    const MOBILE: [u32; 2] = [243, 244];
    const LOOPBACK: u32 = 24;
    const VIRTUAL: u32 = 53;
    /// Packets and nothing around them.
    const BARE: i32 = 19;
    if !card.up {
        return Kind::Down;
    }
    match card.kind {
        LOOPBACK => Kind::Idle,
        ETHERNET | WIFI if card.hardware => Kind::Plain,
        kind if MOBILE.contains(&kind) => Kind::Plain,
        // WireGuard, Wintun and OpenVPN's newer driver
        VIRTUAL if card.medium == BARE => Kind::Tunnel,
        // OpenVPN's older driver, also under the name of a provider. It looks like Ethernet, as do the virtual cards of
        // Hyper-V, WSL and other machines in the machine; the name its driver gives it is the same in every language
        ETHERNET if card.about.starts_with("TAP-") => Kind::Tunnel,
        // Among them PPP, which is also what the VPNs built into Windows use
        _ => Kind::Unclear,
    }
}

#[cfg(test)]
mod tests;
