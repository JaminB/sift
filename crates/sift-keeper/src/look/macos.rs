//! What the macOS kernel lists: cards, and routes, each as a message with addresses behind it (`net/if.h`, `net/route.h`).

use super::{Lists, part};
use sift_core::routes::{Card, Kind, Route, To};

/// None if anything is not understood.
pub fn lists(cards: &[u8], routes: &[u8]) -> Option<Lists> {
    const CARD: u8 = 0xe;
    let cards = messages(cards)?.into_iter().filter(|m| m[3] == CARD);
    let cards = cards.map(card).collect::<Option<_>>()?;
    let routes: Vec<_> = messages(routes)?
        .into_iter()
        .map(route)
        .collect::<Option<_>>()?;
    Some((cards, routes.into_iter().flatten().collect()))
}

/// Each with its head, of 4 bytes at least.
fn messages(mut rest: &[u8]) -> Option<Vec<&[u8]>> {
    let mut all = Vec::new();
    while !rest.is_empty() {
        let len = usize::from(u16::from_ne_bytes(part(rest, 0)?));
        if len < 4 {
            return None;
        }
        all.push(rest.get(..len)?);
        rest = &rest[len..];
    }
    Some(all)
}

fn card(message: &[u8]) -> Option<Card> {
    let flags = u32::from_ne_bytes(part(message, 8)?);
    let id = u16::from_ne_bytes(part(message, 12)?).into();
    let [wire] = part(message, 16)?;
    Some(Card {
        id,
        kind: kind(wire, flags),
    })
}

fn kind(wire: u8, flags: u32) -> Kind {
    const UP: u32 = 1;
    const POINT_TO_POINT: u32 = 0x10;
    const RUNNING: u32 = 0x40;
    if flags & UP == 0 {
        return Kind::Down;
    }
    if flags & RUNNING == 0 {
        return Kind::Idle;
    }
    match wire {
        // The loopback
        0x18 => Kind::Idle,
        // Ethernet and Wi-Fi, a virtual LAN, several joined, a bridge, a mobile network
        6 | 0x87 | 0x88 | 0xd1 | 0xff => Kind::Plain,
        // `utun` and `ipsec`, which VPN programs use
        1 if flags & POINT_TO_POINT != 0 => Kind::Tunnel,
        // Among them PPP
        _ => Kind::Unclear,
    }
}

/// The inner none is a route that does not count here.
fn route(message: &[u8]) -> Option<Option<Route>> {
    const UP: u32 = 1;
    const HOST: u32 = 4;
    const DROPS: u32 = 0x8 | 0x1000;
    /// Only for sockets that are tied to its card. With a VPN on, the old default route is still there like this.
    const SCOPED: u32 = 0x100_0000;
    let card = u16::from_ne_bytes(part(message, 4)?);
    let flags = u32::from_ne_bytes(part(message, 8)?);
    let there = u32::from_ne_bytes(part(message, 12)?);
    if flags & UP == 0 || flags & SCOPED != 0 {
        return Some(None);
    }
    // In this order, each only if its bit is set: destination, gateway, mask
    let mut rest = message.get(92..)?;
    let (mut first, mut mask) = (None, None);
    for bit in 0..3 {
        if there & (1 << bit) == 0 {
            continue;
        }
        let [len] = part(rest, 0)?;
        let address = rest.get(..len.into())?;
        // Zeros at the end are left out. The address begins behind length, family and port
        let bytes = [4, 5, 6, 7].map(|at| address.get(at).copied().unwrap_or(0));
        match bit {
            0 => first = Some(bytes),
            2 => mask = Some(u32::from_be_bytes(bytes)),
            _ => {}
        }
        rest = rest
            .get(usize::from(len).max(1).next_multiple_of(4)..)
            .unwrap_or_default();
    }
    let first = first?;
    let bits = match mask {
        _ if flags & HOST != 0 => 32,
        Some(mask) if mask.leading_ones() + mask.trailing_zeros() == 32 => mask.leading_ones(),
        None if first == [0; 4] => 0,
        _ => return None,
    };
    Some(Some(Route {
        first: first.into(),
        bits: bits as u8,
        turn: 0,
        cost: 0,
        to: if flags & DROPS != 0 {
            To::Nowhere
        } else {
            To::Card(card.into())
        },
    }))
}

#[cfg(test)]
mod tests;
