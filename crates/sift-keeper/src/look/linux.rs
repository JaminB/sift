//! What the Linux kernel answers over netlink. Several tables of routes can be in use, and rules say which is asked when:
//! `wg-quick` and most VPN programs leave the old default route in place and put theirs in a table of its own.

use super::{Lists, part};
use sift_core::routes::{Card, Kind, Route, To};
use sift_wire::addr::REFUSED;
use std::{cmp::Reverse, net::Ipv4Addr};

/// Of one list. A router with every route of the internet has more, and then nothing is known.
#[cfg(target_os = "linux")]
pub const MOST: usize = 8 << 20;

/// So many routes for all rules together, since each rule brings in its table anew. More than one list can hold.
const ROUTES_IN_ALL: usize = 1 << 18;

// linux/netlink.h, rtnetlink.h, if_link.h and fib_rules.h
const DONE: u16 = 3;
const CARDS: [u16; 2] = [18, 16];
const ROUTES: [u16; 2] = [26, 24];
const RULES: [u16; 2] = [34, 32];
const LIST: u16 = 0x301;
/// The list changed while it was made.
const CUT: u16 = 0x10;
const IPV4: u8 = 2;

/// `ask` gives the kernel's whole answer to a request. None if anything is missing or not understood.
pub fn lists(mut ask: impl FnMut(&[u8]) -> Option<Vec<u8>>) -> Option<Lists> {
    let mut list = |[what, answer]: [u16; 2], family, head: usize| {
        let mut request = vec![0; 16 + head];
        request[..4].copy_from_slice(&(16 + head as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&what.to_ne_bytes());
        request[6..8].copy_from_slice(&LIST.to_ne_bytes());
        request[16] = family;
        messages(&ask(&request)?, answer)
    };
    let cards = list(CARDS, 0, 16)?;
    let routes = list(ROUTES, IPV4, 12)?;
    let rules = list(RULES, IPV4, 12)?;
    let cards = cards.iter().map(|m| card(m)).collect::<Option<_>>()?;
    let entries: Vec<_> = routes.iter().map(|m| entries(m)).collect::<Option<_>>()?;
    let entries = entries.concat();
    let mut all = Vec::new();
    for (turn, rule) in rules.iter().enumerate() {
        rule_routes(rule, turn as u32, &entries, &mut all)?;
    }
    Some((cards, all))
}

/// The bodies of all messages, which have to be of this kind and end with the word that nothing follows.
fn messages(bytes: &[u8], kind: u16) -> Option<Vec<Vec<u8>>> {
    let (mut rest, mut all) = (bytes, Vec::new());
    loop {
        let len = u32::from_ne_bytes(part(rest, 0)?) as usize;
        let is = u16::from_ne_bytes(part(rest, 4)?);
        let flags = u16::from_ne_bytes(part(rest, 6)?);
        let body = rest.get(16..len)?;
        if flags & CUT != 0 || (is != kind && is != DONE) {
            return None;
        }
        if is == DONE {
            // With an error code, if there was one
            let fine = part(body, 0).is_none_or(|code| i32::from_ne_bytes(code) == 0);
            return fine.then_some(all);
        }
        all.push(body.to_vec());
        rest = rest.get(len.next_multiple_of(4)..)?;
    }
}

/// Number and content of each attribute.
fn attributes(mut rest: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut all = Vec::new();
    while !rest.is_empty() {
        let len = usize::from(u16::from_ne_bytes(part(rest, 0)?));
        // Two bits say only how the content is written
        let kind = u16::from_ne_bytes(part(rest, 2)?) & 0x3fff;
        all.push((kind, rest.get(4..len)?));
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(all)
}

fn number(attributes: &[(u16, &[u8])], kind: u16) -> Option<u32> {
    let (_, bytes) = attributes.iter().find(|(k, _)| *k == kind)?;
    Some(u32::from_ne_bytes(part(bytes, 0)?))
}

fn card(body: &[u8]) -> Option<Card> {
    let wire = u16::from_ne_bytes(part(body, 2)?);
    let id = u32::from_ne_bytes(part(body, 4)?);
    let flags = u32::from_ne_bytes(part(body, 8)?);
    let about = attributes(body.get(16..)?)?;
    let info = about.iter().find(|(kind, _)| *kind == 18);
    let info = attributes(info.map_or(&[][..], |(_, bytes)| bytes))?;
    let driver = info.iter().find(|(kind, _)| *kind == 1);
    let driver = driver.map_or(&[][..], |(_, name)| {
        name.strip_suffix(b"\0").unwrap_or(name)
    });
    Some(Card {
        id,
        kind: kind(wire, flags, driver),
    })
}

/// `driver` is what the kernel calls the kind of card, none for one of the hardware.
fn kind(wire: u16, flags: u32, driver: &[u8]) -> Kind {
    const UP: u32 = 1;
    const RUNNING: u32 = 0x40;
    const ETHERNET: u16 = 1;
    const LOOPBACK: u16 = 772;
    /// Packets and nothing around them.
    const BARE: u16 = 65534;
    if flags & UP == 0 {
        return Kind::Down;
    }
    if flags & RUNNING == 0 || wire == LOOPBACK {
        return Kind::Idle;
    }
    match (driver, wire) {
        (b"wireguard" | b"tun" | b"ovpn" | b"ovpn-dco", BARE) | (b"xfrm" | b"vti", _) => {
            Kind::Tunnel
        }
        (b"" | b"bridge" | b"bond" | b"team" | b"vlan" | b"macvlan" | b"ipvlan", ETHERNET) => {
            Kind::Plain
        }
        // Among them PPP, a modem, and the card of a container, which leads to a machine that may have a VPN of its own
        _ => Kind::Unclear,
    }
}

/// A route, by its table. One over several cards is several of the same cost.
#[derive(Clone, Copy)]
struct Entry {
    table: u32,
    first: Ipv4Addr,
    bits: u8,
    cost: u64,
    to: To,
    /// To this machine itself: these are its own addresses.
    own: bool,
}

impl Entry {
    fn area(&self) -> Area {
        Area::new(self.first, self.bits)
    }
}

/// All addresses that begin with the same bits.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Area {
    first: u32,
    bits: u8,
}

impl Area {
    const ALL: Area = Area { first: 0, bits: 0 };

    /// Bits beyond the prefix are dropped, and a longer prefix than there is counts as one address.
    fn new(first: Ipv4Addr, bits: u8) -> Self {
        let bits = bits.min(32);
        let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
        Self {
            first: first.to_bits() & mask,
            bits,
        }
    }

    fn holds(self, other: Area) -> bool {
        self.bits <= other.bits && Area::new(other.first.into(), self.bits) == self
    }

    /// Everything but this: the other half, then the other half of the half that is left, and so on.
    fn others(self) -> Vec<Area> {
        let other = |bits| Area {
            first: Area::new(self.first.into(), bits).first ^ (1 << (32 - u32::from(bits))),
            bits,
        };
        (1..=self.bits).map(other).collect()
    }
}

fn entries(body: &[u8]) -> Option<Vec<Entry>> {
    let [family, bits, _, service, table, _, _, kind] = part(body, 0)?;
    // For packets marked with a kind of service, which Sift's are not
    if family != IPV4 || service != 0 {
        return Some(vec![]);
    }
    let about = attributes(body.get(12..)?)?;
    let first = about.iter().find(|(kind, _)| *kind == 1);
    let first = first.map_or(Some([0; 4]), |(_, bytes)| part(bytes, 0))?;
    let ways = match kind {
        1 => {
            let several = about.iter().find(|(kind, _)| *kind == 9);
            match several {
                Some((_, hops)) => cards_of(hops)?,
                None => vec![To::Card(number(&about, 4)?)],
            }
        }
        9 => vec![To::Onward],
        _ => vec![To::Nowhere],
    };
    let entry = |to| Entry {
        table: number(&about, 15).unwrap_or(table.into()),
        first: first.into(),
        bits,
        cost: number(&about, 6).unwrap_or(0).into(),
        to,
        own: kind == 2,
    };
    Some(ways.into_iter().map(entry).collect())
}

fn cards_of(mut hops: &[u8]) -> Option<Vec<To>> {
    let mut all = Vec::new();
    while !hops.is_empty() {
        let len = usize::from(u16::from_ne_bytes(part(hops, 0)?));
        all.push(To::Card(u32::from_ne_bytes(part(hops, 4)?)));
        // At least what was just read, so this ends
        hops = hops
            .get(len.max(8).next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Some(all)
}

/// Adds the routes that this rule brings in for a packet of Sift's, which has no mark and is tied to no card. None if that
/// depends on something that is not looked at here, such as the account.
fn rule_routes(body: &[u8], turn: u32, entries: &[Entry], all: &mut Vec<Route>) -> Option<()> {
    let [_, to_bits, from_bits, service, table, _, _, action] = part(body, 0)?;
    let not = u32::from_ne_bytes(part(body, 8)?) & 2 != 0;
    let about = attributes(body.get(12..)?)?;
    let mut fits = service == 0;
    let mut doubt = false;
    let prefix = |kind, bits| match (bits, about.iter().find(|(k, _)| *k == kind)) {
        (0, _) => Some(Area::ALL),
        (_, Some((_, bytes))) => Some(Area::new(part::<4>(bytes, 0)?.into(), bits)),
        (_, None) => None,
    };
    let (to, from) = (prefix(1, to_bits)?, prefix(2, from_bits)?);
    if from != Area::ALL {
        // A packet has no sender's address yet when its way is looked up, or one of this machine
        let own = |e: &Entry| e.own && (from.holds(e.area()) || e.area().holds(from));
        if entries.iter().any(own) {
            doubt = true;
        } else {
            fits = false;
        }
    }
    for (kind, bytes) in &about {
        match kind {
            // The card a packet came in by, and this machine's own come from the loopback
            3 => match *bytes {
                b"lo\0" => {}
                _ => fits = false,
            },
            // The card it is tied to, and the domain of one
            17 | 19 => fits = false,
            // How the rule is called, and what it does if it fits
            1 | 2 | 4 | 6 | 10 | 11 | 14 | 15 | 16 | 18 | 21 => {}
            _ => doubt = true,
        }
    }
    let mark = number(&about, 10).unwrap_or(0) & number(&about, 16).unwrap_or(u32::MAX);
    fits &= mark == 0;
    let refused = |(first, bits): &(Ipv4Addr, u32)| Area::new(*first, *bits as u8).holds(to);
    if !not && REFUSED.iter().any(refused) {
        // Only for addresses that Sift never contacts
        return Some(());
    }
    // One thing that surely does not fit is enough
    if doubt && (fits || not) {
        return None;
    }
    let areas = match (fits, not) {
        (true, false) => vec![to],
        (true, true) => to.others(),
        (false, true) => vec![Area::ALL],
        (false, false) => return Some(()),
    };
    match action {
        1 => {
            let table = number(&about, 15).unwrap_or(table.into());
            // Of this table only what is more exact counts; -1 for no such limit
            let least = number(&about, 14).filter(|bits| *bits <= 32);
            let of = entries.iter().filter(|e| e.table == table);
            let of = of.filter(|e| least.is_none_or(|bits| u32::from(e.bits) > bits));
            let of: Vec<_> = of.collect();
            for area in areas {
                within(area, turn, &of, all);
                if all.len() > ROUTES_IN_ALL {
                    return None;
                }
            }
        }
        3 => {}
        // The packet is dropped
        6..=8 => all.extend(areas.iter().map(|area| Route {
            first: area.first.into(),
            bits: area.bits,
            turn,
            cost: 0,
            to: To::Nowhere,
        })),
        // To another rule
        _ => return None,
    }
    Some(())
}

/// What a table says of the addresses in this area.
fn within(area: Area, turn: u32, table: &[&Entry], all: &mut Vec<Route>) {
    let route = |e: &Entry, bits| Route {
        first: if bits == area.bits {
            area.first.into()
        } else {
            e.first
        },
        bits,
        turn,
        cost: e.cost,
        to: e.to,
    };
    let inside = table.iter().filter(|e| e.bits > area.bits);
    let inside = inside.filter(|e| area.holds(e.area()));
    all.extend(inside.map(|e| route(e, e.bits)));
    // Of those for the whole area only the most exact ones that cost least count, which cutting them to size would hide
    let around: Vec<_> = table.iter().filter(|e| e.area().holds(area)).collect();
    let rank = |e: &Entry| (Reverse(e.bits), e.cost);
    let best = around.iter().map(|e| rank(e)).min();
    let around = around.iter().filter(|e| Some(rank(e)) == best);
    all.extend(around.map(|e| route(e, area.bits)));
}

#[cfg(test)]
mod tests;
