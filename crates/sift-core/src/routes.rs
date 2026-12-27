//! Whether a VPN of the system seems to be on: a guess from the machine's network cards and routes (SPEC 6.4).
//!
//! What counts is where packets to ordinary addresses of the internet would go, not which cards there are: a VPN that is
//! on and takes only its own network changes nothing for Sift. Names of cards are no sign, since owners choose them, in any
//! language. In doubt the answer is [`Seen::NotKnown`], never [`Seen::On`].

use sift_wire::addr::REFUSED;
use std::{cmp::Reverse, collections::BTreeMap, net::Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Nearly everything would go into cards of a kind that VPNs use.
    On,
    /// At least half would leave by an ordinary card, so past any VPN there is.
    NotSeen,
    /// It cannot be told, or the look failed.
    NotKnown,
}

/// What the system says of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Made by a program to carry packets elsewhere.
    Tunnel,
    /// Leads to a network by itself: a wire, Wi-Fi, or several of those joined.
    Plain,
    /// It can be either: PPP is a VPN or a line at home, and a virtual card leads wherever another program sends it.
    Unclear,
    /// It is up and passes nothing on, such as the loopback or a tunnel whose program is gone.
    Idle,
    /// Switched off: the system passes over its routes.
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card {
    pub id: u32,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum To {
    /// This card.
    Card(u32),
    /// The system drops it.
    Nowhere,
    /// Only the routes of later turns count.
    Onward,
}

/// An IPv4 route. Sift sends no IPv6, so routes of that are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub first: Ipv4Addr,
    /// 32 at most.
    pub bits: u8,
    /// Linux asks several tables one after the other, and the first that has a route decides. Elsewhere all are of one turn.
    pub turn: u32,
    /// Among routes for the same addresses the lowest wins.
    pub cost: u64,
    pub to: To,
}

/// So many addresses may be left out by a VPN that counts as on. Each leaves out at least that of its own server.
const LEFT_OUT: u64 = 1 << 16;

pub fn look(cards: &[Card], routes: &[Route]) -> Seen {
    let kinds: BTreeMap<_, _> = cards.iter().map(|card| (card.id, card.kind)).collect();
    let works = |route: &&Route| {
        !matches!(route.to, To::Card(id) if kinds.get(&id) == Some(&Kind::Down)) && route.bits <= 32
    };
    let refused = REFUSED.iter().map(|(first, bits)| Part {
        first: first.to_bits(),
        bits: *bits,
        route: None,
    });
    let parts = refused.chain(routes.iter().filter(works).map(|route| Part {
        first: route.first.to_bits(),
        bits: route.bits.into(),
        route: Some(route),
    }));
    let parts = parts.collect();
    let mut sums = Sums {
        kinds,
        all: 0,
        tunnel: 0,
        plain: 0,
    };
    sums.add(0, &[], parts);
    if sums.tunnel + LEFT_OUT >= sums.all {
        Seen::On
    } else if sums.plain * 2 >= sums.all {
        Seen::NotSeen
    } else {
        Seen::NotKnown
    }
}

/// Addresses that begin with the same bits, and their route. None for those that Sift never contacts.
#[derive(Clone, Copy)]
struct Part<'a> {
    first: u32,
    bits: u32,
    route: Option<&'a Route>,
}

/// How many addresses there are, and how many of them go into cards of each kind.
struct Sums {
    kinds: BTreeMap<u32, Kind>,
    all: u64,
    tunnel: u64,
    plain: u64,
}

impl Sums {
    /// Adds the addresses that have their first `bits` bits in common: `over` holds for all of them, `inside` for all or some. Halves
    /// them until one answer is right for the whole piece.
    fn add(&mut self, bits: u32, over: &[Part], inside: Vec<Part>) {
        let (whole, rest): (Vec<_>, Vec<_>) = inside.into_iter().partition(|p| p.bits <= bits);
        let over = [over, &whole].concat();
        if rest.is_empty() {
            let routes: Option<Vec<_>> = over.iter().map(|part| part.route).collect();
            let Some(routes) = routes else { return };
            let count = 1 << (32 - bits);
            self.all += count;
            match self.taken(routes) {
                Kind::Tunnel => self.tunnel += count,
                Kind::Plain => self.plain += count,
                Kind::Unclear | Kind::Idle | Kind::Down => {}
            }
            return;
        }
        // `rest` is longer than `bits`, so there is one more bit
        let half = 1 << (31 - bits);
        let (upper, lower) = rest.into_iter().partition(|p| p.first & half != 0);
        self.add(bits + 1, &over, lower);
        self.add(bits + 1, &over, upper);
    }

    /// Where a packet goes for which all of these routes are.
    fn taken(&self, mut routes: Vec<&Route>) -> Kind {
        let rank = |route: &Route| (route.turn, Reverse(route.bits), route.cost);
        routes.sort_unstable_by_key(|route| rank(route));
        for turn in routes.chunk_by(|a, b| a.turn == b.turn) {
            let best = turn[0];
            // Several at once: a route over more than one card, or two that nothing tells apart
            let mut equal = turn.iter().take_while(|route| rank(route) == rank(best));
            let kind = self.kind(best.to);
            if !equal.all(|route| self.kind(route.to) == kind) {
                return Kind::Unclear;
            }
            if best.to != To::Onward {
                return kind;
            }
        }
        Kind::Idle
    }

    fn kind(&self, to: To) -> Kind {
        match to {
            To::Card(id) => self.kinds.get(&id).copied().unwrap_or(Kind::Unclear),
            To::Nowhere | To::Onward => Kind::Idle,
        }
    }
}

#[cfg(test)]
mod tests;
