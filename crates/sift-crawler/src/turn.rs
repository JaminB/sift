//! Whose question is next, when both the walk (stage A) and the search for peers (stage C) have one. They share one rate.

/// One question in so many is the walk's, whatever waits for peers. A node gives up to 20 hashes for one question, so far
/// fewer would do to keep the search busy; more would find hashes for which there is no time.
const WALK: u32 = 4;
/// One question in so many is a lookup's. In the simulator one in 20 of them finds a torrent, and four in five of those to
/// nodes that sampled the hash, so a lookup gets more only when nobody else has anything to ask.
const LOOKUP: u32 = 16;

/// Three that want to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// [`Discover::next`](crate::discover::Discover::next).
    Walk,
    /// A node that sampled a hash, about that hash: [`Peers::next`](crate::peers::Peers::next).
    Sampler,
    /// A lookup, for a hash whose sampler did not help. By the same function.
    Lookup,
}

/// Asks nobody to wait: when the one whose turn it is has nothing to ask, the next one may.
#[derive(Debug, Default)]
pub struct Turns {
    /// Questions since the last one of the walk, and since the last one of a lookup.
    walk: u32,
    lookup: u32,
}

impl Turns {
    /// Who may ask now, in this order.
    pub fn order(&self) -> [Turn; 3] {
        use Turn::{Lookup, Sampler, Walk};
        let [first, second] = match self.walk + 1 >= WALK {
            true => [Walk, Sampler],
            false => [Sampler, Walk],
        };
        match self.lookup + 1 >= LOOKUP {
            true => [Lookup, first, second],
            false => [first, second, Lookup],
        }
    }

    /// Counts a question that was sent.
    pub fn sent(&mut self, by: Turn) {
        let count = |n: u32, own| if own { 0 } else { n.saturating_add(1) };
        self.walk = count(self.walk, by == Turn::Walk);
        self.lookup = count(self.lookup, by == Turn::Lookup);
    }
}

#[cfg(test)]
mod tests;
