//! Whom to ask about a hash when the node that sampled it does not help.

use crate::courtesy::net;
use sift_wire::{
    addr::Contact,
    id::{InfoHash, NodeId},
    krpc::Node,
};
use std::collections::HashMap;

/// Nodes to begin a lookup with: the latest that answered for each first 12 bits of an id.
const SLOTS: usize = 1 << 12;
/// Of one /16. A node can say any id, so a few hosts could be everywhere.
const SLOTS_NET: u16 = 32;
/// Taken from one answer: the nearest that it names.
const TAKEN: usize = 6;
/// Of those, this many are asked at most. Who names nodes with ids next to the hash would otherwise have all of the
/// lookup.
const ASKED: u8 = 3;

/// The /16.
pub(super) fn net16(c: Contact) -> u16 {
    (net(c) >> 8) as u16
}

/// Nodes that answered in this run, by their ids.
pub(super) struct Near {
    slots: Vec<Option<(NodeId, Contact)>>,
    nets: HashMap<u16, u16>,
}

fn slot(id: &[u8; 20]) -> usize {
    usize::from(u16::from_be_bytes([id[0], id[1]]) >> 4)
}

impl Near {
    pub fn new() -> Self {
        Self {
            slots: vec![None; SLOTS],
            nets: HashMap::new(),
        }
    }

    pub fn note(&mut self, id: NodeId, at: Contact) {
        let n = slot(&id.0);
        let same = self.slots[n].is_some_and(|(_, c)| net16(c) == net16(at));
        let count = self.nets.get(&net16(at)).copied().unwrap_or(0);
        if !same && count >= SLOTS_NET {
            return;
        }
        self.empty(n);
        self.slots[n] = Some((id, at));
        *self.nets.entry(net16(at)).or_default() += 1;
    }

    /// It did not answer.
    pub fn forget(&mut self, at: Contact) {
        for n in 0..SLOTS {
            if self.slots[n].is_some_and(|(_, c)| c == at) {
                self.empty(n);
            }
        }
    }

    fn empty(&mut self, n: usize) {
        let Some((_, gone)) = self.slots[n].take() else {
            return;
        };
        if let Some(count) = self.nets.get_mut(&net16(gone)) {
            *count -= 1;
            if *count == 0 {
                self.nets.remove(&net16(gone));
            }
        }
    }

    /// The nearest to this hash that may be asked, as far as 12 bits tell.
    pub fn to(&self, hash: &InfoHash, may: impl Fn(Contact) -> bool) -> Vec<Node> {
        let own = slot(&hash.0);
        // By the distance of the DHT, which is the exclusive or of two ids
        let nearest = (0..SLOTS).filter_map(|d| self.slots[own ^ d]);
        let node = |(id, contact)| Node { id, contact };
        let nearest = nearest.filter(|(_, c)| may(*c));
        nearest.take(TAKEN).map(node).collect()
    }
}

struct Close {
    far: [u8; 20],
    to: Contact,
    /// Which answer named it.
    by: usize,
}

/// The nodes one lookup may ask, the nearest first.
#[derive(Default)]
pub(super) struct Names {
    close: Vec<Close>,
    /// How many of each answer were asked.
    asked: Vec<u8>,
    /// The /16 of whoever was asked. Nodes that are near one id by chance are seldom of one network.
    nets: Vec<u16>,
    began: bool,
}

impl Names {
    /// Takes the nodes that one answer named.
    pub fn add(&mut self, hash: &InfoHash, nodes: &[Node]) {
        let by = self.asked.len();
        self.asked.push(0);
        let mut new: Vec<Close> = nodes
            .iter()
            .map(|n| Close {
                far: std::array::from_fn(|i| n.id.0[i] ^ hash.0[i]),
                to: n.contact,
                by,
            })
            .collect();
        new.sort_by_key(|c| (c.far, c.to));
        new.truncate(TAKEN);
        self.close.extend(new);
        self.close.sort_by_key(|c| (c.far, c.to, c.by));
    }

    /// Those of Sift's own table, once, when no answer named anybody who is left.
    pub fn begin(&mut self, hash: &InfoHash, near: &Near) -> bool {
        let first = !std::mem::replace(&mut self.began, true);
        if first {
            let nodes = near.to(hash, |c| !self.knows(c));
            self.add(hash, &nodes);
        }
        first
    }

    /// Whom to ask, the nearest first.
    pub fn left(&self) -> impl Iterator<Item = Contact> {
        let may = |c: &&Close| self.asked[c.by] < ASKED && !self.nets.contains(&net16(c.to));
        self.close.iter().filter(may).map(|c| c.to)
    }

    /// Whether somebody of its network was asked.
    pub fn knows(&self, c: Contact) -> bool {
        self.nets.contains(&net16(c))
    }

    /// One of them, or a sampler, was asked.
    pub fn asked(&mut self, to: Contact) {
        self.nets.push(net16(to));
        // Two answers can name it. It is the first of those that may still have one asked, as in `left`
        let mut by = self.close.iter().filter(|c| c.to == to).map(|c| c.by);
        if let Some(by) = by.find(|by| self.asked[*by] < ASKED) {
            self.asked[by] += 1;
        }
    }
}

#[cfg(test)]
mod tests;
