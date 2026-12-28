//! What came of the last connection to a peer, by address and port (SPEC 8.3, H3), and in which order the peers of a torrent
//! are tried. In memory only, and never shown (SPEC 10.1).
//!
//! **A reputation can be bought.** A gang can give info dicts of its own torrents as well as anybody, and say nothing about
//! those of others. So a peer has no score that grows: only its last connections count, and every two that it wastes have
//! to be paid for with a dict before it goes first again. All it gains is its place among the peers of one torrent, which a
//! node named. The limits of [`dial`](crate::dial) hold whatever stands here.
//!
//! **Nor should it be easy to spoil.** A good peer that somebody names for an invented torrent has nothing to give. Once
//! does no harm beyond its next place: it stays before those nobody knows. The second time in a row does.
//!
//! **Nor can the table be filled.** It has rows of eight, and a whole /24 shares one, so that is what a network can have.
//! In a full row the oldest of the least use goes: one that did not connect, then one that had nothing.

use crate::courtesy::net;
use sift_wire::addr::Contact;
use std::hash::{BuildHasher, RandomState};

const ROW: usize = 8;
/// Of these: 500,000 peers in 4 MB.
const ROWS: usize = 62_500;

/// What came of the last connections. The later ones are of more use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Last {
    /// It did not come about in the longest wait, while others answered, or was refused.
    Dead = 1,
    /// It did not come about in the shorter wait of [`usual`](crate::usual). Nobody knows whether it would have later.
    Late = 2,
    /// It did, and brought no info dict. It may have those of other torrents.
    Nothing = 3,
    /// The one before brought a dict, and the last one nothing, or was late.
    Once = 4,
    /// It brought one.
    Dict = 5,
}

/// An address, a port and what came of it. 0 is an empty place.
type Entry = u64;

fn entry(c: Contact, last: u64) -> Entry {
    let at = c.addr();
    u64::from(at.ip().to_bits()) << 24 | u64::from(at.port()) << 8 | last
}

pub struct Repute {
    /// Drawn anew in every run, so nobody can choose networks that share a row.
    keys: RandomState,
    /// In each row the latest first.
    rows: Vec<[Entry; ROW]>,
}

impl Default for Repute {
    fn default() -> Self {
        Self::new(ROWS)
    }
}

impl Repute {
    fn new(rows: usize) -> Self {
        Self {
            keys: RandomState::new(),
            rows: vec![[0; ROW]; rows],
        }
    }

    fn row(&self, c: Contact) -> usize {
        (self.keys.hash_one(net(c)) % self.rows.len() as u64) as usize
    }

    pub fn last(&self, c: Contact) -> Option<Last> {
        let row = &self.rows[self.row(c)];
        [
            Last::Dead,
            Last::Late,
            Last::Nothing,
            Last::Once,
            Last::Dict,
        ]
        .into_iter()
        .find(|last| row.contains(&entry(c, *last as u64)))
    }

    pub fn note(&mut self, c: Contact, last: Last) {
        let last = match (self.last(c), last) {
            (Some(Last::Dict), Last::Nothing | Last::Late) => Last::Once,
            _ => last,
        };
        let n = self.row(c);
        let row = &mut self.rows[n];
        let what = |e: &Entry| e & 0xff;
        let own = row.iter().position(|e| e >> 8 == entry(c, 0) >> 8);
        // `min_by_key` gives the first of equals, so from the back: the oldest
        let place = own.unwrap_or_else(|| {
            let least = (0..ROW).rev().min_by_key(|n| what(&row[*n]));
            least.expect("a row has places")
        });
        // Nobody who was of more use goes for it
        if own.is_none() && what(&row[place]) > last as u64 {
            return;
        }
        row[..=place].rotate_right(1);
        row[0] = entry(c, last as u64);
    }
}

/// Whose turn it is among the peers of one torrent: the smallest goes first, and among equals the one that was named first.
/// Somebody unknown is worth more than one that connected and had nothing: most of those cannot be used at all, as they take
/// encrypted connections only or have no info dicts.
pub fn turn(last: Option<Last>) -> u8 {
    match last {
        Some(Last::Dict) => 0,
        Some(Last::Once) => 1,
        None => 2,
        Some(Last::Nothing) => 3,
        Some(Last::Late) => 4,
        Some(Last::Dead) => 5,
    }
}

#[cfg(test)]
mod tests;
