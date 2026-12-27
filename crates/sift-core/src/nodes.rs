//! What `nodes.bin` holds (SPEC 6.5): some DHT nodes to start from, and when each node asked for samples may be asked again.
//! The crawler makes it and reads it, the keeper keeps the file, and neither copies it to look at it: it can have 25 MB.
//!
//! ```text
//! magic | how many nodes, u16 | address and port of each, 6 bytes | place, until, heard of each interval, 14 bytes | seal
//! ```
//!
//! No address of a sampled node is in it, only a hash of it under `install.key` ([`Interval::place`]). The seal is made
//! with that key too: under another one every place would be somebody else's.

use crate::mark::InstallKey;

const MAGIC: &[u8; 8] = b"siftnod1";
const SEAL: usize = 32;
/// Nodes to start from.
pub const MAX_NODES: usize = 2000;
/// As many as the crawler's table has room for.
pub const MAX_INTERVALS: usize = 1_835_008;
pub const LONGEST: usize = MAGIC.len() + 2 + 6 * MAX_NODES + 14 * MAX_INTERVALS + SEAL;

/// When a node may be asked for samples again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    /// A keyed hash of the node's place.
    pub place: u64,
    /// Seconds since 1970.
    pub until: u32,
    /// The day, counted from 1970, on which it first answered. 0 when it never did.
    pub heard: u16,
}

/// The content of a file that was made with this key, still where it was read to.
#[derive(Clone, Copy)]
pub struct Cache<'a> {
    nodes: &'a [[u8; 6]],
    intervals: &'a [[u8; 14]],
}

impl<'a> Cache<'a> {
    /// `None` for anything that [`write`] did not make with this key.
    pub fn read(file: &'a [u8], key: &InstallKey) -> Option<Self> {
        if file.len() > LONGEST {
            return None;
        }
        let (body, sealed) = file.split_last_chunk::<SEAL>()?;
        let (count, rest) = body.strip_prefix(MAGIC)?.split_first_chunk()?;
        if seal(body, key) != *sealed {
            return None;
        }
        let count = usize::from(u16::from_le_bytes(*count));
        let (nodes, intervals) = rest.split_at_checked(6 * count)?;
        let (nodes, _) = nodes.as_chunks();
        let (intervals, []) = intervals.as_chunks() else {
            return None;
        };
        let few = count <= MAX_NODES && intervals.len() <= MAX_INTERVALS;
        few.then_some(Self { nodes, intervals })
    }

    /// In the compact form of BEP 5, for the address filter: what may be contacted can have changed since.
    pub fn nodes(&self) -> impl Iterator<Item = &'a [u8; 6]> + use<'a> {
        self.nodes.iter()
    }

    pub fn intervals(&self) -> impl Iterator<Item = Interval> + use<'a> {
        self.intervals.iter().map(|entry| {
            let [a, b, c, d, e, f, g, h, i, j, k, l, m, n] = *entry;
            Interval {
                place: u64::from_le_bytes([a, b, c, d, e, f, g, h]),
                until: u32::from_le_bytes([i, j, k, l]),
                heard: u16::from_le_bytes([m, n]),
            }
        })
    }
}

/// The file. What is over a maximum is left out, the last ones first.
pub fn write(
    nodes: &[[u8; 6]],
    intervals: impl ExactSizeIterator<Item = Interval>,
    key: &InstallKey,
) -> Vec<u8> {
    let nodes = &nodes[..nodes.len().min(MAX_NODES)];
    let count = intervals.len().min(MAX_INTERVALS);
    let mut file =
        Vec::with_capacity(LONGEST.min(MAGIC.len() + 2 + 6 * nodes.len() + 14 * count + SEAL));
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&(nodes.len() as u16).to_le_bytes());
    file.extend_from_slice(nodes.as_flattened());
    for i in intervals.take(MAX_INTERVALS) {
        file.extend_from_slice(&i.place.to_le_bytes());
        file.extend_from_slice(&i.until.to_le_bytes());
        file.extend_from_slice(&i.heard.to_le_bytes());
    }
    let sealed = seal(&file, key);
    file.extend_from_slice(&sealed);
    file
}

fn seal(body: &[u8], key: &InstallKey) -> [u8; SEAL] {
    key.seal("sift nodes.bin: the whole file", &[body])
}

#[cfg(test)]
mod tests;
