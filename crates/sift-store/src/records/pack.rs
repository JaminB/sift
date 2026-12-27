//! The values of the store's tables. Behind each stands a seal of four bytes over the table, the id and the bytes.
//!
//! The seal is against accidents only: a damaged page, a row under another id. Whoever can write the file can make one.

use super::{Fault, Peers, Seen};
use sha2::{Digest, Sha256};
use sift_core::record::MAX_LIST;
use std::{fmt, sync::LazyLock};
use zstd::{
    bulk::{Compressor, Decompressor},
    dict::{DecoderDictionary, EncoderDictionary},
    zstd_safe::get_frame_content_size,
};

/// What the lists of most torrents have in common. **Made from invented names only**, by `sift-bench dictionary` out of
/// `bench/src/generate.rs`. It belongs to the schema: with another one no list in the file could be read.
pub(super) const DICTIONARY: &[u8] = include_bytes!("paths.dict");
/// 5 torrents a second leave time for more than the usual 3.
const LEVEL: i32 = 9;

static PACKING: LazyLock<EncoderDictionary<'static>> =
    LazyLock::new(|| EncoderDictionary::copy(DICTIONARY, LEVEL));
static UNPACKING: LazyLock<DecoderDictionary<'static>> =
    LazyLock::new(|| DecoderDictionary::copy(DICTIONARY));

const SEAL: usize = 4;

#[derive(Clone, Copy)]
enum Row {
    Record = 1,
    List = 2,
    Seen = 3,
}

fn seal(row: Row, id: u64, body: &[u8]) -> [u8; SEAL] {
    let of = Sha256::new_with_prefix([row as u8])
        .chain_update(id.to_le_bytes())
        .chain_update(body)
        .finalize();
    [of[0], of[1], of[2], of[3]]
}

fn sealed(row: Row, id: u64, mut body: Vec<u8>) -> Vec<u8> {
    let seal = seal(row, id, &body);
    body.extend(seal);
    body
}

fn unsealed(row: Row, id: u64, bytes: &[u8]) -> Option<&[u8]> {
    let (body, theirs) = bytes.split_last_chunk()?;
    (seal(row, id, body) == *theirs).then_some(body)
}

/// The key of the title stands in front, since a later Sift may read another title out of the same name, and the row of
/// the old one has to be found when the torrent goes.
pub(super) fn record(id: u64, title: Option<[u8; 16]>, head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + head.len() + SEAL);
    out.push(title.is_some().into());
    out.extend(title.iter().flatten());
    out.extend(head);
    sealed(Row::Record, id, out)
}

pub(super) fn open_record(id: u64, bytes: &[u8]) -> Option<(Option<[u8; 16]>, &[u8])> {
    let (has, rest) = unsealed(Row::Record, id, bytes)?.split_first()?;
    match has {
        0 => Some((None, rest)),
        1 => rest.split_first_chunk().map(|(t, rest)| (Some(*t), rest)),
        _ => None,
    }
}

pub(super) fn list(id: u64, packed: &[u8]) -> Vec<u8> {
    sealed(Row::List, id, packed.to_vec())
}

/// Without unpacking it.
pub(super) fn list_is_whole(id: u64, bytes: &[u8]) -> bool {
    unsealed(Row::List, id, bytes).is_some()
}

pub(super) fn seen(id: u64, seen: &Seen) -> Vec<u8> {
    let Seen {
        first,
        last,
        times,
        nodes,
        peers,
    } = seen;
    let mut out = Vec::with_capacity(40);
    // Enough for another 34,000 years, and what is not needed is left out
    let mut number = |n: u64, bytes: usize| out.extend(&n.to_le_bytes()[..bytes]);
    number((*first).min(LAST_TIME), 5);
    number((*last).min(LAST_TIME), 5);
    number((*times).into(), 4);
    number((*nodes).into(), 4);
    if let Some(Peers { count, at }) = peers {
        number((*count).into(), 2);
        number((*at).min(LAST_TIME), 5);
    }
    sealed(Row::Seen, id, out)
}

const LAST_TIME: u64 = (1 << 40) - 1;

pub(super) fn open_seen(id: u64, bytes: &[u8]) -> Option<Seen> {
    let mut rest = unsealed(Row::Seen, id, bytes)?;
    let mut number = |bytes: usize| {
        let (these, after) = rest.split_at_checked(bytes)?;
        rest = after;
        let mut n = [0; 8];
        n[..bytes].copy_from_slice(these);
        Some(u64::from_le_bytes(n))
    };
    let (first, last) = (number(5)?, number(5)?);
    let (times, nodes) = (number(4)? as u32, number(4)? as u32);
    let peers = match number(2) {
        Some(count) => Some(Peers {
            count: count as u16,
            at: number(5)?,
        }),
        None => None,
    };
    rest.is_empty().then_some(Seen {
        first,
        last,
        times,
        nodes,
        peers,
    })
}

/// Compresses lists, one after the other.
pub(super) struct Packer(Compressor<'static>);

impl fmt::Debug for Packer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Packer")
    }
}

const PLAIN: u8 = 0;
const ZSTD: u8 = 1;

impl Packer {
    pub fn new() -> Result<Self, Fault> {
        let mut zip = Compressor::with_prepared_dictionary(&PACKING)?;
        // The seal finds damage, and the schema says which dictionary it is
        use zstd::zstd_safe::CParameter::{ChecksumFlag, DictIdFlag};
        zip.set_parameter(ChecksumFlag(false))?;
        zip.set_parameter(DictIdFlag(false))?;
        Ok(Self(zip))
    }

    /// Leaves it as it is where compressing gains nothing, as for a single file.
    pub fn pack(&mut self, list: Vec<u8>) -> Vec<u8> {
        let (kind, body) = match self.0.compress(&list) {
            Ok(packed) if packed.len() < list.len() => (ZSTD, packed),
            _ => (PLAIN, list),
        };
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(kind);
        out.extend(body);
        out
    }
}

/// Unpacks lists. Each says in front how long it is, and that is held to the limit before any memory is taken for it.
pub(super) struct Unpacker(Decompressor<'static>);

impl Unpacker {
    pub fn new() -> Result<Self, Fault> {
        Ok(Self(Decompressor::with_prepared_dictionary(&UNPACKING)?))
    }

    pub fn list(&mut self, id: u64, bytes: &[u8]) -> Option<Vec<u8>> {
        let (kind, body) = unsealed(Row::List, id, bytes)?.split_first()?;
        match *kind {
            PLAIN => (body.len() <= MAX_LIST).then(|| body.to_vec()),
            ZSTD => {
                let len = usize::try_from(get_frame_content_size(body).ok()??).ok()?;
                if len > MAX_LIST {
                    return None;
                }
                let list = self.0.decompress(body, len).ok()?;
                (list.len() == len).then_some(list)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
