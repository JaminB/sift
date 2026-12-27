//! The values of the store's tables. Behind each stands a seal of four bytes over the table, the id and the bytes.
//!
//! The seal is against accidents only: a damaged page, a row under another id. Whoever can write the file can make one.

use super::{Peers, Seen};
use miniz_oxide::{deflate::compress_to_vec, inflate::decompress_slice_iter_to_slice};
use sha2::{Digest, Sha256};
use sift_core::record::{Hashes, MAX_LIST, Stored};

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

/// Whose record a row is.
pub(super) fn hashes(id: u64, bytes: &[u8]) -> Option<Hashes> {
    let (_, head) = open_record(id, bytes)?;
    Stored::hashes(head)
}

pub(super) fn list(id: u64, packed: &[u8]) -> Vec<u8> {
    sealed(Row::List, id, packed.to_vec())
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

const PLAIN: u8 = 0;
const DEFLATE: u8 = 1;
/// 5 torrents a second leave time for it. The highest, 10, gave the same sizes.
const LEVEL: u8 = 9;

/// Bytes that say how long an unpacked list is, less one. They cannot say more than the limit.
const LEN: usize = 3;
const _: () = assert!(MAX_LIST == 1 << (8 * LEN));

/// Compresses a list. It stays as it is where that gains nothing, as for a single file.
pub(super) fn pack(list: &[u8]) -> Vec<u8> {
    let zipped = compress_to_vec(list, LEVEL);
    let (kind, len, body) = match list.len() {
        n if n <= MAX_LIST && zipped.len() + LEN < n => {
            (DEFLATE, (n - 1).to_le_bytes(), &zipped[..])
        }
        _ => (PLAIN, [0; 8], list),
    };
    let mut out = Vec::with_capacity(1 + LEN + body.len());
    out.push(kind);
    if kind == DEFLATE {
        out.extend(&len[..LEN]);
    }
    out.extend(body);
    out
}

/// Unpacks a list into the memory it says it needs, which is no more than the limit, and into no more than that.
pub(super) fn open_list(id: u64, bytes: &[u8]) -> Option<Vec<u8>> {
    let (kind, body) = unsealed(Row::List, id, bytes)?.split_first()?;
    match *kind {
        PLAIN => (body.len() <= MAX_LIST).then(|| body.to_vec()),
        DEFLATE => {
            let (len, body) = body.split_first_chunk::<LEN>()?;
            let len = 1 + len.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b));
            let mut list = vec![0; len];
            // Raw deflate: the seal has found any damage
            let there = decompress_slice_iter_to_slice(&mut list, [body].into_iter(), false, true);
            (there == Ok(len)).then_some(list)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
