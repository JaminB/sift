//! A record as the store keeps it (SPEC 8.6): what is said once, and apart from it the list of files, which is by far the
//! longer part and is compressed.
//!
//! Numbers take as many bytes as they need, seven bits in each, and have one form only. The list has the lengths first,
//! then the marks, then the paths: each part looks like itself, which helps the compressor.
//!
//! What is read back is held to the same as a record from the pipe ([`Loose`]). A file on the disk can be damaged or
//! changed by another program.

use super::{
    FILE_BYTES, File, HEAD_BYTES, Hashes, Loose, MAX_EXTRA, MAX_FILES, MAX_NAME, MAX_OTHER_KEYS,
    Record, V2Hash, bits, flags, marks, oddities,
};
use crate::{
    identity::{self, Identity},
    pipe::{
        MAX_RECORD,
        frame::{Reader, Writer},
    },
    text::{Oddities, is_clean},
};
use sift_wire::id::InfoHash;
use std::fmt;

/// The longest a list can be. On the pipe the same files take more, and a record there is no longer than this.
pub const MAX_LIST: usize = MAX_RECORD;

/// A record in two parts.
#[derive(Clone, PartialEq, Eq)]
pub struct Stored {
    pub head: Vec<u8>,
    pub list: Vec<u8>,
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Stored")
    }
}

/// Stands behind each path. No cleaned path holds one.
const END: u8 = b'\n';

impl Stored {
    /// The hashes that stand in a head, without reading the rest: enough to see whose record it is.
    pub fn hashes(head: &[u8]) -> Option<Hashes> {
        front(&mut Reader::new(head)).map(|(_, _, hashes)| hashes)
    }
}

/// What a head begins with: single, private, which texts there are, halves that differ; the oddities; the hashes.
fn front(r: &mut Reader) -> Option<([bool; 6], Oddities, Hashes)> {
    let [single, private, a, b, c, halves_differ, d, e] = flags(r.u8()?)?;
    let oddities = oddities(r.u8()?)?;
    let hashes = match [d, e] {
        [false, false] => Hashes::V1(InfoHash(r.array()?)),
        [true, false] => Hashes::V2(V2Hash(r.array()?)),
        [false, true] => Hashes::Hybrid(InfoHash(r.array()?), V2Hash(r.array()?)),
        [true, true] => return None,
    };
    Some(([single, private, a, b, c, halves_differ], oddities, hashes))
}

impl Record {
    /// `None` for one that could not be read back, which neither the parser nor the pipe can make.
    pub fn to_store(&self) -> Option<Stored> {
        // Taken apart, so that a new field has to be thought of here too. It needs a new schema
        let Self {
            hashes,
            name,
            single,
            files,
            padding,
            piece_length,
            piece_count,
            private,
            source,
            publisher,
            publisher_url,
            other_keys,
            similar,
            collections,
            dict_size,
            oddities,
            derived: _,
            identities,
            halves_differ,
        } = self;
        let mut w = Writer::default();
        let kind = match hashes {
            Hashes::V1(_) => [false, false],
            Hashes::V2(_) => [true, false],
            Hashes::Hybrid(..) => [false, true],
        };
        let others = [source, publisher, publisher_url];
        let [a, b, c] = others.map(Option::is_some);
        let [d, e] = kind;
        w.u8(bits([*single, *private, a, b, c, *halves_differ, d, e]));
        w.u8(bits(marks(*oddities)));
        match hashes {
            Hashes::V1(v1) => w.raw(&v1.0),
            Hashes::V2(v2) => w.raw(&v2.0),
            Hashes::Hybrid(v1, v2) => {
                w.raw(&v1.0);
                w.raw(&v2.0);
            }
        }
        for n in [*padding, *similar, *collections, *dict_size] {
            number(&mut w, n.into());
        }
        number(&mut w, *piece_length);
        number(&mut w, *piece_count);
        text(&mut w, name);
        others.into_iter().flatten().for_each(|t| text(&mut w, t));
        number(&mut w, other_keys.len() as u64);
        other_keys.iter().for_each(|t| text(&mut w, t));
        number(&mut w, identities.len() as u64);
        for Identity { file, id } in identities {
            w.u8(id.kind());
            number(&mut w, (*file).into());
            w.raw(id.bytes());
        }
        let list = list(files, single.then_some(name))?;
        let fits = w.0.len() <= HEAD_BYTES && list.len() <= MAX_LIST;
        fits.then(|| Stored {
            head: w.0.to_vec(),
            list,
        })
    }

    /// `None` for whatever [`to_store`](Self::to_store) could not have written.
    pub fn from_store(head: &[u8], list: &[u8]) -> Option<Self> {
        let r = &mut Reader::new(head);
        let ([single, private, a, b, c, halves_differ], oddities, hashes) = front(r)?;
        let [padding, similar, collections, dict_size] = [(); 4].map(|()| small(r));
        let (piece_length, piece_count) = (take(r)?, take(r)?);
        let name = cleaned(r, MAX_NAME)?;
        let mut other = |there| match there {
            true => cleaned(r, MAX_EXTRA).map(Some),
            false => Some(None),
        };
        let (source, publisher, publisher_url) = (other(a)?, other(b)?, other(c)?);
        let count = take(r)?;
        if count > MAX_OTHER_KEYS as u64 {
            return None;
        }
        let other_keys = (0..count)
            .map(|_| cleaned(r, MAX_EXTRA))
            .collect::<Option<_>>()?;
        let count = take(r)?;
        if count > identity::MAX_IDENTITIES as u64 {
            return None;
        }
        let mut identities = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let (kind, file) = (r.u8()?, small(r)?);
            let id = identity::Print::read(kind, r)?;
            identities.push(Identity { file, id });
        }
        if r.left() > 0 {
            return None;
        }
        let files = read_list(list, single.then_some(&name))?;
        // Short paths take more on the pipe than here. With the longest head, as `longest` counts it
        let piped: usize = files.iter().map(|f| FILE_BYTES + f.path.len()).sum();
        if HEAD_BYTES + piped > MAX_RECORD {
            return None;
        }
        Loose {
            hashes,
            name,
            single,
            files,
            padding: padding?,
            piece_length,
            piece_count,
            private,
            source,
            publisher,
            publisher_url,
            other_keys,
            similar: similar?,
            collections: collections?,
            dict_size: dict_size?,
            oddities,
            identities,
            halves_differ,
        }
        .checked()
    }
}

/// The path of a torrent that is one file is its name, and is not written.
fn list(files: &[File], only: Option<&String>) -> Option<Vec<u8>> {
    let mut w = Writer::default();
    let text: usize = files.iter().map(|f| f.path.len() + 1).sum();
    w.reserve(5 + files.len() * (10 + MARKS) + text);
    number(&mut w, files.len() as u64);
    files.iter().for_each(|f| number(&mut w, f.length));
    files.iter().for_each(|f| w.u8(f.marks()));
    files.iter().for_each(|f| w.u8(f.beside.byte()));
    if let Some(name) = only {
        if !matches!(files, [f] if f.path == *name) {
            return None;
        }
    } else {
        for f in files {
            if f.path.as_bytes().contains(&END) {
                return None;
            }
            w.raw(f.path.as_bytes());
            w.u8(END);
        }
    }
    Some(w.0.to_vec())
}

/// Attributes with oddities, and what the other spelling of the name says.
const MARKS: usize = 2;

fn read_list(list: &[u8], only: Option<&String>) -> Option<Vec<File>> {
    if list.len() > MAX_LIST {
        return None;
    }
    let r = &mut Reader::new(list);
    let count = usize::try_from(take(r)?).ok()?;
    if !(1..=MAX_FILES).contains(&count) || only.is_some() && count > 1 {
        return None;
    }
    let lengths: Vec<_> = (0..count).map(|_| take(r)).collect::<Option<_>>()?;
    let rest = r.rest();
    let (marks, rest) = rest.split_at_checked(count)?;
    let (beside, paths) = rest.split_at_checked(count)?;
    let paths = match only {
        Some(_) if !paths.is_empty() => return None,
        Some(name) => name,
        None => str::from_utf8(paths).ok()?.strip_suffix(char::from(END))?,
    };
    let mut files = Vec::with_capacity(count);
    let mut paths = paths.split(char::from(END));
    for ((length, marks), beside) in lengths.into_iter().zip(marks).zip(beside) {
        files.push(File::checked(paths.next()?, length, *marks, *beside)?);
    }
    paths.next().is_none().then_some(files)
}

fn number(w: &mut Writer, mut n: u64) {
    while n >= 128 {
        w.u8(n as u8 | 128);
        n >>= 7;
    }
    w.u8(n as u8);
}

/// Only the shortest form: one number has one way to be written.
fn take(r: &mut Reader) -> Option<u64> {
    let mut n = 0;
    for at in (0..64).step_by(7) {
        let byte = r.u8()?;
        let part = u64::from(byte & 127);
        if part << at >> at != part || byte == 0 && at > 0 {
            return None;
        }
        n |= part << at;
        if byte < 128 {
            return Some(n);
        }
    }
    None
}

fn small(r: &mut Reader) -> Option<u32> {
    take(r)?.try_into().ok()
}

fn text(w: &mut Writer, text: &str) {
    number(w, text.len() as u64);
    w.raw(text.as_bytes());
}

fn cleaned(r: &mut Reader, max: usize) -> Option<String> {
    let len = usize::try_from(take(r)?).ok()?;
    let text = str::from_utf8(r.some(len)?).ok()?;
    is_clean(text, max).then(|| text.to_owned())
}

#[cfg(test)]
mod tests;
