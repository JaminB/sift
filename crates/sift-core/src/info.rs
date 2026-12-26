//! From the bytes of an info dict to a record, in two steps with the content filter in between (SPEC 4.1, 7).
//!
//! [`Unfiltered::parse`] checks every limit and copies nothing. What it gives has no way to look at a name:
//! the only thing to do with it is [`Unfiltered::filter`], which shows the filter every string and gives a [`Cleared`]
//! if it passed. Everything else starts from there.
//!
//! What breaks a rule is refused whole, never cut short. That includes whatever two programs could read in two ways: a
//! key that is there twice, a file list that contradicts the other one of a hybrid. Otherwise the filter could read one
//! name while somebody else sees another.

use crate::{
    record::{Attributes, File, Hashes, Record, V2Hash, describe},
    text::{Oddities, Scratch, clean},
};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use sift_wire::{
    bencode::{self, Entries, Limits, Value},
    id::InfoHash,
    peer::{HashKind, Verified},
};
use std::fmt;

// SPEC 13, each refused whole
pub const MAX_DICT: usize = 16 << 20;
pub const MAX_NAME: usize = 1024;
pub const MAX_COMPONENT: usize = 255;
pub const MAX_DEPTH: usize = 32;
/// Padding files are not counted. There is never more than one of them for each file.
pub const MAX_FILES: usize = 100_000;
pub const MAX_EXTRA: usize = 512;
pub const MAX_OTHER_KEYS: usize = 16;

/// The smallest piece length of BEP 52. Every other one is a power of two above it.
const BLOCK: u64 = 16_384;
/// How older programs name the files they fill gaps with (BEP 47 marks them with `attr` instead).
const PADDING: &[u8] = b"_____padding_file_";

/// Why an info dict gives no record. None of them says what was in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Found under SHA-1 but only v2, or the other way round. No program would look for it there.
    WrongKind,
    Bencode(bencode::Error),
    /// A key that must be there is missing, or something is of the wrong kind.
    Malformed,
    /// A key is there twice.
    Repeated,
    /// A `meta version` that Sift does not know.
    Version,
    /// Lengths, piece length and piece hashes do not go together.
    Sizes,
    /// The two file lists of a hybrid are not the same.
    TwoLists,
    LongName,
    LongComponent,
    TooDeep,
    TooManyFiles,
    LongPaths,
    LongExtra,
    TooManyKeys,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::WrongKind => "a hash of the other kind",
            Refusal::Bencode(e) => return e.fmt(f),
            Refusal::Malformed => "not a valid info dict",
            Refusal::Repeated => "a key is there twice",
            Refusal::Version => "an unknown version",
            Refusal::Sizes => "sizes that do not add up",
            Refusal::TwoLists => "two file lists that differ",
            Refusal::LongName => "the name is too long",
            Refusal::LongComponent => "a part of a path is too long",
            Refusal::TooDeep => "a path of too many parts",
            Refusal::TooManyFiles => "too many files",
            Refusal::LongPaths => "too much text in paths",
            Refusal::LongExtra => "another string is too long",
            Refusal::TooManyKeys => "too many other keys",
        })
    }
}

impl std::error::Error for Refusal {}

/// The content filter, as a parse needs it. Only `sift-filter` may implement it (a scan in `workspace.rs` looks): one
/// that lets everything pass would be the off switch that must not exist (SPEC 4.1).
pub trait Filter {
    /// One string of the torrent at hand. Bytes, since a name need not be UTF-8.
    fn read(&mut self, place: Place, text: &[u8]);

    /// Whether all that was read may be kept, now that it was all of it. Rules can span several strings.
    fn passes(&mut self) -> bool;
}

/// Where a string stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Place {
    Name,
    /// One part of a file's path. A directory comes once for all the files in it that follow each other.
    Component,
    /// `source` and the like, and the names of keys Sift does not know.
    Other,
}

/// The content filter said no. That is all there is to know about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// A checked info dict that no filter has read yet.
pub struct Unfiltered<'a> {
    parts: Parts<'a>,
    hashes: Hashes,
}

/// An info dict whose every kept string was read by the filter, and passed.
pub struct Cleared<'a> {
    parts: Parts<'a>,
    hashes: Hashes,
}

struct Parts<'a> {
    size: usize,
    name: &'a [u8],
    /// `name`, when `name.utf-8` is the one kept. Only the filter reads it.
    name_beside: Option<&'a [u8]>,
    single: bool,
    piece_length: u64,
    /// The v1 piece hashes, 20 bytes each.
    pieces: Option<&'a [u8]>,
    paths: Paths<'a>,
    files: Vec<Entry<'a>>,
    /// v1 only, padding included.
    spans: Vec<Span>,
    private: bool,
    source: Option<&'a [u8]>,
    publisher: Option<&'a [u8]>,
    publisher_url: Option<&'a [u8]>,
    other_keys: Vec<&'a [u8]>,
    similar: usize,
    collections: usize,
}

struct Entry<'a> {
    /// The last part of its path.
    leaf: u32,
    /// The same of its other spelling: `path`, when `path.utf-8` is the one kept.
    beside: Option<u32>,
    length: u64,
    attributes: Attributes,
    root: Option<&'a [u8; 32]>,
}

/// Where a file's bytes lie in a v1 torrent, for file identity (SPEC 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub offset: u64,
    pub length: u64,
    /// Its place in [`Record::files`], or `None` for padding.
    pub file: Option<u32>,
}

/// Every part of every path, each with the one before it. A directory is held once for all files that follow each other
/// in it, so memory and the filter's work follow the size of the dict and not that of the paths written out.
struct Paths<'a> {
    parts: Vec<(Option<u32>, &'a [u8])>,
    /// How much the paths of a tree may still come to written out, a separator each. It names a directory once, so
    /// 100 KB of it can hold thousands of files under one path of 8 KB. Holding it to the size a dict may have refuses
    /// nothing that a v1 list could say, since that one writes its paths out itself.
    room: usize,
}

impl<'a> Paths<'a> {
    fn push(&mut self, parent: Option<u32>, part: &'a [u8]) -> u32 {
        self.parts.push((parent, part));
        // There are fewer than bytes in the dict
        self.parts.len() as u32 - 1
    }

    fn write_out(&mut self, bytes: usize) -> Result<(), Refusal> {
        self.room = self.room.checked_sub(bytes).ok_or(Refusal::LongPaths)?;
        Ok(())
    }

    /// Adds a v1 path and gives its last part. `trail` is the path before it.
    fn list(&mut self, path: Value<'_, 'a>, trail: &mut Vec<u32>) -> Result<u32, Refusal> {
        let mut depth = 0;
        for part in path.list().ok_or(Refusal::Malformed)? {
            let part = component(part.bytes().ok_or(Refusal::Malformed)?)?;
            if depth == MAX_DEPTH {
                return Err(Refusal::TooDeep);
            }
            let known = trail.get(depth).map(|i| self.parts[*i as usize].1);
            if known != Some(part) {
                trail.truncate(depth);
                trail.push(self.push(trail.last().copied(), part));
            }
            depth += 1;
        }
        trail.truncate(depth);
        trail.last().copied().ok_or(Refusal::Malformed)
    }

    /// The parts of a path from the last to the first.
    fn up(&self, leaf: u32) -> impl Iterator<Item = &'a [u8]> {
        let mut at = Some(leaf);
        std::iter::from_fn(move || {
            let (parent, part) = self.parts[at? as usize];
            at = parent;
            Some(part)
        })
    }
}

fn component(part: &[u8]) -> Result<&[u8], Refusal> {
    match part.len() <= MAX_COMPONENT {
        true => Ok(part),
        false => Err(Refusal::LongComponent),
    }
}

/// The values of these keys. Refuses a dict that has one of them twice, and shows `others` the rest.
fn pick<'d, 'a, const N: usize>(
    dict: Value<'d, 'a>,
    keys: [&str; N],
    mut others: impl FnMut(&'a [u8]) -> Result<(), Refusal>,
) -> Result<[Option<Value<'d, 'a>>; N], Refusal> {
    let mut found = [None; N];
    for (key, value) in dict.dict().ok_or(Refusal::Malformed)? {
        match keys.iter().position(|k| k.as_bytes() == key) {
            Some(n) if found[n].is_some() => return Err(Refusal::Repeated),
            Some(n) => found[n] = Some(value),
            None => others(key)?,
        }
    }
    Ok(found)
}

/// A key that may be missing but must not be anything else than text.
fn text<'a>(value: Option<Value<'_, 'a>>) -> Result<Option<&'a [u8]>, Refusal> {
    value
        .map(|v| v.bytes().ok_or(Refusal::Malformed))
        .transpose()
}

fn size(value: Option<Value>) -> Result<u64, Refusal> {
    let n = value.and_then(|v| v.int()).ok_or(Refusal::Malformed)?;
    u64::try_from(n).map_err(|_| Refusal::Sizes)
}

/// Sums stay within what an `i64` holds: other programs and most formats have no more.
fn add(sum: u64, length: u64) -> Result<u64, Refusal> {
    sum.checked_add(length)
        .filter(|n| i64::try_from(*n).is_ok())
        .ok_or(Refusal::Sizes)
}

fn attributes(attr: Option<Value>) -> (Attributes, bool) {
    let has = |c| attr.and_then(|v| v.bytes()).is_some_and(|b| b.contains(&c));
    let kept = Attributes {
        executable: has(b'x'),
        hidden: has(b'h'),
        symlink: has(b'l'),
    };
    (kept, has(b'p'))
}

impl<'a> Unfiltered<'a> {
    /// Reads an info dict of at most `max` bytes. Its paths written out may come to `max` bytes as well.
    ///
    /// Bytes whose hash nobody checked cannot get here: only a finished fetch makes a [`Verified`]. They stay where they
    /// are, in the memory that is wiped with it.
    pub fn parse(dict: &'a Verified, max: usize) -> Result<Self, Refusal> {
        Self::read(dict.bytes(), dict.matched(), max)
    }

    fn read(dict: &'a [u8], found_by: HashKind, max: usize) -> Result<Self, Refusal> {
        let max = max.min(MAX_DICT);
        let doc = bencode::parse(dict, &Limits::info(max)).map_err(Refusal::Bencode)?;
        let (parts, is_v2) = Parts::read(doc.root(), dict.len(), max)?;
        let v1 = || InfoHash(Sha1::digest(dict).into());
        let v2 = || V2Hash(Sha256::digest(dict).into());
        let hashes = match (parts.pieces.is_some(), is_v2, found_by) {
            (true, false, HashKind::V1) => Hashes::V1(v1()),
            (false, true, HashKind::V2) => Hashes::V2(v2()),
            (true, true, _) => Hashes::Hybrid(v1(), v2()),
            _ => return Err(Refusal::WrongKind),
        };
        Ok(Unfiltered { parts, hashes })
    }

    /// Has the filter read every string that would be kept, and gives them back only if it passes them.
    ///
    /// Each is read as it was received. Where the text that would be kept is another, that is read too. Also read are
    /// the other spellings of a name (`name` beside `name.utf-8`, both paths of a file) and the names of padding: they
    /// are not kept, but another program may show them.
    pub fn filter(self, filter: &mut impl Filter) -> Result<Cleared<'a>, Refused> {
        // Dropped, and so wiped, before anything is answered
        self.parts.show(&mut Scratch::new(MAX_NAME), filter);
        match filter.passes() {
            true => Ok(Cleared {
                parts: self.parts,
                hashes: self.hashes,
            }),
            false => Err(Refused),
        }
    }
}

impl fmt::Debug for Unfiltered<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an unfiltered info dict of {} bytes", self.parts.size)
    }
}

impl<'a> Cleared<'a> {
    /// What is kept of the torrent, with everything that can be told from it.
    pub fn record(&self) -> Record {
        let p = &self.parts;
        let mut oddities = Oddities::default();
        let mut keep = |raw: &[u8]| {
            let mut out = String::with_capacity(raw.len());
            oddities.add(clean(raw, &mut out));
            out
        };
        let name = keep(p.name);
        let source = p.source.map(&mut keep);
        let publisher = p.publisher.map(&mut keep);
        let publisher_url = p.publisher_url.map(&mut keep);
        let other_keys = p.other_keys.iter().map(|k| keep(k)).collect();
        let mut parts = Vec::with_capacity(MAX_DEPTH);
        let mut files = Vec::with_capacity(p.files.len());
        for f in &p.files {
            parts.clear();
            parts.extend(p.paths.up(f.leaf));
            let bytes = parts.iter().map(|part| part.len() + 1).sum();
            let mut path = String::with_capacity(bytes);
            for (n, part) in parts.iter().rev().enumerate() {
                if n > 0 {
                    path.push('/');
                }
                oddities.add(clean(part, &mut path));
            }
            files.push(File {
                path,
                length: f.length,
                attributes: f.attributes,
            });
        }
        let derived = describe(&name, &files);
        Record {
            hashes: self.hashes,
            name,
            single: p.single,
            padding: p.spans.iter().filter(|s| s.file.is_none()).count() as u32,
            piece_length: p.piece_length,
            piece_count: p.piece_count(),
            private: p.private,
            source,
            publisher,
            publisher_url,
            other_keys,
            similar: p.similar as u32,
            collections: p.collections as u32,
            dict_size: p.size as u32,
            oddities,
            derived,
            files,
        }
    }

    pub fn piece_length(&self) -> u64 {
        self.parts.piece_length
    }

    /// The v1 piece hashes, 20 bytes each: one for every piece length of the bytes the spans cover.
    pub fn piece_hashes(&self) -> Option<&'a [u8]> {
        self.parts.pieces
    }

    /// The files of a v1 or hybrid torrent as they lie one after the other, padding included. Empty for v2 only.
    pub fn spans(&self) -> &[Span] {
        &self.parts.spans
    }

    /// The v2 `pieces root` of each file, in the order of [`Record::files`]. An empty file has none.
    pub fn roots(&self) -> impl Iterator<Item = Option<&'a [u8; 32]>> {
        self.parts.files.iter().map(|f| f.root)
    }
}

impl fmt::Debug for Cleared<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a filtered info dict of {} bytes", self.parts.size)
    }
}

impl<'a> Parts<'a> {
    /// Also says whether it is v2. It is v1 if it has piece hashes.
    fn read(root: Value<'_, 'a>, size_of_dict: usize, max: usize) -> Result<(Self, bool), Refusal> {
        let mut other_keys: Vec<&[u8]> = Vec::new();
        let [
            name,
            name_utf8,
            piece_length,
            pieces,
            length,
            files,
            attr,
            version,
            tree,
            private,
            source,
            publisher,
            publisher_url,
            similar,
            collections,
            // Hashes the uploader claims (SPEC 7). Nobody looks at them yet
            _,
            _,
            _,
            _,
        ] = pick(
            root,
            [
                "name",
                "name.utf-8",
                "piece length",
                "pieces",
                "length",
                "files",
                "attr",
                "meta version",
                "file tree",
                "private",
                "source",
                "publisher",
                "publisher-url",
                "similar",
                "collections",
                "md5sum",
                "sha1",
                "ed2k",
                "filehash",
            ],
            |key| {
                if other_keys.contains(&key) {
                    return Err(Refusal::Repeated);
                }
                if key.len() > MAX_EXTRA {
                    return Err(Refusal::LongExtra);
                }
                if other_keys.len() == MAX_OTHER_KEYS {
                    return Err(Refusal::TooManyKeys);
                }
                other_keys.push(key);
                Ok(())
            },
        )?;

        let plain = text(name)?;
        let utf8 = text(name_utf8)?;
        if plain.into_iter().chain(utf8).any(|n| n.len() > MAX_NAME) {
            return Err(Refusal::LongName);
        }
        let name = utf8.or(plain).ok_or(Refusal::Malformed)?;

        let is_v2 = match version.map(|v| v.int()) {
            None | Some(Some(1)) => false,
            Some(Some(2)) => true,
            Some(Some(_)) => return Err(Refusal::Version),
            Some(None) => return Err(Refusal::Malformed),
        };
        if is_v2 != tree.is_some() {
            return Err(Refusal::Malformed);
        }
        let piece_length = size(piece_length)?;
        if piece_length == 0 || is_v2 && !(piece_length >= BLOCK && piece_length.is_power_of_two())
        {
            return Err(Refusal::Sizes);
        }

        let mut parts = Parts {
            size: size_of_dict,
            name,
            name_beside: utf8.and(plain),
            single: length.is_some(),
            piece_length,
            pieces: text(pieces)?,
            paths: Paths {
                parts: Vec::new(),
                room: max,
            },
            files: Vec::new(),
            spans: Vec::new(),
            private: private.and_then(|v| v.int()).is_some_and(|n| n != 0),
            source: extra(source)?,
            publisher: extra(publisher)?,
            publisher_url: extra(publisher_url)?,
            other_keys,
            similar: list_length(similar),
            collections: list_length(collections),
        };
        match (length, files, parts.pieces) {
            (Some(length), None, Some(_)) => {
                // The torrent and its one file have the same name, so the limit for names is the one that holds
                let entry = Entry {
                    leaf: parts.paths.push(None, name),
                    beside: parts.name_beside.map(|n| parts.paths.push(None, n)),
                    length: size(Some(length))?,
                    attributes: attributes(attr).0,
                    root: None,
                };
                parts.spans.push(Span {
                    offset: 0,
                    length: entry.length,
                    file: Some(0),
                });
                parts.files.push(entry);
            }
            (None, Some(files), Some(_)) => parts.list(files)?,
            (None, None, None) if is_v2 => {}
            _ => return Err(Refusal::Malformed),
        }
        parts.check_pieces()?;
        if let Some(tree) = tree {
            let v1 = std::mem::take(&mut parts.files);
            parts.tree(tree)?;
            if parts.pieces.is_some() && !parts.tree_is(&v1) {
                return Err(Refusal::TwoLists);
            }
        }
        if parts.files.is_empty() {
            return Err(Refusal::Malformed);
        }
        Ok((parts, is_v2))
    }

    /// The files of a v1 dict.
    fn list(&mut self, files: Value<'_, 'a>) -> Result<(), Refusal> {
        let (mut offset, mut trail, mut trail_beside) = (0, Vec::new(), Vec::new());
        for file in files.list().ok_or(Refusal::Malformed)? {
            let keys = ["length", "path", "path.utf-8", "attr"];
            let [length, path, utf8, attr] = pick(file, keys, |_| Ok(()))?;
            let length = size(length)?;
            let plain = path
                .map(|p| self.paths.list(p, &mut trail_beside))
                .transpose()?;
            let utf8 = utf8.map(|p| self.paths.list(p, &mut trail)).transpose()?;
            let leaf = utf8.or(plain).ok_or(Refusal::Malformed)?;
            let end = add(offset, length)?;
            let (attributes, marked) = attributes(attr);
            // Anyone can write the mark on anything. Only what fills a gap is taken for padding: shorter than a piece
            // and up to its end. So one follows another file, and there are never more of them than files.
            let named = self.paths.parts[leaf as usize].1.starts_with(PADDING);
            let fills = length > 0 && length < self.piece_length && end % self.piece_length == 0;
            let padding = (marked || named) && fills;
            self.spans.push(Span {
                offset,
                length,
                file: (!padding).then_some(self.files.len() as u32),
            });
            if !padding {
                self.keep(Entry {
                    leaf,
                    beside: utf8.and(plain),
                    length,
                    attributes,
                    root: None,
                })?;
            }
            offset = end;
        }
        Ok(())
    }

    fn keep(&mut self, file: Entry<'a>) -> Result<(), Refusal> {
        if self.files.len() == MAX_FILES {
            return Err(Refusal::TooManyFiles);
        }
        self.files.push(file);
        Ok(())
    }

    /// Whether there is one v1 hash for each piece of all files.
    fn check_pieces(&self) -> Result<(), Refusal> {
        let end = self.spans.last().map_or(0, |s| s.offset + s.length);
        let count = end.div_ceil(self.piece_length);
        match self.pieces {
            Some(p) if p.len() % 20 != 0 || p.len() as u64 / 20 != count => Err(Refusal::Sizes),
            _ => Ok(()),
        }
    }

    /// The files of a v2 dict: directories in directories, and in each file's place one with the empty key.
    fn tree(&mut self, tree: Value<'_, 'a>) -> Result<(), Refusal> {
        struct Open<'d, 'a> {
            rest: Entries<'d, 'a>,
            part: Option<u32>,
            /// The length of its path written out.
            bytes: usize,
        }
        let mut total = 0;
        let mut open = vec![Open {
            rest: tree.dict().ok_or(Refusal::Malformed)?,
            part: None,
            bytes: 0,
        }];
        while let Some(dir) = open.last_mut() {
            let Some((name, value)) = dir.rest.next() else {
                open.pop();
                continue;
            };
            if name.is_empty() {
                // A directory that is a file as well, or no name at all
                return Err(Refusal::Malformed);
            }
            let bytes = dir.bytes + component(name)?.len() + 1;
            let part = self.paths.push(dir.part, name);
            let mut inside = value.dict().ok_or(Refusal::Malformed)?;
            let file = value.dict().and_then(|mut d| d.next());
            if let Some((b"", file)) = file {
                if inside.nth(1).is_some() {
                    return Err(Refusal::Malformed);
                }
                self.paths.write_out(bytes)?;
                let [length, root, attr] =
                    pick(file, ["length", "pieces root", "attr"], |_| Ok(()))?;
                let length = size(length)?;
                total = add(total, length)?;
                let root = match length {
                    0 => None,
                    _ => Some(
                        text(root)?
                            .and_then(|r| r.try_into().ok())
                            .ok_or(Refusal::Malformed)?,
                    ),
                };
                self.keep(Entry {
                    leaf: part,
                    beside: None,
                    length,
                    attributes: attributes(attr).0,
                    root,
                })?;
            } else if open.len() == MAX_DEPTH {
                return Err(Refusal::TooDeep);
            } else {
                open.push(Open {
                    rest: inside,
                    part: Some(part),
                    bytes,
                });
            }
        }
        if self.pieces.is_none() {
            let only = self.files.first().filter(|_| self.files.len() == 1);
            self.single = only.is_some_and(|f| self.paths.up(f.leaf).eq([self.name]));
        }
        Ok(())
    }

    /// Whether the files of the tree are these ones of the v1 list, in the same order, as BEP 52 demands. The tree has
    /// only UTF-8, so either spelling of the list may be the one that agrees.
    fn tree_is(&self, list: &[Entry]) -> bool {
        self.files.len() == list.len()
            && self.files.iter().zip(list).all(|(a, b)| {
                let agrees = |leaf| self.paths.up(a.leaf).eq(self.paths.up(leaf));
                a.length == b.length && (agrees(b.leaf) || b.beside.is_some_and(agrees))
            })
    }

    fn piece_count(&self) -> u64 {
        match self.pieces {
            Some(p) => p.len() as u64 / 20,
            // Each file starts a piece of its own
            None => self
                .files
                .iter()
                .map(|f| f.length.div_ceil(self.piece_length))
                .sum(),
        }
    }

    /// Shows the filter every string there is.
    fn show(&self, scratch: &mut Scratch, filter: &mut impl Filter) {
        let names = [Some(self.name), self.name_beside];
        let others = [self.source, self.publisher, self.publisher_url];
        let all = (names.into_iter().flatten().map(|s| (Place::Name, s)))
            .chain(self.paths.parts.iter().map(|p| (Place::Component, p.1)))
            .chain(others.into_iter().flatten().map(|s| (Place::Other, s)))
            .chain(self.other_keys.iter().map(|s| (Place::Other, *s)));
        for (place, raw) in all {
            filter.read(place, raw);
            let kept = scratch.clean(raw);
            if kept.as_bytes() != raw {
                filter.read(place, kept.as_bytes());
            }
        }
    }
}

/// A key nobody depends on. Of the wrong kind it is as good as missing, and nothing of it is kept.
fn extra<'a>(value: Option<Value<'_, 'a>>) -> Result<Option<&'a [u8]>, Refusal> {
    match value.and_then(|v| v.bytes()) {
        Some(text) if text.len() > MAX_EXTRA => Err(Refusal::LongExtra),
        text => Ok(text),
    }
}

fn list_length(value: Option<Value>) -> usize {
    value.and_then(|v| v.list()).map_or(0, Iterator::count)
}

#[cfg(test)]
mod tests;
