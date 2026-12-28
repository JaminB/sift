//! What Sift keeps of a torrent (SPEC 7). Plain owned data: nothing in it borrows from the info dict.
//!
//! No `Debug` here shows a name, a path or a hash: a record passed the filter, but a log is still no place for it.

use crate::{
    code::{self, Beside},
    guess::{self, Content, Guesses},
    identity::{self, Identity},
    info::{
        Filter, MAX_COMPONENT, MAX_DEPTH, MAX_DICT, MAX_EXTRA, MAX_FILES, MAX_NAME, MAX_OTHER_KEYS,
        Place, Refused, v2_piece_length,
    },
    pipe::frame::{Reader, TooLong, Writer},
    text::{GROWTH, Oddities, Readings, is_clean},
};
use sift_wire::{id::InfoHash, wiped::Wiped};
use std::{cmp::Reverse, collections::HashMap, fmt};

mod stored;

pub use stored::{MAX_LIST, Stored};

/// Kinds of file kept in [`Derived::extensions`], the most frequent first.
pub const MAX_EXTENSIONS: usize = 32;
/// A longer ending is no kind of file but part of a name.
const LONGEST_EXTENSION: usize = 8;

#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub hashes: Hashes,
    /// `name.utf-8` if there is one, else `name`.
    pub name: String,
    /// One file that is the torrent, not a directory with one file in it.
    pub single: bool,
    pub files: Vec<File>,
    /// How many padding files were left out of `files` and of every count.
    pub padding: u32,
    pub piece_length: u64,
    pub piece_count: u64,
    pub private: bool,
    pub source: Option<String>,
    pub publisher: Option<String>,
    pub publisher_url: Option<String>,
    /// The names of keys Sift does not know. Never their values.
    pub other_keys: Vec<String>,
    /// How many torrents and collections it names as related (BEP 38).
    pub similar: u32,
    pub collections: u32,
    pub dict_size: u32,
    /// Of `name`. Each file has its own, so that a signal can say which.
    pub oddities: Oddities,
    pub derived: Derived,
    /// What some of the files are known by elsewhere, by file and kind (SPEC 5.1). Claims of the torrent like the rest.
    pub identities: Vec<Identity>,
    /// The v1 and v2 hashes of this hybrid were seen to contradict each other, so clients of the two kinds do not get
    /// the same files.
    pub halves_differ: bool,
}

/// A length, attributes, what its other name says and the length of a path.
const FILE_BYTES: usize = 8 + 1 + 1 + 4;
/// Everything of a record that is not in its files, at most, and more than that.
const HEAD_BYTES: usize = 256
    + GROWTH * (MAX_NAME + 3 * MAX_EXTRA)
    + MAX_OTHER_KEYS * (4 + GROWTH * MAX_EXTRA)
    + identity::MAX_BYTES;
/// The longest path written out.
const MAX_PATH: usize = MAX_DEPTH * (GROWTH * MAX_COMPONENT + 1);

/// The longest a record can be on the pipe that comes from an info dict of `max` bytes: as much text in paths as the dict
/// may have bytes, all of it grown.
pub(crate) const fn longest(max: usize) -> usize {
    HEAD_BYTES + MAX_FILES * FILE_BYTES + GROWTH * max
}

impl Record {
    /// For the pipe. What is derived is not written: the keeper works it out itself.
    ///
    /// One that does not fit is refused before any of it is written.
    pub(crate) fn write(&self, w: &mut Writer, max: usize) -> Result<(), TooLong> {
        // Taken apart, so that a new field has to be thought of here, and in `read` and `wipe`. If it can hold anything
        // from the network, the filter reads it first (SPEC 4.1)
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
        let paths: usize = files.iter().map(|f| FILE_BYTES + f.path.len()).sum();
        if paths > max || files.len() > MAX_FILES || other_keys.len() > MAX_OTHER_KEYS {
            return Err(TooLong);
        }
        w.reserve(HEAD_BYTES + paths);
        match hashes {
            Hashes::V1(v1) => {
                w.u8(1);
                w.raw(&v1.0);
            }
            Hashes::V2(v2) => {
                w.u8(2);
                w.raw(&v2.0);
            }
            Hashes::Hybrid(v1, v2) => {
                w.u8(3);
                w.raw(&v1.0);
                w.raw(&v2.0);
            }
        }
        let others = [source, publisher, publisher_url];
        let [a, b, c] = others.map(Option::is_some);
        w.u8(bits([*single, *private, a, b, c, *halves_differ]));
        w.u8(bits(marks(*oddities)));
        w.u32(*padding);
        w.u64(*piece_length);
        w.u64(*piece_count);
        w.u32(*similar);
        w.u32(*collections);
        w.u32(*dict_size);
        w.bytes(name.as_bytes(), GROWTH * MAX_NAME)?;
        for text in others.into_iter().flatten() {
            w.bytes(text.as_bytes(), GROWTH * MAX_EXTRA)?;
        }
        w.u8(other_keys.len() as u8);
        for key in other_keys {
            w.bytes(key.as_bytes(), GROWTH * MAX_EXTRA)?;
        }
        w.u32(files.len() as u32);
        for f in files {
            // `marks` has its attributes and oddities
            let File {
                path,
                length,
                attributes: _,
                oddities: _,
                beside,
            } = f;
            w.u64(*length);
            w.u8(f.marks());
            w.u8(beside.byte());
            w.bytes(path.as_bytes(), MAX_PATH)?;
        }
        identity::write(identities, w)
    }

    /// What the other process wrote, which may have been taken over: `None` for whatever [`crate::info`] could not have
    /// made, as far as the record itself tells. What it cannot tell is whether the filter has read it, and whether the
    /// numbers, marks and identities are those of that torrent.
    pub(crate) fn read(r: &mut Reader) -> Option<Self> {
        let hashes = match r.u8()? {
            1 => Hashes::V1(InfoHash(r.array()?)),
            2 => Hashes::V2(V2Hash(r.array()?)),
            3 => Hashes::Hybrid(InfoHash(r.array()?), V2Hash(r.array()?)),
            _ => return None,
        };
        let [single, private, a, b, c, halves_differ] = flags(r.u8()?)?;
        let oddities = oddities(r.u8()?)?;
        let padding = r.u32()?;
        let piece_length = r.u64()?;
        let piece_count = r.u64()?;
        let (similar, collections, dict_size) = (r.u32()?, r.u32()?, r.u32()?);
        let name = cleaned(r, MAX_NAME)?;
        let mut other = |there| match there {
            true => cleaned(r, MAX_EXTRA).map(Some),
            false => Some(None),
        };
        let (source, publisher, publisher_url) = (other(a)?, other(b)?, other(c)?);
        let count = usize::from(r.u8()?);
        if count > MAX_OTHER_KEYS {
            return None;
        }
        let other_keys = (0..count)
            .map(|_| cleaned(r, MAX_EXTRA))
            .collect::<Option<_>>()?;
        let count = how_many_files(r)?;
        let mut files = Vec::with_capacity(count);
        for _ in 0..count {
            let (length, marks, beside) = (r.u64()?, r.u8()?, r.u8()?);
            files.push(File::checked(r.text(MAX_PATH)?, length, marks, beside)?);
        }
        let identities = identity::read(r)?;
        Loose {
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
            identities,
            halves_differ,
        }
        .checked()
    }

    /// Shows the filter every string that is kept, as [`Unfiltered::filter`](crate::info::Unfiltered::filter) does with
    /// those of an info dict, and says whether they all pass. For whoever has a record and not the dict: the keeper, of one
    /// that came over the pipe or out of the store (SPEC 3, 4.6).
    ///
    /// It has less to look at than the first time: no bytes as they were received, no other spellings, no names of padding,
    /// and no marks for direction. So it takes the place of nothing.
    pub fn filter(&self, filter: &mut impl Filter) -> Result<(), Refused> {
        self.show(filter);
        match filter.passes() {
            true => Ok(()),
            false => Err(Refused),
        }
    }

    fn show(&self, filter: &mut impl Filter) {
        // Taken apart, so that a new field that can hold text has to be thought of
        let Self {
            hashes: _,
            name,
            single,
            files,
            padding: _,
            piece_length: _,
            piece_count: _,
            private: _,
            source,
            publisher,
            publisher_url,
            other_keys,
            similar: _,
            collections: _,
            dict_size: _,
            oddities: _,
            // Made of what is shown
            derived: _,
            // Hashes that the torrent claims
            identities: _,
            halves_differ: _,
        } = self;
        let mut show = |place, text: &str| {
            let raw = text.as_bytes();
            filter.read(place, Readings::of(raw).all(raw));
        };
        show(Place::Name, name);
        // The one file of such a torrent has its name
        let alone = *single && files.iter().all(|f| f.path == *name);
        let files = if alone { &[][..] } else { files };
        // A directory once for the files that follow each other in it, or a long path would cost as much as it has files
        let mut path: Vec<&str> = Vec::new();
        for f in files {
            for (depth, part) in f.path.split('/').enumerate() {
                if path.get(depth) != Some(&part) {
                    path.truncate(depth);
                    path.push(part);
                    show(Place::Component { depth }, part);
                }
            }
        }
        let others = [source, publisher, publisher_url];
        for text in others.into_iter().flatten().chain(other_keys) {
            show(Place::Other, text);
        }
    }

    /// For one that is refused after all: its words must not linger (SPEC 4.1). The hashes are values that are copied
    /// about, out of reach.
    pub fn wipe(mut self) {
        #[cfg(any(test, feature = "testkit"))]
        crate::testkit::count_a_wipe();
        identity::wipe(std::mem::take(&mut self.identities));
        for text in self.texts() {
            drop(Wiped::from(text.into_bytes()));
        }
    }

    fn texts(self) -> impl Iterator<Item = String> {
        let Self {
            hashes: _,
            name,
            single: _,
            files,
            padding: _,
            piece_length: _,
            piece_count: _,
            private: _,
            source,
            publisher,
            publisher_url,
            other_keys,
            similar: _,
            collections: _,
            dict_size: _,
            oddities: _,
            derived:
                Derived {
                    total: _,
                    largest: _,
                    depth: _,
                    extensions,
                    guesses:
                        Guesses {
                            kind: _,
                            title,
                            year: _,
                            season: _,
                            episode: _,
                            last_episode: _,
                            resolution: _,
                            codec: _,
                            group,
                            languages: _,
                        },
                },
            identities: _,
            halves_differ: _,
        } = self;
        let single = [source, publisher, publisher_url, title, group];
        std::iter::once(name)
            .chain(single.into_iter().flatten())
            .chain(other_keys)
            .chain(files.into_iter().map(|f| f.path))
            .chain(extensions.into_iter().map(|e| e.name))
    }
}

/// The parts of a record as they were read, from the pipe or from the store, each good by itself. That they go together is
/// still to be seen, and [`Loose::checked`] is the only way on.
struct Loose {
    hashes: Hashes,
    name: String,
    single: bool,
    files: Vec<File>,
    padding: u32,
    piece_length: u64,
    piece_count: u64,
    private: bool,
    source: Option<String>,
    publisher: Option<String>,
    publisher_url: Option<String>,
    other_keys: Vec<String>,
    similar: u32,
    collections: u32,
    dict_size: u32,
    oddities: Oddities,
    identities: Vec<Identity>,
    halves_differ: bool,
}

impl Loose {
    fn checked(self) -> Option<Record> {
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
            identities,
            halves_differ,
        } = self;
        let numbers = Numbers {
            hashes,
            padding,
            piece_length,
            piece_count,
            dict_size,
        };
        let related = similar.max(collections) <= dict_size;
        // The one file of such a torrent has its name
        let alone = files.len() == 1 && files[0].path == name && files[0].oddities == oddities;
        // It takes two halves and two files
        let differ = !halves_differ || matches!(hashes, Hashes::Hybrid(..)) && files.len() > 1;
        let odd = oddities.fit(&name);
        if !numbers.fit(&files) || !related || !differ || !odd || single && !alone {
            return None;
        }
        // After the sums, which it relies on
        if !identity::fit(&identities, hashes, &files, padding, piece_length) {
            return None;
        }
        let derived = describe(&name, &files);
        Some(Record {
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
            derived,
            identities,
            halves_differ,
        })
    }
}

impl File {
    /// Its attributes and what was taken out of its path.
    fn marks(&self) -> u8 {
        let Attributes {
            executable,
            hidden,
            symlink,
            padding,
        } = self.attributes;
        let [direction, backwards, control] = marks(self.oddities);
        bits([
            executable, hidden, symlink, padding, direction, backwards, control,
        ])
    }

    fn checked(path: &str, length: u64, marks: u8, beside: u8) -> Option<Self> {
        let [
            executable,
            hidden,
            symlink,
            padding,
            direction,
            backwards,
            control,
        ] = flags(marks)?;
        let oddities = Oddities {
            direction,
            backwards,
            control,
        };
        let beside = Beside::from_byte(beside)?;
        // Which also holds the whole of it to `MAX_PATH`
        let good = oddities.fit(path)
            && beside.fits(code::by_name(path, executable))
            && path.split('/').count() <= MAX_DEPTH
            && path.split('/').all(|part| is_clean(part, MAX_COMPONENT));
        good.then(|| Self {
            path: path.to_owned(),
            length,
            attributes: Attributes {
                executable,
                hidden,
                symlink,
                padding,
            },
            oddities,
            beside,
        })
    }
}

/// The numbers of a record that hold each other in place.
struct Numbers {
    hashes: Hashes,
    padding: u32,
    piece_length: u64,
    piece_count: u64,
    dict_size: u32,
}

impl Numbers {
    /// Whether a torrent of these files can have them. After this the sum of all lengths is one that an `i64` holds.
    fn fit(&self, files: &[File]) -> bool {
        let total = files.iter().try_fold(0_i64, |sum, f| {
            sum.checked_add(i64::try_from(f.length).ok()?)
        });
        let (Some(total), Ok(1..)) = (total, i64::try_from(self.piece_length)) else {
            return false;
        };
        if self.dict_size as usize > MAX_DICT {
            return false;
        }
        let v2 = !matches!(self.hashes, Hashes::V1(_));
        if v2 && !v2_piece_length(self.piece_length) {
            return false;
        }
        if let Hashes::V2(_) = self.hashes {
            // Each file starts a piece of its own
            let count: u64 = files
                .iter()
                .map(|f| f.length.div_ceil(self.piece_length))
                .sum();
            return self.padding == 0 && self.piece_count == count;
        }
        // Each file may have padding behind it, of one byte to one less than a piece
        let (total, padding) = (total as u128, u128::from(self.padding));
        let piece = u128::from(self.piece_length);
        let least = (total + padding).div_ceil(piece);
        let most = (total + padding * (piece - 1)).div_ceil(piece);
        padding <= files.len() as u128
            && (least..=most).contains(&self.piece_count.into())
            // 20 bytes each in the dict
            && self.piece_count <= u64::from(self.dict_size) / 20
    }
}

/// Never more than there is room for in what is left, so that no memory is taken for files that are not there.
fn how_many_files(r: &mut Reader) -> Option<usize> {
    let count = r.u32()? as usize;
    ((1..=MAX_FILES).contains(&count) && count <= r.left() / FILE_BYTES).then_some(count)
}

/// The text of a record: clean as [`crate::text`] leaves it, and made of at most `max` bytes.
fn cleaned(r: &mut Reader, max: usize) -> Option<String> {
    let text = r.text(GROWTH * max)?;
    is_clean(text, max).then(|| text.to_owned())
}

fn marks(of: Oddities) -> [bool; 3] {
    let Oddities {
        direction,
        backwards,
        control,
    } = of;
    [direction, backwards, control]
}

fn oddities(byte: u8) -> Option<Oddities> {
    let [direction, backwards, control] = flags(byte)?;
    Some(Oddities {
        direction,
        backwards,
        control,
    })
}

/// The first is the lowest bit.
fn bits<const N: usize>(of: [bool; N]) -> u8 {
    const { assert!(N <= 8) };
    of.iter()
        .rev()
        .fold(0, |all, bit| all << 1 | u8::from(*bit))
}

fn flags<const N: usize>(byte: u8) -> Option<[bool; N]> {
    let of = std::array::from_fn(|n| byte >> n & 1 == 1);
    (bits(of) == byte).then_some(of)
}

/// The SHA-256 of an info dict (BEP 52).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct V2Hash(pub [u8; 32]);

impl V2Hash {
    /// As the DHT has it: the first 20 bytes.
    pub fn short(&self) -> InfoHash {
        let (short, _) = self.0.split_first_chunk().expect("20 of 32 bytes");
        InfoHash(*short)
    }
}

/// The hashes a torrent has, which also say what kind it is. The same whichever of them it was found under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hashes {
    V1(InfoHash),
    V2(V2Hash),
    Hybrid(InfoHash, V2Hash),
}

impl Hashes {
    /// The hash a record is stored under: SHA-1 where there is one.
    pub fn key(&self) -> InfoHash {
        match self {
            Hashes::V1(h) | Hashes::Hybrid(h, _) => *h,
            Hashes::V2(h) => h.short(),
        }
    }

    /// The other hash a hybrid is found under. Whoever remembers what is stored must remember both.
    pub fn other(&self) -> Option<InfoHash> {
        match self {
            Hashes::Hybrid(_, h) => Some(h.short()),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct File {
    /// Its parts with `/` between them, without the torrent's name in front. A name, never a place on this machine:
    /// `..` and the like stand in it as the stranger wrote them.
    pub path: String,
    pub length: u64,
    pub attributes: Attributes,
    /// What was taken out of its path. Only the crawler ever sees it, so it is kept here, while the signals made of it
    /// can be worked out at any time.
    pub oddities: Oddities,
    /// Of its other spelling, which is not kept.
    pub beside: Beside,
}

/// What BEP 47 lets a torrent say about a file. A claim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attributes {
    pub executable: bool,
    pub hidden: bool,
    pub symlink: bool,
    /// Said to be padding, by its mark or its name, and kept all the same because it may be something else. Programs
    /// that do not know the mark download it like any file.
    pub padding: bool,
}

/// What follows from the names and lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct Derived {
    pub total: u64,
    /// The place of the largest file in [`Record::files`], the first of them if there are several.
    pub largest: u32,
    /// Parts of the longest path.
    pub depth: u32,
    pub extensions: Vec<Extension>,
    pub guesses: Guesses,
}

/// How much of the torrent ends in this. Files without an ending are not listed.
#[derive(Clone, PartialEq, Eq)]
pub struct Extension {
    /// Small letters and digits, without the dot.
    pub name: String,
    pub files: u32,
    pub bytes: u64,
}

impl fmt::Debug for V2Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V2Hash")
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a record of {} files", self.files.len())
    }
}

impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a file of {} bytes", self.length)
    }
}

impl fmt::Debug for Derived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "derived from {} bytes", self.total)
    }
}

impl fmt::Debug for Extension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an extension of {} files", self.files)
    }
}

/// The ending of a file's name in small letters, if it looks like one.
pub fn extension(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?;
    let (stem, end) = name.rsplit_once('.')?;
    let plain = (1..=LONGEST_EXTENSION).contains(&end.len())
        && end.bytes().all(|b| b.is_ascii_alphanumeric());
    (plain && !stem.is_empty()).then(|| end.to_ascii_lowercase())
}

/// Takes only text the filter has read: the finished name and paths of a record.
pub(crate) fn describe(name: &str, files: &[File]) -> Derived {
    let mut endings: HashMap<String, (u32, u64)> = HashMap::new();
    let mut content = Content::default();
    let (mut total, mut largest, mut depth) = (0, 0, 0);
    for (n, f) in files.iter().enumerate() {
        total += f.length;
        if f.length > files[largest].length {
            largest = n;
        }
        depth = depth.max(1 + f.path.matches('/').count());
        let ending = extension(&f.path);
        content.add(ending.as_deref(), f.length);
        if let Some(ending) = ending {
            let e = endings.entry(ending).or_default();
            e.0 += 1;
            e.1 += f.length;
        }
    }
    let mut extensions: Vec<_> = endings
        .into_iter()
        .map(|(name, (files, bytes))| Extension { name, files, bytes })
        .collect();
    extensions.sort_unstable_by(|a, b| {
        (Reverse((a.files, a.bytes)), &a.name).cmp(&(Reverse((b.files, b.bytes)), &b.name))
    });
    extensions.truncate(MAX_EXTENSIONS);
    let main = files.get(largest).map_or("", |f| &f.path);
    Derived {
        total,
        largest: largest as u32,
        depth: depth as u32,
        extensions,
        guesses: guess::guess(name, main, &content),
    }
}

#[cfg(test)]
pub(crate) mod tests;
