//! The torrents as the engines get them, made once and kept in a file, so that both read the same bytes in the same order
//! and neither is timed while names are invented.

use crate::{R, generate::Shape, measure, words};
use serde::{Deserialize, Serialize};
use sift_core::record::{File as Listed, Hashes, Record};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::Path,
    sync::Arc,
};

/// What a search filters and sorts by. The rest of a record is read from the store.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Facts {
    pub size: u64,
    pub files: u64,
    pub first: u64,
    pub seen: u64,
    pub kind: u64,
    pub risk: u64,
    /// The estimate of seeders as a power of two, 0 to 15.
    pub swarm: u64,
}

impl Facts {
    pub const NAMES: [&str; 7] = ["size", "files", "first", "seen", "kind", "risk", "swarm"];

    pub fn all(&self) -> [u64; 7] {
        [
            self.size, self.files, self.first, self.seen, self.kind, self.risk, self.swarm,
        ]
    }

    pub fn of([size, files, first, seen, kind, risk, swarm]: [u64; 7]) -> Self {
        Self {
            size,
            files,
            first,
            seen,
            kind,
            risk,
            swarm,
        }
    }

    /// As SQLite does it with numbers in a row: small ones take less room.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        self.all().iter().for_each(|n| varint(&mut out, *n));
        out
    }

    pub fn unpack(mut from: &[u8]) -> Self {
        Self::of(std::array::from_fn(|_| take_varint(&mut from)))
    }
}

/// What finds other torrents: the kind of it, and 16 bytes.
pub type Key = [u8; 17];
const KEY: usize = size_of::<Key>();

#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Item {
    pub id: u64,
    pub hash: [u8; 20],
    /// Everything of the record but the files.
    pub record: Vec<u8>,
    /// The file list, compressed.
    pub files: Vec<u8>,
    /// Identities of files and the key of the title.
    pub keys: Vec<Key>,
    pub facts: Facts,
    /// The words of the name, and those only in paths, with a space behind each.
    pub names: String,
    pub paths: String,
}

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn take_varint(from: &mut &[u8]) -> u64 {
    let (mut n, mut at) = (0, 0);
    loop {
        let (first, rest) = from.split_first().expect("whole");
        *from = rest;
        n |= u64::from(first & 127) << at;
        at += 7;
        if *first < 128 {
            return n;
        }
    }
}

fn text(out: &mut Vec<u8>, text: &[u8]) {
    varint(out, text.len() as u64);
    out.extend_from_slice(text);
}

fn take<'b>(from: &mut &'b [u8]) -> &'b [u8] {
    let len = take_varint(from) as usize;
    let (these, rest) = from.split_at(len);
    *from = rest;
    these
}

/// The record without its files: near what #35 will write, so that the size is right. Not a format to keep.
pub fn encode_record(r: &Record, keys: &[Key]) -> Vec<u8> {
    let mut out = Vec::with_capacity(200);
    text(&mut out, r.name.as_bytes());
    varint(&mut out, keys.len() as u64);
    keys.iter().for_each(|k| out.extend_from_slice(k));
    match r.hashes {
        Hashes::V1(h) => out.extend_from_slice(&h.0),
        Hashes::V2(h) => out.extend_from_slice(&h.0),
        Hashes::Hybrid(a, b) => {
            out.extend_from_slice(&a.0);
            out.extend_from_slice(&b.0);
        }
    }
    // Which file each key is of, but for that of the title, which comes first
    (1..keys.len() as u64).for_each(|n| varint(&mut out, n));
    out.push(u8::from(r.single) | u8::from(r.private) << 1 | u8::from(r.halves_differ) << 2);
    // The marks of the name, and how many related torrents, collections and unknown keys: none here
    out.extend_from_slice(&[0; 4]);
    for n in [
        r.piece_length,
        r.piece_count,
        r.padding.into(),
        r.dict_size.into(),
        r.derived.depth.into(),
        r.derived.largest.into(),
    ] {
        varint(&mut out, n);
    }
    let g = &r.derived.guesses;
    // Title and group are parts of the name
    varint(&mut out, g.title.as_ref().map_or(0, String::len) as u64);
    varint(&mut out, g.group.as_ref().map_or(0, String::len) as u64);
    for n in [g.year, g.season, g.episode, g.last_episode] {
        varint(&mut out, n.map_or(0, |n| u64::from(n) + 1));
    }
    out.push(g.resolution.map_or(0, |n| n as u8 + 1));
    out.push(g.codec.map_or(0, |n| n as u8 + 1));
    for e in &r.derived.extensions {
        text(&mut out, e.name.as_bytes());
        varint(&mut out, e.files.into());
        varint(&mut out, e.bytes);
    }
    out
}

pub fn name_and_keys(mut record: &[u8]) -> (&str, &[Key]) {
    let name = std::str::from_utf8(take(&mut record)).expect("written as text");
    let n = take_varint(&mut record) as usize;
    (name, record[..KEY * n].as_chunks().0)
}

/// The v1 hash, which is all these torrents have.
pub fn hash(mut record: &[u8]) -> &[u8; 20] {
    take(&mut record);
    let keys = take_varint(&mut record) as usize;
    record[KEY * keys..].first_chunk().expect("whole")
}

const MARKS: usize = 2;

/// Lengths first, then two bytes of marks for each file, then the paths: each part looks more like itself, which helps
/// the compressor.
pub fn encode_files(files: &[Listed]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(&mut out, files.len() as u64);
    for f in files {
        varint(&mut out, f.length);
    }
    // Attributes with oddities, and what the other spelling of the name says: nothing in nearly every file
    out.resize(out.len() + MARKS * files.len(), 0);
    for f in files {
        out.extend_from_slice(f.path.as_bytes());
        // No cleaned path holds one
        out.push(b'\n');
    }
    out
}

pub fn paths(mut list: &[u8]) -> impl Iterator<Item = &str> {
    let files = take_varint(&mut list);
    for _ in 0..files {
        take_varint(&mut list);
    }
    std::str::from_utf8(&list[MARKS * files as usize..])
        .expect("written as text")
        .lines()
}

/// Unpacks a file list.
pub type Unzip = Box<dyn FnMut(&[u8]) -> R<Vec<u8>> + Send>;

/// zstd with a trained dictionary (SPEC 8.6), the same for both engines.
#[derive(Clone)]
pub struct Dictionary(Arc<Vec<u8>>);

const LEVEL: i32 = 3;
/// Lists the dictionary is trained with.
const SAMPLES: u64 = 4_000;
const LONGEST_LIST: usize = 64 << 20;

impl Dictionary {
    fn train(shape: Shape) -> R<Self> {
        // Not the torrents of the run itself, but ones like them
        let shape = Shape {
            seed: shape.seed ^ 0x5a57_d1c7,
            count: shape.count.max(SAMPLES),
            ..shape
        };
        let mut lists = Vec::new();
        for n in 0..SAMPLES {
            shape.item(n, &mut |list| {
                lists.push(list[..list.len().min(16 << 10)].to_vec());
                Vec::new()
            });
        }
        Ok(Self(Arc::new(zstd::dict::from_samples(&lists, 64 << 10)?)))
    }

    pub fn unzip(&self) -> R<Unzip> {
        let mut z = zstd::bulk::Decompressor::with_dictionary(&self.0)?;
        Ok(Box::new(move |list| Ok(z.decompress(list, LONGEST_LIST)?)))
    }

    fn zip(&self) -> R<impl FnMut(&[u8]) -> Vec<u8> + use<>> {
        let mut z = zstd::bulk::Compressor::with_dictionary(LEVEL, &self.0)?;
        Ok(move |list: &[u8]| z.compress(list).expect("memory suffices"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Debug)]
pub enum Class {
    /// Two rare words of one name.
    Selective,
    /// A word that very many torrents have.
    Common,
    /// Two such words.
    CommonPair,
    /// Three words in a row in the name.
    Phrase,
    /// The beginning of a word, newest first.
    Prefix,
    /// A common word, over a size, first seen before a day; last seen first.
    Filtered,
}

impl Class {
    pub const ALL: [Self; 6] = [
        Self::Selective,
        Self::Common,
        Self::CommonPair,
        Self::Phrase,
        Self::Prefix,
        Self::Filtered,
    ];
}

/// All words must be there, in the name or a path; a phrase in the name.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Query {
    pub class: Class,
    pub words: Vec<String>,
    pub larger: u64,
    pub before: u64,
}

#[derive(Serialize, Deserialize)]
pub struct About {
    pub torrents: u64,
    pub files: u64,
    pub most_files: u64,
    pub seed: u64,
    pub unique: f64,
    pub mean: f64,
    /// Bytes of all torrents before an engine adds its own: records, lists, keys, facts and hashes, and searched text.
    pub record_bytes: u64,
    pub list_bytes: u64,
    pub key_bytes: u64,
    pub text_bytes: u64,
    pub queries: Vec<Query>,
}

const CHUNK: u64 = 2_000;

fn encode(out: &mut Vec<u8>, i: &Item) {
    out.extend_from_slice(&i.hash);
    text(out, &i.record);
    text(out, &i.files);
    varint(out, i.keys.len() as u64);
    i.keys.iter().for_each(|k| out.extend_from_slice(k));
    out.extend_from_slice(&i.facts.pack());
    text(out, i.names.as_bytes());
    text(out, i.paths.as_bytes());
}

fn decode(id: u64, from: &mut &[u8]) -> Item {
    let (hash, rest) = from.split_first_chunk().expect("whole");
    *from = rest;
    let (record, files) = (take(from).to_vec(), take(from).to_vec());
    let keys = take_varint(from) as usize;
    let (these, rest) = from.split_at(KEY * keys);
    *from = rest;
    let words = |b: &[u8]| String::from_utf8(b.to_vec()).expect("written as text");
    Item {
        id,
        hash: *hash,
        record,
        files,
        keys: these.as_chunks().0.to_vec(),
        facts: Facts::of(std::array::from_fn(|_| take_varint(from))),
        names: words(take(from)),
        paths: words(take(from)),
    }
}

/// Makes `count` torrents and what is to be asked about them.
/// Stops when the disk has less than `floor` bytes free.
pub fn make(dir: &Path, shape: Shape, floor: u64) -> R<()> {
    let count = shape.count;
    std::fs::create_dir_all(dir)?;
    let dictionary = Dictionary::train(shape)?;
    std::fs::write(dir.join("dictionary"), &*dictionary.0)?;
    let mut out = BufWriter::with_capacity(1 << 20, File::create(dir.join("torrents"))?);
    let mut about = About {
        torrents: count,
        files: 0,
        most_files: 0,
        seed: shape.seed,
        unique: shape.unique,
        mean: shape.mean,
        record_bytes: 0,
        list_bytes: 0,
        key_bytes: 0,
        text_bytes: 0,
        queries: Vec::new(),
    };
    // How many torrents have a word, among the first ones
    let mut frequent: HashMap<String, u32> = HashMap::new();
    let sample = shape.loaded().min(100_000);
    let threads = std::thread::available_parallelism()?.get().min(8) as u64;
    let mut start = 0;
    while start < count {
        measure::room(dir, floor)?;
        let chunks: Vec<(Vec<u8>, Vec<Item>)> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|t| start + t * CHUNK)
                .take_while(|from| *from < count)
                .map(|from| {
                    let dictionary = &dictionary;
                    s.spawn(move || {
                        let mut zip = dictionary.zip().expect("trained");
                        let mut bytes = Vec::new();
                        let items: Vec<_> = (from..count.min(from + CHUNK))
                            .map(|n| {
                                let item = shape.item(n, &mut zip);
                                encode(&mut bytes, &item);
                                item
                            })
                            .collect();
                        (bytes, items)
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().expect("no panic"))
                .collect()
        });
        for (bytes, items) in chunks {
            // Only to leave the disk to the engines. Unpacking it is quicker than either of them
            let long = bytes.len() as u64;
            let bytes = zstd::bulk::compress(&bytes, 1)?;
            out.write_all(&(bytes.len() as u64).to_le_bytes())?;
            out.write_all(&(items.len() as u64).to_le_bytes())?;
            out.write_all(&long.to_le_bytes())?;
            out.write_all(&bytes)?;
            for i in items {
                about.files += i.facts.files;
                about.most_files = about.most_files.max(i.facts.files);
                about.record_bytes += i.record.len() as u64;
                about.list_bytes += i.files.len() as u64;
                about.key_bytes += (KEY * i.keys.len()) as u64;
                about.text_bytes += (i.names.len() + i.paths.len()) as u64;
                if i.id < sample {
                    // No word is there twice but in a name, which changes little
                    for t in i.names.split(' ').chain(i.paths.split(' ')) {
                        match frequent.get_mut(t) {
                            Some(n) => *n += 1,
                            None => drop(frequent.insert(t.to_owned(), 1)),
                        }
                    }
                }
            }
        }
        start += threads * CHUNK;
    }
    out.into_inner()?.sync_all()?;
    frequent.remove("");
    about.queries = queries(shape, sample, &frequent)?;
    std::fs::write(dir.join("about.json"), serde_json::to_vec_pretty(&about)?)?;
    Ok(())
}

const PER_CLASS: usize = 40;

fn queries(shape: Shape, sample: u64, frequent: &HashMap<String, u32>) -> R<Vec<Query>> {
    let mut rng = words::Rng::new(shape.seed, u64::MAX);
    let mut common: Vec<_> = frequent.iter().map(|(word, n)| (*n, word)).collect();
    common.sort_unstable_by(|a, b| b.cmp(a));
    let common: Vec<_> = common.into_iter().take(12).map(|(_, w)| w).collect();
    let rare = |w: &&str| {
        w.chars().count() > 1
            && frequent
                .get(*w)
                .is_some_and(|n| u64::from(*n) < (sample / 500).max(4))
    };
    let mut out = Vec::new();
    for class in Class::ALL {
        let (mut have, mut tries) = (0, 0);
        while have < PER_CLASS {
            tries += 1;
            if tries > 100_000 {
                return Err(format!("too few torrents to ask {class:?} about").into());
            }
            let item = shape.item(rng.below(sample), &mut |_| Vec::new());
            let words: Vec<_> = item.names.split_terminator(' ').collect();
            let mut query = Query {
                class,
                words: Vec::new(),
                larger: 0,
                before: u64::MAX >> 1,
            };
            match class {
                Class::Selective => {
                    query.words = words
                        .iter()
                        .copied()
                        .filter(rare)
                        .take(2)
                        .map(String::from)
                        .collect();
                    if query.words.len() < 2 || query.words[0] == query.words[1] {
                        continue;
                    }
                }
                Class::Phrase => {
                    let Some(three) = words.windows(3).next().filter(|w| w.iter().any(&rare))
                    else {
                        continue;
                    };
                    query.words = three.iter().map(|w| (*w).to_owned()).collect();
                }
                Class::Prefix => {
                    let Some(word) = words
                        .iter()
                        .find(|w| rare(w) && w.is_ascii() && w.len() > 5)
                    else {
                        continue;
                    };
                    query.words = vec![word[..4].to_owned()];
                }
                Class::Common => query.words = vec![common[have % common.len()].clone()],
                Class::CommonPair => {
                    let (a, b) = (have % common.len(), (have * 5 + 1) % common.len());
                    query.words = vec![
                        common[a].clone(),
                        common[if a == b { (b + 1) % common.len() } else { b }].clone(),
                    ];
                }
                Class::Filtered => {
                    query.words = vec![common[have % common.len()].clone()];
                    query.larger = 1 << rng.from(28, 34);
                    // Between a quarter and all of the torrents
                    let part = 0.25 + 0.75 * rng.unit();
                    query.before = shape
                        .item((shape.count as f64 * part) as u64, &mut |_| Vec::new())
                        .facts
                        .first;
                }
            }
            out.push(query);
            have += 1;
        }
    }
    Ok(out)
}

pub fn about(dir: &Path) -> R<About> {
    Ok(serde_json::from_slice(&std::fs::read(
        dir.join("about.json"),
    )?)?)
}

pub fn dictionary(dir: &Path) -> R<Dictionary> {
    Ok(Dictionary(Arc::new(std::fs::read(dir.join("dictionary"))?)))
}

/// The torrents in their order. It panics when the file is damaged or cut off, so that nobody takes a part for the whole.
pub struct Reading {
    from: BufReader<File>,
    next: u64,
}

/// Begins with the chunk that holds torrent `first`, or with the end.
pub fn read(dir: &Path, first: u64) -> R<Reading> {
    let from = BufReader::with_capacity(1 << 20, File::open(dir.join("torrents"))?);
    let mut reading = Reading { from, next: 0 };
    while let Some([len, count, _]) = reading.head() {
        if reading.next + count > first {
            reading.from.seek_relative(-HEAD)?;
            break;
        }
        reading.from.seek_relative(len as i64)?;
        reading.next += count;
    }
    Ok(reading)
}

const HEAD: i64 = 24;

impl Reading {
    /// Of the next chunk: its bytes, its torrents, and its bytes when it is unpacked.
    fn head(&mut self) -> Option<[u64; 3]> {
        if self.from.fill_buf().expect("a file to read").is_empty() {
            return None;
        }
        let mut head = [0; HEAD as usize];
        self.from.read_exact(&mut head).expect("a whole file");
        Some([0, 8, 16].map(|at| u64::from_le_bytes(head[at..at + 8].try_into().expect("8 bytes"))))
    }
}

impl Iterator for Reading {
    type Item = Vec<Item>;

    fn next(&mut self) -> Option<Vec<Item>> {
        let [len, count, long] = self.head()?;
        let mut packed = vec![0; len as usize];
        self.from.read_exact(&mut packed).expect("a whole file");
        let bytes = zstd::bulk::decompress(&packed, long as usize).expect("a whole file");
        let mut left = bytes.as_slice();
        let first = self.next;
        self.next += count;
        Some((first..self.next).map(|id| decode(id, &mut left)).collect())
    }
}

#[cfg(test)]
mod tests;
