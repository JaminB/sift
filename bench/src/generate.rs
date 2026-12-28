//! Invented torrents. **None of this was measured on the DHT**; each choice below is an assumption, and only the mean of
//! 33 files has a source (SPEC 8.6).
//!
//! * **Files per torrent:** a third have one; the rest follow a log-normal curve with a median of about 8 whose tail
//!   reaches 50,000. The mean is 33. So most files belong to few torrents.
//! * **Words:** drawn along Zipf's law (exponent 1.05) from 8 million invented ones, so a run keeps meeting new ones.
//!   Names and paths draw from the same list.
//! * **Scripts:** 78% Latin, 12% Cyrillic, 7% Chinese characters, 3% Arabic, for title words. The tags of releases and
//!   the endings of files are Latin everywhere.
//! * **Names** look like releases: title, year, resolution, source, codec, group. A few hundred tags are very common, and
//!   groups follow the curve too.
//! * **Kinds:** video 45%, audio 20%, books 10%, software 12%, pictures 8%, anything else 5%.
//! * **Copies:** one torrent in five is an earlier one again under a changed name, with the same files but for one or two.
//! * **File identities** (SPEC 5.1): in one torrent in five the files are lined up with the pieces, and each of 1 MiB or
//!   more has one, 64 at most. In the others only the first has. That share is a guess.
//! * **Words found nowhere else** (`unique`): this share of the files has a random code in its name, as checksums,
//!   numbers of a database and the like do. 0.05 if nothing else is asked for.
//! * **Seen:** first seen evenly over two years, in the order of the ids; last seen after that.
//!
//! What could turn the result round is how much text the paths add to the index: it decides whether the index or the
//! store (which is nearly the same for both engines) makes up the disk, and how much work an insert is. `unique` and
//! `mean` move it: try them.

use crate::{
    corpus::{Facts, Item, Key},
    words::{self, Rng, Script, draw},
};
use sift_core::{
    code::Beside,
    guess::Kind,
    identity::{LARGE, MAX_FILES_KNOWN},
    record::{Attributes, File, Hashes, Record},
    testkit,
};
use sift_wire::id::InfoHash;
use std::collections::HashSet;

#[derive(Clone, Copy)]
pub struct Shape {
    pub seed: u64,
    /// How many torrents there are in all, which their times are spread over.
    pub count: u64,
    /// The share of files with a word that is found nowhere else.
    pub unique: f64,
    /// Files per torrent on average.
    pub mean: f64,
}

/// The time the benchmark lives in, in seconds: nothing depends on the clock.
pub const NOW: u64 = 1_800_000_000;
pub const DAY: u64 = 86_400;
const SPAN: u64 = 730 * DAY;
const LARGEST: f64 = 50_000.0;
const SINGLE: f64 = 0.35;
const ALIGNED: f64 = 0.2;
const SPREAD: f64 = 1.9;

const RESOLUTIONS: [&str; 6] = ["1080p", "1080p", "1080p", "720p", "2160p", "480p"];
const SOURCES: [&str; 6] = ["WEB-DL", "WEBRip", "BluRay", "HDTV", "DVDRip", "BDRip"];
const CODECS: [&str; 5] = ["x264", "x264", "x265", "HEVC", "H.264"];
const LANGUAGES: [&str; 6] = [
    "English",
    "Spanish",
    "French",
    "German",
    "Russian",
    "Portuguese",
];

struct Made {
    name: String,
    files: Vec<File>,
}

impl Shape {
    /// Those that are there when the questions are asked.
    pub fn loaded(&self) -> u64 {
        self.count
            .saturating_sub(crate::parts::MORE)
            .max(self.count / 10)
    }

    fn files(&self, rng: &mut Rng) -> u64 {
        if rng.chance(SINGLE) {
            return 1;
        }
        let middle = ((self.mean - SINGLE) / (1.0 - SINGLE)).ln() - SPREAD * SPREAD / 2.0;
        (middle + SPREAD * rng.normal()).exp().clamp(1.0, LARGEST) as u64
    }

    /// The torrent `n` as it was before anybody copied or changed it.
    fn original(&self, n: u64) -> Made {
        let mut rng = Rng::new(self.seed, n);
        let script = match rng.below(100) {
            0..78 => Script::Latin,
            78..90 => Script::Cyrillic,
            90..97 => Script::Han,
            _ => Script::Arabic,
        };
        let mut maker = Maker {
            count: self.files(&mut rng),
            unique: self.unique,
            rng,
            script,
            files: Vec::new(),
        };
        let name = match maker.rng.below(100) {
            0..45 => maker.video(),
            45..65 => maker.audio(),
            65..75 => maker.books(),
            75..87 => maker.software(),
            87..95 => maker.pictures(),
            _ => maker.data(),
        };
        Made {
            name,
            files: maker.files,
        }
    }

    /// The torrent `n`, of which other one it is a copy, and what is left of chance.
    pub fn record(&self, n: u64) -> (Record, u64, Rng) {
        assert!(n < self.count, "first seen after the last of them");
        let mut rng = Rng::new(!self.seed, n);
        let of = if n > 100 && rng.chance(0.2) {
            rng.below(n)
        } else {
            n
        };
        let mut made = self.original(of);
        if of != n {
            // Somebody put it up again
            let tag = draw(&mut rng, Script::Latin);
            made.name = match rng.below(3) {
                0 => format!("[{tag}] {}", made.name),
                1 => format!("{}-{}", made.name, tag.to_uppercase()),
                _ => format!("www.{tag}.example - {}", made.name),
            };
            if made.files.len() > 1 {
                made.files
                    .push(file(format!("{tag}.txt"), rng.from(50, 900)));
            }
        }
        let mut record = testkit::torrent(&made.name, made.files);
        record.single = record.files.len() == 1;
        record.piece_length = 1 << rng.from(18, 23);
        record.piece_count = record.derived.total.div_ceil(record.piece_length);
        let mut hash = [0; 20];
        for part in hash.chunks_mut(8) {
            part.copy_from_slice(&rng.next().to_le_bytes()[..part.len()]);
        }
        record.hashes = Hashes::V1(InfoHash(hash));
        // One byte in the dict for each of the text, and 20 for each piece: near enough
        let text: usize = record.files.iter().map(|f| f.path.len() + 20).sum();
        record.dict_size = (text as u64 + 20 * record.piece_count).min(16 << 20) as u32;
        (record, of, rng)
    }

    pub fn item(&self, n: u64, zip: &mut impl FnMut(&[u8]) -> Vec<u8>) -> Item {
        let (record, of, mut rng) = self.record(n);
        let first = NOW - SPAN + (n as f64 / self.count as f64 * SPAN as f64) as u64;
        let facts = Facts {
            size: record.derived.total,
            files: record.files.len() as u64,
            first,
            seen: rng.from(first, NOW),
            kind: kind(record.derived.guesses.kind),
            risk: if rng.chance(0.01) { rng.from(1, 3) } else { 0 },
            swarm: (rng.unit().powi(3) * 16.0) as u64,
        };
        let keys = self.keys(&record, of);
        let (names, paths) = searched(&record.name, record.files.iter().map(|f| f.path.as_str()));
        Item {
            id: n,
            hash: record.hashes.key().0,
            record: crate::corpus::encode_record(&record, &keys),
            files: zip(&crate::corpus::encode_files(&record.files)),
            keys,
            facts,
            names,
            paths,
        }
    }

    /// The key of the title, and the identities of files (SPEC 5.1). A copy has the ones of its original.
    fn keys(&self, record: &Record, of: u64) -> Vec<Key> {
        let mut rng = Rng::new(self.seed ^ 0x4b45_5953, of);
        // Without padding only the first file of a v1 torrent is sure to start on a piece boundary
        let most = if rng.chance(ALIGNED) {
            MAX_FILES_KNOWN
        } else {
            1
        };
        let known = |f: &&File| f.length >= LARGE;
        let files = record.files.iter().filter(known).take(most).count();
        (0..=files)
            .map(|n| {
                let mut key = [u8::from(n > 0); 17];
                key[1..9].copy_from_slice(&rng.next().to_le_bytes());
                key[9..].copy_from_slice(&rng.next().to_le_bytes());
                key
            })
            .collect()
    }
}

/// What the index gets: the words of the name in their order, and each word of the paths that is not in the name, once.
/// SPEC 8.6 keeps no positions for paths, so a second time would say nothing, and it costs an engine that writes positions
/// for everything (FTS5) a lot.
pub fn searched<'s>(name: &str, paths: impl Iterator<Item = &'s str>) -> (String, String) {
    let (mut names, mut others) = (String::new(), String::new());
    let mut had = HashSet::new();
    words::tokens(name, |t| {
        had.insert(t.to_owned());
        names += t;
        names.push(' ');
    });
    for path in paths {
        words::tokens(path, |t| {
            if !had.contains(t) {
                had.insert(t.to_owned());
                others += t;
                others.push(' ');
            }
        });
    }
    (names, others)
}

fn kind(kind: Kind) -> u64 {
    match kind {
        Kind::Video => 1,
        Kind::Audio => 2,
        Kind::Book => 3,
        Kind::Software => 4,
        Kind::Archive => 5,
        Kind::Image => 6,
        Kind::Other => 0,
    }
}

pub fn file(path: String, length: u64) -> File {
    File {
        path,
        length,
        attributes: Attributes::default(),
        oddities: Default::default(),
        beside: Beside::Same,
    }
}

struct Maker {
    rng: Rng,
    script: Script,
    count: u64,
    unique: f64,
    files: Vec<File>,
}

impl Maker {
    fn title(&mut self, least: u64, most: u64, between: &str) -> String {
        let n = self.rng.from(least, most);
        let words: Vec<_> = (0..n)
            .map(|_| capital(&draw(&mut self.rng, self.script)))
            .collect();
        words.join(between)
    }

    /// Now and then a code that nothing else has.
    fn code(&mut self) -> String {
        if self.rng.chance(self.unique) {
            format!(" [{:08X}]", self.rng.next() as u32)
        } else {
            String::new()
        }
    }

    fn add(&mut self, path: String, least: u64, most: u64) {
        let length = self.rng.from(least, most);
        self.files.push(file(path, length));
    }

    fn missing(&self) -> u64 {
        self.count.saturating_sub(self.files.len() as u64)
    }

    fn group(&mut self) -> String {
        draw(&mut self.rng, Script::Latin).to_uppercase()
    }

    fn video(&mut self) -> String {
        let dot = *self.rng.pick(&[".", ".", " "]);
        let title = self.title(1, 4, dot);
        let tags = [
            *self.rng.pick(&RESOLUTIONS),
            *self.rng.pick(&SOURCES),
            *self.rng.pick(&CODECS),
        ]
        .join(dot);
        let group = self.group();
        if self.count <= 4 {
            let year = self.rng.from(1950, 2026);
            let name = format!("{title}{dot}{year}{dot}{tags}-{group}");
            let code = self.code();
            self.add(format!("{name}{code}.mkv"), 300 << 20, 9 << 30);
            for extra in ["nfo", "srt", "jpg"].iter().take(self.missing() as usize) {
                self.add(format!("{name}.{extra}"), 1_000, 300_000);
            }
            return name;
        }
        let season = self.rng.from(1, 12);
        let mut episode = 0;
        while self.missing() > 0 {
            episode += 1;
            let what = self.title(1, 3, dot);
            let code = self.code();
            let stem = format!(
                "{title}{dot}S{season:02}E{episode:02}{dot}{what}{dot}{tags}-{group}{code}"
            );
            self.add(format!("{stem}.mkv"), 200 << 20, 3 << 30);
            if self.missing() > 0 && self.rng.chance(0.4) {
                let language = *self.rng.pick(&LANGUAGES);
                self.add(format!("Subs/{stem}/2_{language}.srt"), 20_000, 90_000);
            }
        }
        format!("{title}{dot}S{season:02}{dot}{tags}-{group}")
    }

    fn audio(&mut self) -> String {
        let artist = self.title(1, 3, " ");
        let album = self.title(1, 4, " ");
        let year = self.rng.from(1950, 2026);
        let ending = *self.rng.pick(&["mp3", "mp3", "flac", "m4a"]);
        if self.count == 1 {
            self.add(format!("{artist} - {album}.{ending}"), 3 << 20, 600 << 20);
            return format!("{artist} - {album}.{ending}");
        }
        self.add("cover.jpg".into(), 20_000, 4_000_000);
        let mut disc = 0;
        while self.missing() > 0 {
            disc += 1;
            for track in 1..=self.missing().min(self.rng.from(8, 18)) {
                let song = self.title(1, 5, " ");
                let code = self.code();
                let dir = if self.count > 20 {
                    format!("CD{disc}/")
                } else {
                    String::new()
                };
                self.add(
                    format!("{dir}{track:02} - {artist} - {song}{code}.{ending}"),
                    2 << 20,
                    60 << 20,
                );
            }
        }
        format!("{artist} - {album} ({year}) [{}]", ending.to_uppercase())
    }

    fn books(&mut self) -> String {
        let author = self.title(2, 2, " ");
        let title = self.title(1, 6, " ");
        let ending = *self.rng.pick(&["epub", "pdf", "mobi", "azw3"]);
        if self.count == 1 {
            self.add(format!("{author} - {title}.{ending}"), 200_000, 90_000_000);
            return format!("{author} - {title}.{ending}");
        }
        while self.missing() > 0 {
            let (who, what) = (self.title(2, 2, " "), self.title(1, 6, " "));
            let code = self.code();
            self.add(
                format!("{who}/{who} - {what}{code}.{ending}"),
                200_000,
                90_000_000,
            );
        }
        format!("{title} Collection ({} books) {ending}", self.count)
    }

    fn software(&mut self) -> String {
        let title = self.title(1, 3, " ");
        let version = format!(
            "{}.{}.{}",
            self.rng.from(1, 20),
            self.rng.below(12),
            self.rng.below(40)
        );
        self.add("Setup.exe".into(), 1 << 20, 4 << 30);
        if self.missing() > 0 {
            self.add("Readme.txt".into(), 100, 9_000);
        }
        let mut dir = String::from("data");
        while self.missing() > 0 {
            if self.rng.chance(0.1) {
                let sub = draw(&mut self.rng, Script::Latin);
                dir = format!("data/{sub}");
            }
            let what = draw(&mut self.rng, Script::Latin);
            let ending = *self.rng.pick(&["dll", "dat", "bin", "png", "xml", "pak"]);
            let (n, code) = (self.rng.below(100), self.code());
            self.add(format!("{dir}/{what}_{n}{code}.{ending}"), 500, 40 << 20);
        }
        format!("{title} v{version} (x64) Multilingual")
    }

    fn pictures(&mut self) -> String {
        let title = self.title(1, 4, " ");
        let stem = draw(&mut self.rng, Script::Latin);
        let ending = *self.rng.pick(&["jpg", "jpg", "png", "webp"]);
        let start = self.rng.below(3_000);
        for n in 0..self.count {
            let code = self.code();
            self.add(
                format!("{stem}_{:04}{code}.{ending}", start + n),
                90_000,
                9_000_000,
            );
        }
        format!("{title} ({} pictures)", self.count)
    }

    fn data(&mut self) -> String {
        let title = self.title(1, 5, "_");
        while self.missing() > 0 {
            let what = self.title(1, 3, "_");
            let ending = *self.rng.pick(&["zip", "rar", "iso", "txt", "csv"]);
            let (n, code) = (self.files.len(), self.code());
            self.add(
                format!("part{n:03}/{what}{code}.{ending}"),
                1_000,
                700 << 20,
            );
        }
        title
    }
}

fn capital(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

#[cfg(test)]
mod tests;
