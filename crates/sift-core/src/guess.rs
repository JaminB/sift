//! Guesses from names and endings: what a torrent holds, its title, year, season and so on.
//!
//! **Every one of them may be wrong**, by accident or on purpose, and wherever they are shown it must say so (SPEC 7).
//! They serve searching and grouping. No decision about safety may rest on one.
//!
//! The rules are the ones of Mote's `js/infer.js` and `js/naming.js` that need only a name: a release name starts with
//! its title, and the first word that is plainly none ends it. Written as steps over words instead of patterns, so the
//! work grows with the length of the name and nothing else.

use crate::record::extension;
use sha2::{Digest, Sha256};
use std::fmt;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Guesses {
    pub kind: Kind,
    /// As it was written, without what follows it. Never empty.
    pub title: Option<String>,
    pub year: Option<u16>,
    pub season: Option<u16>,
    pub episode: Option<u16>,
    /// The last one, where a name says that it holds several.
    pub last_episode: Option<u16>,
    pub resolution: Option<Resolution>,
    pub codec: Option<Codec>,
    /// Who made this release.
    pub group: Option<String>,
    pub languages: Vec<Language>,
}

/// What most of the bytes are, going by the endings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Kind {
    Video,
    Audio,
    Book,
    Software,
    /// Archives and disc images: what is inside them the names do not say.
    Archive,
    Image,
    #[default]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resolution {
    P480,
    P576,
    P720,
    P1080,
    P1440,
    P2160,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    H264,
    H265,
    Av1,
    Vp9,
    Xvid,
    Divx,
    Flac,
    Alac,
    Mp3,
    Aac,
    Ac3,
    Dts,
    Opus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Chinese,
    Danish,
    Dutch,
    English,
    Finnish,
    French,
    German,
    Hindi,
    Italian,
    Japanese,
    Korean,
    Norwegian,
    Polish,
    Portuguese,
    Russian,
    Spanish,
    Swedish,
    Turkish,
    Ukrainian,
}

impl Guesses {
    /// What torrents of one title have in common, in any case and with any marks between the words: a digest of the letters
    /// and digits. It finds candidates and joins nothing. Seasons, cuts and other works of that name share it, so whoever
    /// makes a family of them has to look at the rest (SPEC 5.3, 8.7).
    ///
    /// The store keeps this. Another answer for the same name needs a new schema there.
    pub fn title_key(&self) -> Option<[u8; 16]> {
        key_of(self.title.as_ref()?)
    }
}

/// See [`Guesses::title_key`]. `None` where there is no letter and no digit.
pub(crate) fn key_of(title: &str) -> Option<[u8; 16]> {
    let mut of = Sha256::new_with_prefix(b"sift title key 1");
    let mut any = false;
    // Looked at after it was made small: a capital can become a letter and a mark
    let small = title.chars().flat_map(char::to_lowercase);
    for c in small.filter(|c| c.is_alphanumeric()) {
        of.update(c.encode_utf8(&mut [0; 4]));
        any = true;
    }
    let all: [u8; 32] = of.finalize().into();
    any.then(|| *all.first_chunk().expect("16 of 32 bytes"))
}

/// The same for the title in this name alone, read as what the name says it is. [`guess`] goes by the files and takes the
/// title of the largest where the name has none, so a program that is called like an episode would have another title there.
pub(crate) fn key_in(name: &str) -> Option<[u8; 16]> {
    let kind = if names_picture(name) {
        Kind::Video
    } else {
        Kind::Other
    };
    key_of(&read(name, kind).title?)
}

/// Whether a name has a mark that only films and shows have: "S01E02", lines, a video codec or a source.
fn names_picture(name: &str) -> bool {
    let words = words(name);
    let next = |n: usize| words.get(n + 1).map_or("", |w| w.low.as_str());
    words.iter().enumerate().any(|(n, w)| {
        let low = w.low.as_str();
        low.starts_with('s') && matches!(episode(low), Some((_, Some(_), _)))
            || resolution(low).is_some()
            || video_codec(low).is_some()
            || is_source(low)
            || matches!(
                (low, next(n)),
                ("web", "dl" | "rip") | ("blu", "ray") | ("h", "264" | "265")
            )
    })
}

impl fmt::Debug for Guesses {
    /// The kind only: the rest are words of a stranger.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "guesses about {:?}", self.kind)
    }
}

/// Files and bytes of each kind.
#[derive(Default)]
pub(crate) struct Content {
    sums: [(u32, u64); 6],
    total: u64,
}

const KINDS: [Kind; 6] = [
    Kind::Video,
    Kind::Audio,
    Kind::Book,
    Kind::Software,
    Kind::Archive,
    Kind::Image,
];

pub(crate) fn kind_of(ending: &str) -> Kind {
    match ending {
        "mp4" | "m4v" | "webm" | "mkv" | "mov" | "avi" | "ogv" | "ts" | "m2ts" | "vob" | "wmv"
        | "flv" | "mpg" | "mpeg" | "3gp" | "divx" | "rmvb" => Kind::Video,
        "mp3" | "flac" | "wav" | "ogg" | "oga" | "opus" | "m4a" | "m4b" | "aac" | "wma"
        | "aiff" | "aif" | "alac" | "mka" | "ape" | "wv" | "tta" | "mpc" | "tak" | "dsf"
        | "ac3" | "dts" => Kind::Audio,
        "epub" | "pdf" | "mobi" | "azw" | "azw3" | "fb2" | "djvu" | "djv" | "cbr" | "cbz"
        | "cb7" | "lit" | "chm" => Kind::Book,
        "exe" | "msi" | "msix" | "dmg" | "pkg" | "deb" | "rpm" | "appimage" | "apk" | "ipa"
        | "xap" | "dll" | "jar" => Kind::Software,
        "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "iso" | "img"
        | "nrg" | "mdf" | "cab" => Kind::Archive,
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "avif" | "bmp" | "svg" | "tif" | "tiff"
        | "psd" | "heic" => Kind::Image,
        // Parts of one archive: .r00 to .r99
        e if e.len() == 3 && e.starts_with('r') && number(&e[1..], 2, 2).is_some() => Kind::Archive,
        _ => Kind::Other,
    }
}

#[cfg(test)]
pub(crate) fn is_software(ending: &str) -> bool {
    kind_of(ending) == Kind::Software
}

/// Endings that belong to no kind but are no part of a title either.
fn is_ending(ending: &str) -> bool {
    kind_of(ending) != Kind::Other
        || matches!(
            ending,
            "srt" | "vtt" | "ass" | "ssa" | "sub" | "txt" | "nfo" | "torrent"
        )
}

impl Content {
    pub fn add(&mut self, ending: Option<&str>, bytes: u64) {
        self.total += bytes;
        let kind = kind_of(ending.unwrap_or(""));
        if let Some(n) = KINDS.iter().position(|k| *k == kind) {
            self.sums[n].0 += 1;
            self.sums[n].1 += bytes;
        }
    }

    /// The kind that has at least half of the bytes. A program is often mostly files of its own kinds, so it counts
    /// when nothing else has its half.
    fn kind(&self) -> Kind {
        let half = |s: &(u32, u64)| s.0 > 0 && s.1 >= self.total.div_ceil(2);
        match self.sums.iter().position(half) {
            Some(n) => KINDS[n],
            None if self.sums[3].0 > 0 => Kind::Software,
            None => Kind::Other,
        }
    }
}

/// `main` is the path of the largest file. It answers what the torrent's own name leaves open.
pub(crate) fn guess(name: &str, main: &str, content: &Content) -> Guesses {
    let kind = content.kind();
    let mut g = read(name, kind);
    let file = main.rsplit('/').next().unwrap_or("");
    if file != name {
        let f = read(file, kind);
        // Of several episodes the largest is only one of them
        if content.sums[0].0 == 1
            && g.episode.is_none()
            && (g.season.is_none() || g.season == f.season)
        {
            (g.season, g.episode, g.last_episode) = (f.season, f.episode, f.last_episode);
        }
        g.title = g.title.or(f.title);
        g.year = g.year.or(f.year);
        g.resolution = g.resolution.or(f.resolution);
        g.codec = g.codec.or(f.codec);
        g.group = g.group.or(f.group);
        if g.languages.is_empty() {
            g.languages = f.languages;
        }
    }
    g
}

pub(crate) struct Word<'a> {
    text: &'a str,
    pub low: String,
    at: usize,
    /// What stands between the word before and this one.
    pub gap: &'a str,
}

pub(crate) fn words(name: &str) -> Vec<Word<'_>> {
    let mut out = Vec::new();
    let mut end = 0;
    let between = |c: char| c.is_whitespace() || "._-[](){},+~".contains(c);
    for text in name.split(between).filter(|w| !w.is_empty()) {
        let at = text.as_ptr() as usize - name.as_ptr() as usize;
        out.push(Word {
            text,
            low: text.to_ascii_lowercase(),
            at,
            gap: &name[end..at],
        });
        end = at + text.len();
    }
    out
}

/// A number of `min` to `max` digits.
fn number(s: &str, min: usize, max: usize) -> Option<u16> {
    let digits = (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| s.parse().ok()).flatten()
}

/// Later numbers belong to titles far more often than to releases: "Orbit 2077 1080p" is called "Orbit 2077" and has no
/// year. Nobody tells this code what year it is, so this has to be raised by hand before it comes.
const LAST_YEAR: u16 = 2035;

pub(crate) fn year(w: &str) -> Option<u16> {
    number(w, 4, 4).filter(|y| (1900..=LAST_YEAR).contains(y))
}

/// `s02e05`, `s02e05e06`, `2x05`, `s02`: the season, the first episode, the last one.
pub(crate) fn episode(w: &str) -> Option<(u16, Option<u16>, Option<u16>)> {
    if let Some((season, first)) = w.split_once('x') {
        return Some((number(season, 1, 2)?, Some(number(first, 2, 3)?), None));
    }
    let mut parts = w.strip_prefix('s')?.split('e');
    let season = parts.next()?;
    let Some(first) = parts.next() else {
        // Alone, one digit is too little to go by
        return Some((number(season, 2, 2)?, None, None));
    };
    let (season, first) = (number(season, 1, 2)?, number(first, 1, 3)?);
    let mut last = None;
    for more in parts {
        last = Some(number(more, 1, 3)?);
    }
    Some((season, Some(first), last.filter(|n| *n > first)))
}

pub(crate) fn resolution(w: &str) -> Option<Resolution> {
    Some(match w {
        "480p" => Resolution::P480,
        "576p" => Resolution::P576,
        "720p" => Resolution::P720,
        "1080p" | "1080i" => Resolution::P1080,
        "1440p" => Resolution::P1440,
        "2160p" | "4k" | "uhd" => Resolution::P2160,
        _ => return None,
    })
}

pub(crate) fn video_codec(w: &str) -> Option<Codec> {
    Some(match w {
        "x264" | "h264" | "avc" => Codec::H264,
        "x265" | "h265" | "hevc" => Codec::H265,
        "av1" => Codec::Av1,
        "vp9" => Codec::Vp9,
        "xvid" => Codec::Xvid,
        "divx" => Codec::Divx,
        _ => return None,
    })
}

pub(crate) fn audio_codec(w: &str) -> Option<Codec> {
    Some(match w {
        "flac" => Codec::Flac,
        "alac" => Codec::Alac,
        "mp3" => Codec::Mp3,
        "aac" | "aac2" => Codec::Aac,
        "ac3" | "eac3" | "dd5" | "ddp5" => Codec::Ac3,
        "dts" => Codec::Dts,
        "opus" => Codec::Opus,
        _ => return None,
    })
}

/// Where a release was taken from. Only words that mean nothing else.
pub(crate) fn is_source(w: &str) -> bool {
    matches!(
        w,
        "bluray"
            | "bdrip"
            | "brrip"
            | "bdremux"
            | "webdl"
            | "webrip"
            | "hdtv"
            | "dvdrip"
            | "hdrip"
            | "remux"
            | "hdcam"
            | "camrip"
            | "telesync"
            | "10bit"
    )
}

fn language(w: &str) -> Option<Language> {
    Some(match w {
        "chinese" | "chi" | "mandarin" | "cantonese" => Language::Chinese,
        "danish" | "dansk" => Language::Danish,
        "dutch" | "nederlands" => Language::Dutch,
        "english" | "eng" => Language::English,
        "finnish" => Language::Finnish,
        "french" | "fre" | "truefrench" | "vff" | "vostfr" => Language::French,
        "german" | "ger" | "deutsch" => Language::German,
        "hindi" | "hin" => Language::Hindi,
        "italian" | "ita" | "italiano" => Language::Italian,
        "japanese" | "jpn" | "jap" => Language::Japanese,
        "korean" | "kor" => Language::Korean,
        "norwegian" => Language::Norwegian,
        "polish" | "polski" | "lektor" => Language::Polish,
        "portuguese" | "dublado" | "legendado" => Language::Portuguese,
        "russian" | "rus" => Language::Russian,
        "spanish" | "spa" | "castellano" | "espanol" | "latino" => Language::Spanish,
        "swedish" => Language::Swedish,
        "turkish" | "dublaj" => Language::Turkish,
        "ukrainian" | "ukr" => Language::Ukrainian,
        _ => return None,
    })
}

/// Two scripts that belong to one language each. Others are shared by many.
fn script(name: &str) -> Option<Language> {
    name.chars().find_map(|c| match c {
        '\u{3041}'..='\u{30ff}' => Some(Language::Japanese),
        '\u{ac00}'..='\u{d7a3}' => Some(Language::Korean),
        _ => None,
    })
}

/// Reads one name.
fn read(name: &str, kind: Kind) -> Guesses {
    let mut g = Guesses {
        kind,
        ..Guesses::default()
    };
    let ending = extension(name).filter(|e| is_ending(e));
    let name = match &ending {
        Some(e) => &name[..name.len() - e.len() - 1],
        None => name,
    };
    let words = words(name);
    // "[Group] Title": what is in the first brackets is no title
    let start = match name.trim_start().starts_with('[') {
        true => name.find(']').map_or(0, |n| n + 1),
        false => 0,
    };
    let first = words.iter().position(|w| w.at >= start).unwrap_or(0);
    let start = if first == 0 { 0 } else { start };

    // The last year counts: "Orbit 2001 1968". A name that starts with one is called so: "1923 S01E02"
    let dated = (first + 1..words.len())
        .rev()
        .find(|n| year(&words[*n].low).is_some());
    g.year = dated.and_then(|n| year(&words[n].low));
    // Where the title ends
    let mut cut = dated.unwrap_or(words.len());
    // "Singer - 1999 - Album": there the year stands in the middle of the title
    if kind != Kind::Video && words.get(cut + 1).is_some_and(|w| w.gap.contains(" - ")) {
        cut = words.len();
    }
    for (n, w) in words.iter().enumerate() {
        let after = |k: usize| words.get(n + k).map_or("", |w| &w.low);
        let mut plain = false;
        // Elsewhere "S24" is a model and "2x64" a kind of computer
        let found = match w.low.as_str() {
            "season" | "staffel" | "saison" | "temporada" => number(after(1), 1, 2).map(|s| {
                let e = matches!(after(2), "episode" | "ep").then(|| number(after(3), 1, 3));
                (s, e.flatten(), None)
            }),
            low => match (episode(low), after(1).strip_prefix('e')) {
                // "S02 E05"
                (Some((s, None, _)), Some(e)) => Some((s, number(e, 1, 3), None)),
                (found, _) => found,
            },
        };
        if let (Some(found), None, Kind::Video) = (found, g.season, kind) {
            (g.season, g.episode, g.last_episode) = (Some(found.0), found.1, found.2);
            plain = true;
        }
        if let Some(r) = resolution(&w.low) {
            g.resolution = g.resolution.or(Some(r));
            plain = true;
        }
        let codec = match (w.low.as_str(), after(1)) {
            ("h", "264") => Some(Codec::H264),
            ("h", "265") => Some(Codec::H265),
            (low, _) => video_codec(low),
        };
        if codec.is_some() {
            // Sound was named first: the picture still goes before it
            g.codec = codec;
            plain = true;
        }
        let pair = matches!(
            (w.low.as_str(), after(1)),
            ("web", "dl" | "rip") | ("blu", "ray")
        );
        plain |= is_source(&w.low) || pair;
        if plain && n >= first {
            cut = cut.min(n);
        }
        // These are words of titles as well, so they count only behind its end or at the start of brackets
        if n > cut || w.gap.ends_with(['[', '(']) && n > first {
            let sound = audio_codec(&w.low);
            g.codec = g.codec.or(sound);
            let spoken = language(&w.low);
            if let Some(l) = spoken.filter(|l| !g.languages.contains(l)) {
                g.languages.push(l);
            }
            if sound.is_some() || spoken.is_some() {
                cut = cut.min(n);
            }
        }
    }
    // Some endings are the name of the codec, and "Salt.2011.AAC" ends in one without being a file
    g.codec = g.codec.or(ending.and_then(|e| audio_codec(&e)));
    if g.languages.is_empty() {
        g.languages.extend(script(name));
    }

    let end = words.get(cut).map_or(name.len(), |w| w.at);
    g.title = title(&name[start..end], !name.contains(char::is_whitespace));
    g.group = match words.last() {
        Some(w) if w.gap == "-" && words.len() > cut + 1 && is_group(&w.low) => Some(w.text),
        _ if first == 1 && kind == Kind::Video && is_group(&words[0].low) => Some(words[0].text),
        _ => None,
    }
    .map(str::to_owned);
    g
}

/// Whether the last word behind a dash can be a name. "WEB-DL" ends in one that is none.
fn is_group(low: &str) -> bool {
    (2..=16).contains(&low.len())
        && low.bytes().all(|b| b.is_ascii_alphanumeric())
        && !low.bytes().all(|b| b.is_ascii_digit())
        && !matches!(low, "dl" | "rip" | "ray" | "hd" | "ma")
        && resolution(low).is_none()
        && video_codec(low).is_none()
        && audio_codec(low).is_none()
        && language(low).is_none()
        && episode(low).is_none()
        && !is_source(low)
}

/// Tidies what was cut out. `dots` says that dots stand for spaces: in a name with spaces they are its own.
fn title(raw: &str, dots: bool) -> Option<String> {
    let raw = match raw.rfind(['(', '[', '{']) {
        // Cut inside brackets
        Some(n) if !raw[n..].contains([')', ']', '}']) => &raw[..n],
        _ => raw,
    };
    let mut out = String::with_capacity(raw.len());
    for word in raw.split(|c: char| c.is_whitespace() || c == '_' || dots && c == '.') {
        if !word.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    let out = out.trim_matches([' ', '-', '–', ',', '~']);
    out.contains(char::is_alphanumeric).then(|| out.to_owned())
}

#[cfg(test)]
mod tests;
