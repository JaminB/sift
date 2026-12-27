//! What the names, files and hashes of one torrent show that is worth a word of warning (SPEC 5.2, 5.4).
//!
//! **A signal says what was seen, never what the torrent is.** Sift has no file and reads only what the torrent says of
//! itself. Nothing seen does not mean harmless: a program in an archive under an ordinary name shows nothing. So no word
//! here says "safe", and [`LIMIT`] belongs beside whatever is shown.
//!
//! **Worked out by the keeper from the stored record**, never sent by the crawler and never the only copy. What a better
//! rule may need of the raw names, which are gone by then, is kept in the record ([`Oddities`](crate::text::Oddities)).
//!
//! No sentence quotes a name: each is made of fixed words and numbers, and says by its number which file it means. Who
//! shows that file's name knows that a stranger wrote it.
//!
//! The rules are public, so whoever reads them can get around them. They find what is done to thousands of torrents
//! without care, and they are held to a table of honest ones (`risk/tests.rs`), since a warning that is often wrong is
//! soon not read any more.

use crate::{
    code::{Code, code},
    guess::{self, Kind, Resolution, audio_codec, episode, is_source, video_codec, words, year},
    record::{File, Record, extension},
};
use std::cmp::Reverse;

/// Of the rules, the words that are searched for and the points. Whoever keeps a result keeps this beside it, and works it
/// out again from the stored record when it is another one. To be raised with every change that gives any torrent another
/// result.
pub const RULES: u32 = 1;

/// Belongs beside every result, and first of all beside one without signals.
pub const LIMIT: &str =
    "Sift reads only names, sizes and hashes. What a file really holds it cannot see.";

/// Points from which a torrent is called suspicious.
pub const SUSPICIOUS: u8 = 40;
const MOST: u8 = 99;

/// A shortcut is a few thousand bytes long, with a picture in it perhaps a hundred thousand.
const LONGEST_SHORTCUT: u64 = 1 << 20;
/// Less than ten seconds of a film in the sizes that count here.
const SHORTEST_FILM: u64 = 2 << 20;
const LONGEST_PASSWORD_FILE: u64 = 1 << 20;
/// So many characters that show nothing, one after the other.
const GAP: usize = 10;

/// What was seen. One of each at most for a torrent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sign {
    /// Called like a film, a show, music or a book: a torrent that is mostly something that can run code, or that leads
    /// elsewhere, or such a file itself.
    InsteadOfMedia,
    /// Called so, with something beside it that a person would start.
    BesideMedia,
    /// `Glass Road.mkv.exe`: where endings are hidden it looks like a film.
    SecondEnding,
    /// A long gap that pushes the ending out of sight.
    Gap,
    /// U+202E, after which a name can be shown with another ending.
    Backwards,
    /// Control characters in the name of something that can run code.
    Unreadable,
    /// Archives with a file beside them that is called after a password.
    Password,
    /// Too large for what it is.
    HugeShortcut,
    /// Too small for what it is called.
    TinyFilm,
    /// The two halves of a hybrid contradict each other (SPEC 5.1).
    HalvesDiffer,
}

/// One [`Sign`] with what it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    pub sign: Sign,
    /// What it adds to the score.
    pub points: u8,
    /// What kind of file it is about, if that can run code or is a shortcut.
    pub code: Option<Code>,
    /// The place in [`Record::files`] of the file that shows it best. None if it is about the torrent's own name or all
    /// of it.
    pub file: Option<u32>,
    /// How many files show it.
    pub files: u32,
}

/// "Known bad" is missing: only a hash of an imported set leads there, never points (SPEC 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    None,
    Unusual,
    Suspicious,
}

/// All signals of a torrent, those with the most points first. Score and band follow from them, so neither can be had
/// without its reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Risk {
    signals: Vec<Signal>,
}

impl Risk {
    pub fn signals(&self) -> &[Signal] {
        &self.signals
    }

    /// 0 to 99.
    pub fn score(&self) -> u8 {
        let sum: u32 = self.signals.iter().map(|s| u32::from(s.points)).sum();
        sum.min(MOST.into()) as u8
    }

    pub fn band(&self) -> Band {
        match self.score() {
            0 => Band::None,
            1..SUSPICIOUS => Band::Unusual,
            _ => Band::Suspicious,
        }
    }
}

impl Band {
    pub fn words(self) -> &'static str {
        match self {
            Band::None => "no signs in the file list",
            Band::Unusual => "unusual",
            Band::Suspicious => "suspicious",
        }
    }
}

impl Sign {
    /// A few words, for a row.
    pub fn name(self) -> &'static str {
        match self {
            Sign::InsteadOfMedia => "named as media, but something else",
            Sign::BesideMedia => "something to start beside media",
            Sign::SecondEnding => "a second ending",
            Sign::Gap => "a long gap in a name",
            Sign::Backwards => "text written backwards",
            Sign::Unreadable => "control characters in a name",
            Sign::Password => "archives with a password file",
            Sign::HugeShortcut => "a shortcut far too large",
            Sign::TinyFilm => "too small for a film",
            Sign::HalvesDiffer => "hashes that contradict each other",
        }
    }
}

impl Signal {
    /// One sentence or two for the owner. The files are named beside it, not in it.
    pub fn says(&self) -> String {
        let what = match self.code {
            Some(code) => code.words(),
            None if self.file.is_some() => "a file",
            None => "the torrent",
        };
        let mut says = match self.sign {
            Sign::InsteadOfMedia => format!(
                "Going by a name this is a film, a show, music or a book, but what has that name is {what}."
            ),
            Sign::BesideMedia => format!(
                "Going by its name this is a film, a show, music or a book, but the torrent also has {what}. \
                 Media can be played or read without one."
            ),
            Sign::SecondEnding => format!(
                "The name of {what} has the ending of a film, a song, a picture or a text just before its real one. \
                 Where endings are hidden it looks like that."
            ),
            Sign::Gap => format!(
                "The name of {what} has a long gap in it, which can push its real ending out of sight."
            ),
            Sign::Backwards => format!(
                "The name of {what} has a character in it that writes text backwards, so it can be shown with another \
                 ending than its real one."
            ),
            Sign::Unreadable => {
                format!("The name of {what} has control characters in it, which no name needs.")
            }
            Sign::Password => "It is mostly archives, with a file beside them that is called after a password. An \
                 archive with a password cannot be checked by a virus scanner before it is opened."
                .to_owned(),
            Sign::HugeShortcut => format!(
                "{} is over {} MiB large. An ordinary one has a few KiB.",
                Capital(what),
                LONGEST_SHORTCUT >> 20
            ),
            Sign::TinyFilm => format!(
                "The name promises a film in high resolution, but all video in it is less than {} MiB.",
                SHORTEST_FILM >> 20
            ),
            Sign::HalvesDiffer => "It has two sets of hashes, for older and newer programs, and they contradict each \
                 other: the two kinds of program do not get the same files."
                .to_owned(),
        };
        if self.files > 1 {
            says.push_str(&format!(" This was seen in {} files.", self.files));
        }
        says
    }
}

/// Words that begin a sentence. All of them are ASCII.
struct Capital(&'static str);

impl std::fmt::Display for Capital {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (first, rest) = self.0.split_at(1);
        write!(f, "{}{rest}", first.to_ascii_uppercase())
    }
}

/// Looks at every file once, and at the files of an archive's torrent a second time.
pub fn risk(r: &Record) -> Risk {
    let largest = r.derived.largest;
    let main = r.files.get(largest as usize);
    let own = claim(&r.name);
    let torrent = own.or(claim(main.map_or("", name_of)));

    let mut seen = Seen::default();
    // The largest of those that could take the place of media, of those that a person would start, and of those that are
    // called like media themselves
    let (mut runs, mut started, mut named) = (None, None, None);
    let (mut beside, mut code_bytes) = (0, 0);
    // All video, and the largest file of it
    let (mut film, mut films) = (0, None);
    let (mut has_media, mut packed) = (false, false);
    for (n, f) in (0..).zip(&r.files) {
        // Nothing runs that is empty, and people mark torrents with empty files that are called like web sites
        let code = code(f).filter(|_| f.length > 0);
        if f.oddities.backwards {
            let points = if code.is_some_and(|c| c != Code::Library) {
                60
            } else {
                10
            };
            seen.add(Sign::Backwards, points, code, n);
        }
        let Some(code) = code else {
            match extension(&f.path).map_or(Kind::Other, |e| guess::kind_of(&e)) {
                Kind::Video => {
                    film += f.length;
                    films = films.max(Some((f.length, Reverse(n))));
                    has_media = true;
                }
                Kind::Audio | Kind::Book => has_media = true,
                Kind::Archive => (has_media, packed) = (true, true),
                _ => {}
            }
            continue;
        };
        code_bytes += f.length;
        if code == Code::Library {
            continue;
        }
        let this = Some((f.length, Reverse(n), code));
        runs = runs.max(this);
        let name = name_of(f);
        let is_started = started_by_a_person(code, name);
        if is_started && claim(name).media {
            named = named.max(this);
        }
        if is_started && code != Code::Macros {
            started = started.max(this);
            beside += 1;
        }
        let points = if code == Code::Macros { 15 } else { 40 };
        if code != Code::Link && (is_started || n == largest) {
            if has_second_ending(code, name) {
                seen.add(Sign::SecondEnding, points, Some(code), n);
            }
            if has_gap(name) {
                seen.add(Sign::Gap, points, Some(code), n);
            }
            if f.oddities.control {
                seen.add(Sign::Unreadable, 10, Some(code), n);
            }
        }
        if matches!(code, Code::Shortcut | Code::Link) && f.length > LONGEST_SHORTCUT {
            seen.add(Sign::HugeShortcut, 45, Some(code), n);
        }
    }

    // What the torrent mostly is, if that can run code: its largest file, or files with half of its bytes, or whatever
    // can be started where there is no media at all beside it, only something large that nobody can name
    let half = code_bytes > 0 && code_bytes >= r.derived.total.div_ceil(2);
    let mostly = match (runs, started) {
        (Some((_, Reverse(n), code)), _) if n == largest || half => Some((n, code)),
        (_, Some((_, Reverse(n), code))) if !has_media => Some((n, code)),
        _ => None,
    };
    // Where only the largest file is called like media, and is some, nothing pretends: it lies beside a program
    let instead =
        mostly.filter(|(n, _)| own.media || torrent.media && (*n == largest || !has_media));
    if let Some((n, code)) = instead.or(named.map(|(_, Reverse(n), code)| (n, code))) {
        seen.add(Sign::InsteadOfMedia, 60, Some(code), n);
    } else if let Some((_, Reverse(n), code)) = started.filter(|_| torrent.media) {
        seen.add(Sign::BesideMedia, 25, Some(code), n);
        seen.0.last_mut().expect("just added").files = beside;
    }
    if let Some((_, Reverse(n))) = films.filter(|_| film < SHORTEST_FILM && torrent.high && !packed)
    {
        seen.add(Sign::TinyFilm, 15, None, n);
    }
    if let Some((n, files)) = password_file(r) {
        // Archives of films with a password beside them: nobody who gives a film away needs one. But a film can be called
        // so itself, and then the texts beside it are too
        let points = if torrent.media && !names_password(&r.name) {
            45
        } else {
            20
        };
        seen.add(Sign::Password, points, None, n);
        seen.0.last_mut().expect("just added").files = files;
    }
    let whole = |sign, points| Signal {
        sign,
        points,
        code: None,
        file: None,
        files: 0,
    };
    // The name of a torrent of one file is that file's, which has shown it already
    if r.oddities.backwards && !seen.0.iter().any(|s| s.sign == Sign::Backwards) {
        seen.0.push(whole(Sign::Backwards, 10));
    }
    if r.halves_differ {
        seen.0.push(whole(Sign::HalvesDiffer, 40));
    }
    let mut signals = seen.0;
    signals.sort_by_key(|s| (Reverse(s.points), s.sign));
    Risk { signals }
}

/// One signal for each sign, however many files show it.
#[derive(Default)]
struct Seen(Vec<Signal>);

impl Seen {
    fn add(&mut self, sign: Sign, points: u8, code: Option<Code>, file: u32) {
        let new = Signal {
            sign,
            points,
            code,
            file: Some(file),
            files: 1,
        };
        match self.0.iter_mut().find(|s| s.sign == sign) {
            None => self.0.push(new),
            Some(old) => {
                let files = old.files + 1;
                if points > old.points {
                    *old = new;
                }
                old.files = files;
            }
        }
    }
}

fn name_of(f: &File) -> &str {
    f.path.rsplit('/').next().unwrap_or_default()
}

/// Scripts that Windows, or macOS for the last, starts when they are opened. Others open in an editor, or belong to a
/// programming course or a web site that was saved with its files.
const STARTED: [&str; 9] = [
    "bat", "cmd", "vbs", "vbe", "jse", "wsf", "wsh", "hta", "command",
];

/// Whether a person who opens it starts something.
fn started_by_a_person(code: Code, name: &str) -> bool {
    let ends = |list: &[&str]| {
        let end = name.trim_end_matches(['.', ' ']).rsplit('.').next();
        end.is_some_and(|e| list.iter().any(|l| e.eq_ignore_ascii_case(l)))
    };
    match code {
        Code::Program | Code::Shortcut | Code::Macros => true,
        // Every disc has an `autorun.inf`
        Code::Installer => !ends(&["inf"]),
        Code::Script => ends(&STARTED),
        Code::Library | Code::Link => false,
    }
}

/// What a file pretends to be. Archives are left out, since an archive that unpacks itself is honestly called `x.zip.exe`.
const PRETENDED: [&str; 37] = [
    "mp4", "m4v", "mkv", "avi", "mov", "wmv", "mpg", "mpeg", "webm", "flv", "vob", "mp3", "flac",
    "m4a", "m4b", "ogg", "wav", "aac", "wma", "jpg", "jpeg", "png", "gif", "webp", "pdf", "epub",
    "mobi", "azw3", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "srt",
];
const LONGEST_PRETENDED: usize = 4;

/// Whether another ending stands before the last one. What shows nothing between the two does not count, nor does it help
/// to write that ending in letters that only look right: a person is to be deceived by it, not a program.
fn has_second_ending(code: Code, name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']);
    let Some((stem, _)) = name.rsplit_once('.') else {
        return false;
    };
    // `com.quill.mp3.apk` and `org.quill.pdf.jar` are how such packages are named
    let by_domain = ["com.", "org.", "net.", "io.", "app.", "dev."];
    let package = code == Code::Installer || name.ends_with(".jar");
    if package && by_domain.iter().any(|d| stem.starts_with(d)) {
        return false;
    }
    let stem = stem.trim_end_matches(|c: char| empty(c) || c == char::REPLACEMENT_CHARACTER);
    let mut end = [0; LONGEST_PRETENDED];
    let mut from = LONGEST_PRETENDED;
    let mut before = stem.chars().rev();
    for c in before.by_ref() {
        match (looks_like(c), from) {
            ('.', _) => {
                let end = str::from_utf8(&end[from..]).unwrap_or_default();
                return PRETENDED.contains(&end) && before.any(|c| !empty(c));
            }
            (_, 0) => return false,
            (c, _) if c.is_ascii_alphanumeric() => {
                from -= 1;
                end[from] = c as u8;
            }
            _ => return false,
        }
    }
    false
}

fn has_gap(name: &str) -> bool {
    let mut run = 0;
    name.chars().any(|c| {
        run = if empty(c) { run + 1 } else { 0 };
        run >= GAP
    })
}

/// Shows nothing, or stands for a space in names. What Unicode calls invisible is gone from a record already.
fn empty(c: char) -> bool {
    c.is_whitespace() || matches!(c, '_' | '.' | '\u{2800}')
}

/// The small Latin letter, digit or dot that a character can be taken for. Only what is needed to write an ending of
/// [`PRETENDED`].
fn looks_like(c: char) -> char {
    match c {
        // Full width
        '\u{ff01}'..='\u{ff5e}' => looks_like((c as u32 - 0xfee0) as u8 as char),
        '\u{2024}' | '\u{a4f8}' | '\u{3002}' | '\u{ff61}' | '\u{fe52}' => '.',
        // Cyrillic, small and large, and Greek
        'а' | 'А' | 'Α' | 'α' => 'a',
        'В' | 'Β' => 'b',
        'с' | 'С' | 'ϲ' => 'c',
        'ԁ' => 'd',
        'е' | 'Е' | 'Ε' => 'e',
        'ѕ' | 'Ѕ' => 's',
        'і' | 'І' | 'Ι' | 'ι' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'Κ' | 'κ' => 'k',
        'м' | 'М' | 'Μ' => 'm',
        'о' | 'О' | 'Ο' | 'ο' => 'o',
        'р' | 'Р' | 'Ρ' | 'ρ' => 'p',
        'т' | 'Т' | 'Τ' | 'τ' => 't',
        'ѵ' | 'ν' => 'v',
        'х' | 'Х' | 'Χ' | 'χ' => 'x',
        'З' | 'з' => '3',
        c => c.to_ascii_lowercase(),
    }
}

/// What a name says that it is.
#[derive(Clone, Copy, Default)]
struct Claim {
    /// A film, a show, music or a book.
    media: bool,
    /// In 720 lines or more.
    high: bool,
}

impl Claim {
    fn or(self, other: Self) -> Self {
        // Lines alone promise no film
        let own = if self.media { self } else { other };
        Claim {
            high: own.media && own.high,
            ..own
        }
    }
}

/// Words of programs that have to do with media. Where one stands, it takes four signs of a release with its source among
/// them: `Quill 1080p H.264 AAC Capture 2023` is no film. Some are words of titles too.
const TOOLS: [&str; 52] = [
    "setup",
    "install",
    "installer",
    "player",
    "converter",
    "encoder",
    "decoder",
    "codec",
    "codecs",
    "ripper",
    "burner",
    "copy",
    "downloader",
    "recorder",
    "editor",
    "maker",
    "studio",
    "suite",
    "pro",
    "driver",
    "drivers",
    "firmware",
    "camera",
    "webcam",
    "portable",
    "software",
    "app",
    "tool",
    "tools",
    "toolkit",
    "game",
    "emulator",
    "benchmark",
    "plugin",
    "plugins",
    "server",
    "capture",
    "wallpaper",
    "wallpapers",
    "texture",
    "textures",
    "mod",
    "patch",
    "windows",
    "win32",
    "win64",
    "linux",
    "macos",
    "android",
    "x86",
    "x64",
    "sdk",
];

/// Whether a name is written as releases of films, shows, music and books are.
///
/// Stricter than the guesses of [`guess`], which serve searching: those call anything with a year a title. Here at least
/// two different signs of a release have to come together, or a season with an episode. A name that is only a title says
/// nothing, and then no signal rests on it.
fn claim(name: &str) -> Claim {
    let words = words(name);
    let next = |n: usize| words.get(n + 1).map_or("", |w| w.low.as_str());
    let mut claim = Claim::default();
    let [mut dated, mut lines, mut taken, mut film, mut sound] = [false; 5];
    let [mut sound_apart, mut tool] = [false; 2];
    for (n, w) in words.iter().enumerate() {
        let low = w.low.as_str();
        dated |= n > 0 && year(low).is_some();
        // "4K" and "UHD" stand on programs and games as well
        if let Some(r) = guess::resolution(low).filter(|_| low.ends_with(['p', 'i'])) {
            lines = true;
            claim.high |= r >= Resolution::P720;
        }
        let pair = matches!((low, next(n)), ("web", "dl" | "rip") | ("blu", "ray"));
        taken |= pair || is_source(low);
        film |=
            video_codec(low).is_some() && low != "divx" || low == "h" && next(n).starts_with("26");
        // "Opus" is a word of titles
        if audio_codec(low).is_some() && low != "opus"
            || matches!(low, "epub" | "mobi" | "azw3" | "audiobook")
        {
            sound = true;
            sound_apart |= w.gap.ends_with(['[', '(']);
        }
        claim.media |= low.starts_with('s') && matches!(episode(low), Some((_, Some(_), _)));
        let version = low
            .strip_prefix('v')
            .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
        tool |= version || TOOLS.contains(&low);
    }
    let signs = [dated, lines, taken, film, sound]
        .iter()
        .filter(|s| **s)
        .count();
    let strong = lines || taken || sound_apart;
    claim.media |= if tool {
        signs >= 4 && taken
    } else {
        signs >= 3 || signs == 2 && strong
    };
    claim
}

/// In small letters. Only words that mean nothing else.
const PASSWORD: [&str; 18] = [
    "password",
    "passwort",
    "passwd",
    "passcode",
    "wachtwoord",
    "mot de passe",
    "contraseña",
    "contrasena",
    "senha",
    "hasło",
    "haslo",
    "şifre",
    "пароль",
    "סיסמה",
    "كلمة السر",
    "密码",
    "パスワード",
    "비밀번호",
];

fn names_password(name: &str) -> bool {
    let name = name.to_lowercase();
    PASSWORD.iter().any(|p| name.contains(p))
}

/// The first file that is called after a password, and how many there are, if most of the torrent is archives that can have
/// one.
fn password_file(r: &Record) -> Option<(u32, u32)> {
    let locked = |f: &&File| {
        // `quill.7z.001`
        let name = f
            .path
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .trim_end_matches('.');
        let end = |path| extension(path).unwrap_or_default();
        let part =
            |e: &str| e.len() == 3 && e.starts_with('r') && guess::kind_of(e) == Kind::Archive;
        let one = |e: String| matches!(e.as_str(), "rar" | "zip" | "7z") || part(&e);
        one(end(&f.path)) || one(end(name))
    };
    let archives: u64 = r.files.iter().filter(locked).map(|f| f.length).sum();
    if archives == 0 || archives < r.derived.total.div_ceil(2) {
        return None;
    }
    let mut found = (0..).zip(&r.files).filter(|(_, f)| {
        let text = |e: String| {
            matches!(
                e.as_str(),
                "txt"
                    | "nfo"
                    | "htm"
                    | "html"
                    | "rtf"
                    | "doc"
                    | "docx"
                    | "pdf"
                    | "md"
                    | "url"
                    | "lnk"
                    | "png"
                    | "jpg"
            )
        };
        f.length <= LONGEST_PASSWORD_FILE
            && extension(&f.path).is_some_and(text)
            && names_password(name_of(f))
    });
    let (first, _) = found.next()?;
    Some((first, 1 + found.count() as u32))
}

#[cfg(test)]
mod tests;
