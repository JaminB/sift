//! The one request Sift makes of a web server, inside TLS (SPEC 6.2, rows 8 and 9), and how the answer is read.
//!
//! The answer is hostile bytes: the host can be anybody's by now, and only a signature says that a file is good. It is read
//! as RFC 9112 writes it and no more kindly: what programs read in more than one way is refused. Nothing is kept but the
//! file and, from a redirect, where to. No case of [`Bad`] has room for what was read.

use crate::dns::Name;
use std::fmt::{self, Write};

/// All that may come around the file: heads, the interim ones too, and what stands behind the last chunk. A head with a
/// redirect from the host of Sift's releases had 5.7 KB (2026-12-27).
pub const MAX_HEAD: usize = 32 << 10;
/// The longest path with its query. The same redirect had one of 0.9 KB.
pub const MAX_TARGET: usize = 4096;
/// The line before a chunk: its length, and what else stands there, which is passed over.
const MAX_CHUNK_LINE: usize = 256;

/// A path with its query, as it stands in a request. It cannot break out of its line.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Target(String);

impl fmt::Debug for Target {
    /// Without the path: a stranger may have chosen it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Target")
    }
}

impl Target {
    /// Begins with `/` and holds only what RFC 3986 lets stand in a path and a query.
    pub fn new(text: &str) -> Option<Self> {
        let fine = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%".contains(&b);
        let ok = text.starts_with('/') && text.len() <= MAX_TARGET && text.bytes().all(fine);
        ok.then(|| Self(text.to_owned()))
    }

    pub fn text(&self) -> &str {
        &self.0
    }
}

/// A day, counted from 1970-01-01, in UTC.
///
/// Sift asks for a file "if it is newer than this day" and never repeats a mark or a time that the host gave: a host could
/// give each Sift a mark of its own and know it again, from another address too (SPEC 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(u32);

impl Day {
    /// The last one whose year has four digits.
    pub const LAST: Day = Day(2_932_896);

    pub fn new(number: u32) -> Option<Self> {
        (number <= Self::LAST.0).then_some(Self(number))
    }

    pub fn number(self) -> u32 {
        self.0
    }

    /// Its first second, as RFC 9110 (5.6.7) writes a time.
    fn text(self) -> String {
        const WEEK: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let leap = |year: u32| {
            year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400)
        };
        let (mut year, mut left) = (1970, self.0);
        while left >= 365 + u32::from(leap(year)) {
            left -= 365 + u32::from(leap(year));
            year += 1;
        }
        let days = |month: usize| match month {
            1 => 28 + u32::from(leap(year)),
            3 | 5 | 8 | 10 => 30,
            _ => 31,
        };
        let mut month = 0;
        while left >= days(month) {
            left -= days(month);
            month += 1;
        }
        let week = WEEK[self.0 as usize % 7];
        format!(
            "{week}, {:02} {} {year} 00:00:00 GMT",
            left + 1,
            MONTHS[month]
        )
    }
}

/// The whole request. It is the same from every Sift but for the day, and tells nothing of the program, its version or this
/// machine. The host may close when it has answered, so that no connection serves two requests.
pub fn get(host: &Name, port: u16, target: &Target, newer_than: Option<Day>) -> Vec<u8> {
    let mut out = format!("GET {} HTTP/1.1\r\nHost: {}", target.0, host.text());
    let write = |out: &mut String, args: fmt::Arguments| out.write_fmt(args).expect("a string");
    if port != HTTPS {
        write(&mut out, format_args!(":{port}"));
    }
    out.push_str("\r\nUser-Agent: client\r\nAccept-Encoding: identity\r\nConnection: close\r\n");
    if let Some(day) = newer_than {
        write(
            &mut out,
            format_args!("If-Modified-Since: {}\r\n", day.text()),
        );
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// The port of HTTPS.
pub const HTTPS: u16 = 443;

/// Where a redirect leads: another host, or none for a path on the same one. None if it is no `https` address, or one that
/// is written in a way that programs read differently.
pub fn location(text: &[u8]) -> Option<(Option<(Name, u16)>, Target)> {
    let text = str::from_utf8(text).ok()?;
    let text = text.split_once('#').map_or(text, |(before, _)| before);
    const SCHEME: &str = "https://";
    let Some(rest) = text
        .split_at_checked(SCHEME.len())
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(SCHEME))
        .map(|(_, rest)| rest)
    else {
        // `//host/` would be another host to a browser
        return (!text.starts_with("//")).then(|| Target::new(text).map(|t| (None, t)))?;
    };
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, target) = rest.split_at(at);
    let (name, port) = match host.split_once(':') {
        None => (host, HTTPS),
        Some((name, port)) => (name, digits(port.as_bytes(), 5)?.try_into().ok()?),
    };
    let target = match target.starts_with('/') {
        true => Target::new(target)?,
        false => Target::new(&format!("/{target}"))?,
    };
    Some((Some((Name::new(name)?, port)), target))
}

/// Digits and nothing else, `most` of them at most.
fn digits(text: &[u8], most: usize) -> Option<u64> {
    let fine = (1..=most).contains(&text.len()) && text.iter().all(u8::is_ascii_digit);
    fine.then(|| str::from_utf8(text).ok()?.parse().ok())?
}

/// Why an answer is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// It is no HTTP, or can be read in more than one way.
    Nonsense,
    /// More around the file than [`MAX_HEAD`].
    LongHead,
    /// The file is longer than it may be.
    TooLarge,
    /// The host has no such file or does not give it.
    Refused,
    /// It ended too early.
    Cut,
}

/// What came of the bytes so far.
#[derive(PartialEq, Eq)]
pub enum Step {
    More,
    /// The file is whole. What follows it is not looked at.
    Whole,
    /// It is not newer than the day that was asked with.
    NotNewer,
    /// It is elsewhere. See [`location`].
    Moved(Vec<u8>),
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::More => "More",
            Step::Whole => "Whole",
            Step::NotNewer => "NotNewer",
            Step::Moved(_) => "Moved",
        })
    }
}

/// What comes next.
#[derive(Clone, Copy)]
enum Part {
    Status,
    Fields,
    /// So many bytes of the file, or all until the host closes.
    Body(Option<u64>),
    ChunkLength,
    Chunk(u64),
    ChunkEnd,
    /// Behind the last chunk.
    Trailer,
    Over,
}

/// What a head says, as far as it is used.
#[derive(Default)]
struct Head {
    status: u16,
    /// HTTP/1.0, which knows no chunks.
    old: bool,
    length: Option<u64>,
    chunked: bool,
    location: Option<Vec<u8>>,
}

/// An answer that is being read. How it was cut into pieces on the way changes nothing.
pub struct Answer {
    /// How long the file may be.
    most: u64,
    /// Whether the request named a day.
    conditional: bool,
    part: Part,
    head: Head,
    line: Vec<u8>,
    /// Left of [`MAX_HEAD`].
    room: usize,
    /// Of the file, those in the chunk that is coming included.
    taken: u64,
}

impl Answer {
    pub fn new(most: u64, conditional: bool) -> Self {
        Self {
            most,
            conditional,
            part: Part::Status,
            head: Head::default(),
            line: Vec::new(),
            room: MAX_HEAD,
            taken: 0,
        }
    }

    /// Reads on, and puts what belongs to the file behind `file`. After anything but [`Step::More`] there is nothing to add.
    pub fn read(&mut self, mut bytes: &[u8], file: &mut Vec<u8>) -> Result<Step, Bad> {
        while !bytes.is_empty() {
            let left = match self.part {
                Part::Over => return Ok(Step::Whole),
                Part::Body(None) => {
                    self.more(bytes.len() as u64)?;
                    file.extend_from_slice(bytes);
                    return Ok(Step::More);
                }
                Part::Body(Some(left)) | Part::Chunk(left) => left,
                _ => match self.line(&mut bytes)? {
                    None => return Ok(Step::More),
                    Some(line) => match self.said(&line)? {
                        Step::More => continue,
                        done => return Ok(done),
                    },
                },
            };
            let here = usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len());
            file.extend_from_slice(&bytes[..here]);
            bytes = &bytes[here..];
            let left = left - here as u64;
            self.part = match (self.part, left) {
                (Part::Chunk(_), 0) => Part::ChunkEnd,
                (Part::Chunk(_), left) => Part::Chunk(left),
                (_, 0) => return Ok(self.over()),
                (_, left) => Part::Body(Some(left)),
            };
        }
        Ok(Step::More)
    }

    /// The host closed the connection, in the way TLS has for it. Fine only when nothing else says where the file ends.
    pub fn end(&self) -> Result<(), Bad> {
        match self.part {
            Part::Body(None) | Part::Over => Ok(()),
            _ => Err(Bad::Cut),
        }
    }

    fn over(&mut self) -> Step {
        self.part = Part::Over;
        Step::Whole
    }

    /// Counts what is coming of the file, before it is taken in.
    fn more(&mut self, bytes: u64) -> Result<(), Bad> {
        self.taken = self.taken.saturating_add(bytes);
        (self.taken <= self.most).then_some(()).ok_or(Bad::TooLarge)
    }

    /// The next line without its end, if it is whole.
    fn line(&mut self, bytes: &mut &[u8]) -> Result<Option<Vec<u8>>, Bad> {
        let end = bytes.iter().position(|b| *b == b'\n');
        let (here, rest) = bytes.split_at(end.map_or(bytes.len(), |at| at + 1));
        *bytes = rest;
        if matches!(self.part, Part::ChunkLength | Part::ChunkEnd) {
            if self.line.len() + here.len() > MAX_CHUNK_LINE {
                return Err(Bad::LongHead);
            }
        } else {
            self.room = self.room.checked_sub(here.len()).ok_or(Bad::LongHead)?;
        }
        self.line.extend_from_slice(here);
        if end.is_none() {
            return Ok(None);
        }
        let mut line = std::mem::take(&mut self.line);
        line.truncate(line.len() - 1);
        let fine = |b: &u8| *b == b'\t' || !b.is_ascii_control();
        match line.pop() {
            Some(b'\r') if line.iter().all(fine) => Ok(Some(line)),
            _ => Err(Bad::Nonsense),
        }
    }

    fn said(&mut self, line: &[u8]) -> Result<Step, Bad> {
        self.part = match self.part {
            Part::Status => {
                (self.head.old, self.head.status) = status(line).ok_or(Bad::Nonsense)?;
                Part::Fields
            }
            Part::Fields if line.is_empty() => return self.whole_head(),
            Part::Fields => {
                self.head.field(line).ok_or(Bad::Nonsense)?;
                Part::Fields
            }
            Part::ChunkLength => match chunk(line).ok_or(Bad::Nonsense)? {
                0 => Part::Trailer,
                length => {
                    self.more(length)?;
                    Part::Chunk(length)
                }
            },
            Part::ChunkEnd if line.is_empty() => Part::ChunkLength,
            Part::Trailer if line.is_empty() => return Ok(self.over()),
            Part::Trailer => {
                field(line).ok_or(Bad::Nonsense)?;
                Part::Trailer
            }
            _ => return Err(Bad::Nonsense),
        };
        Ok(Step::More)
    }

    fn whole_head(&mut self) -> Result<Step, Bad> {
        let head = std::mem::take(&mut self.head);
        self.part = match head.status {
            // One that only says that the answer is on its way
            100 | 102..=199 => Part::Status,
            200 => match (head.chunked, head.length) {
                // Which of them holds is what programs do not agree on
                (true, Some(_)) => return Err(Bad::Nonsense),
                (true, None) if head.old => return Err(Bad::Nonsense),
                (true, None) => Part::ChunkLength,
                (false, Some(0)) => return Ok(self.over()),
                (false, length) => {
                    self.more(length.unwrap_or(0))?;
                    Part::Body(length)
                }
            },
            301..=303 | 307 | 308 => {
                return head.location.map(Step::Moved).ok_or(Bad::Nonsense);
            }
            304 if self.conditional => return Ok(Step::NotNewer),
            // To what nobody asked for
            101 | 304 => return Err(Bad::Nonsense),
            _ => return Err(Bad::Refused),
        };
        Ok(Step::More)
    }
}

/// Whether it is HTTP/1.0, and the code.
fn status(line: &[u8]) -> Option<(bool, u16)> {
    let (old, rest) = match line.split_at_checked(9)? {
        (b"HTTP/1.0 ", rest) => (true, rest),
        (b"HTTP/1.1 ", rest) => (false, rest),
        _ => return None,
    };
    let (code, words) = rest.split_at_checked(3)?;
    let code = digits(code, 3)?.try_into().ok()?;
    (code >= 100 && (words.is_empty() || words[0] == b' ')).then_some((old, code))
}

fn field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = line.iter().position(|b| *b == b':')?;
    let (name, value) = (&line[..at], &line[at + 1..]);
    // A line that begins with a space, or has one before the colon, is where programs differ
    let fine = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    let value = value.trim_ascii();
    (!name.is_empty() && name.iter().all(fine)).then_some((name, value))
}

/// The length of a chunk. What may follow it behind `;` means nothing here.
fn chunk(line: &[u8]) -> Option<u64> {
    let end = line.iter().position(|b| !b.is_ascii_hexdigit());
    let (length, rest) = line.split_at(end.unwrap_or(line.len()));
    let fine = rest.is_empty() || rest.trim_ascii_start().starts_with(b";");
    let fine = fine && (1..=16).contains(&length.len());
    fine.then(|| u64::from_str_radix(str::from_utf8(length).ok()?, 16).ok())?
}

impl Head {
    /// Takes in one field. None if it is none, comes twice or asks for more than Sift can do.
    fn field(&mut self, line: &[u8]) -> Option<()> {
        let (name, value) = field(line)?;
        let once = if name.eq_ignore_ascii_case(b"content-length") {
            self.length.replace(digits(value, 18)?).is_none()
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            value.eq_ignore_ascii_case(b"chunked") && !std::mem::replace(&mut self.chunked, true)
        } else if name.eq_ignore_ascii_case(b"content-encoding") {
            // It was asked for as it is. Nothing here unpacks a stranger's bytes
            value.eq_ignore_ascii_case(b"identity")
        } else if name.eq_ignore_ascii_case(b"location") {
            self.location.replace(value.to_vec()).is_none()
        } else {
            true
        };
        once.then_some(())
    }
}

#[cfg(test)]
mod tests;
