//! `sift.log` and `sift.log.1`: state changes, counters and errors by kind (SPEC 11).
//!
//! What can be written is an [`Event`], and no event has room for text, an address or a hash: that is the protection.
//! Every line also passes [`redact`], which knows only some of what must not be there.

use crate::{
    crawler::Fault,
    files::{self, Data, Error, Kept},
    index::Why,
    rules::{Refused, Source},
    sign::Sign,
};
use sift_core::pipe;
use sift_sys::{owner_only, sandbox};
use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const NAME: &str = "sift.log";
/// The size of each of the two files.
pub const MAX_BYTES: u64 = 1 << 20;

/// Everything the log can say. A test holds the fields to numbers and to enums of Sift's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Started,
    Stopped,
    /// No way out is chosen, so nothing is sent.
    NoWayOut,
    /// What Sift sees of the way out.
    Way(Sign),
    /// A VPN was seen before and is not seen now, so nothing is sent.
    VpnGone,
    /// The owner said to go on after that.
    WithoutVpn,
    /// The crawler has started, held by what this system has for that.
    Sandboxed,
    /// The system would not take the right to open connections from the keeper.
    NotOffline,
    /// The file could not be read and has another name now.
    SetAside(Kept),
    /// The file could not be read and stopped the crawler.
    Unreadable(Kept),
    /// The file holds a secret and others can open it.
    Loose(Kept),
    NotSaved(Kept, io::ErrorKind),
    /// After that.
    SavedAgain(Kept),
    /// The version of the rule set the crawler gets.
    RulesInUse(u64),
    RulesRefused(Source, Refused),
    /// None is left, so there is no crawler.
    NoRules,
    /// There was a key and no `deny.bin`.
    DenyMissing,
    /// The last write to `deny.bin` was cut off.
    DenyCutOff,
    /// Marks that had been saved are gone from `deny.bin`.
    DenyLost,
    /// Far more new marks came in a day than a filter should bring.
    DenyMany,
    /// The keeper's own marks go into a set that is full.
    DenyCrowded,
    /// More new marks came from the crawler than its budget can bring.
    DenyTooFast,
    /// The do-not-fetch set takes no more marks from the crawler for now.
    DenyFull,
    /// There was none, so an empty one was begun.
    StoreMade,
    /// It was one of an older Sift and was written anew.
    StoreUpgraded,
    /// Torrents, and numbers of sightings, that could not be read and are not in the new file.
    StoreLeftOut(u64, u64),
    /// The search index is made out of the store, for this reason.
    IndexMade(Why),
    /// It cannot be written or read, and stays behind the store.
    IndexNotSaved(io::ErrorKind),
    /// After that.
    IndexSavedAgain,
    /// It failed too often and is left alone until the next start.
    IndexOff,
    /// There is a folder in its place that Sift did not make.
    IndexNotOurs,
    /// So many torrents since the start have more words in their paths than the index takes.
    IndexCut(u64),
    /// Rows that lead from hashes to torrents were damaged, and were made anew from the torrents.
    StoreMended,
    /// What was found is held in memory meanwhile.
    StoreNotSaved(io::ErrorKind),
    /// After that.
    StoreSavedAgain,
    /// The crawler says so.
    Crawler(pipe::Event),
    /// The crawler said more than the log takes from it.
    CrawlerCutShort(u64),
    CrawlerEnded(Fault),
    /// This many events did not get into the log.
    Lost(u64),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Started => write!(f, "started, version {}", env!("CARGO_PKG_VERSION")),
            Event::Stopped => f.write_str("stopped"),
            Event::NoWayOut => f.write_str("no way out is chosen: nothing is sent"),
            Event::Way(sign) => sign.fmt(f),
            Event::VpnGone => f.write_str(
                "a VPN was seen before and is not seen now: nothing is sent until it is back. To send without it, run: sift go-on",
            ),
            Event::WithoutVpn => f.write_str("Sift goes on without the VPN that was seen before"),
            Event::SetAside(k) => write!(f, "{} could not be read and was set aside", k.name()),
            Event::Unreadable(k) => {
                write!(
                    f,
                    "{} could not be read: the crawler does not start",
                    k.name()
                )
            }
            Event::Loose(k) => write!(f, "{} can be opened by other accounts", k.name()),
            Event::NotSaved(k, kind) => write!(f, "{} could not be saved: {kind}", k.name()),
            Event::SavedAgain(k) => write!(f, "{} is saved again", k.name()),
            Event::RulesInUse(version) => write!(f, "rule set {version} is in use"),
            Event::RulesRefused(from, why) => write!(f, "{from}: {why}"),
            Event::NoRules => f.write_str("no rule set can be used: the crawler does not start"),
            Event::DenyMissing => f.write_str(
                "there was no deny.bin beside install.key: what was declined before may be fetched again",
            ),
            Event::DenyCutOff => f.write_str(
                "the last write to deny.bin was cut off: what it held may be fetched again",
            ),
            Event::DenyLost => f.write_str(
                "deny.bin has lost what was saved in it: some torrents may be fetched again",
            ),
            Event::DenyMany => f.write_str(
                "the crawler declined more than half of what it can have fetched in a day: the rules may be too broad, or the crawler is not what it was",
            ),
            Event::DenyCrowded => f.write_str(
                "deny.bin holds more than it was made for: more torrents will be passed over by mistake",
            ),
            Event::DenyTooFast => f.write_str(
                "the crawler declined more torrents than it can have fetched: not all are remembered",
            ),
            Event::DenyFull => {
                f.write_str("deny.bin is full: what is declined from now on may be fetched again")
            }
            Event::StoreLeftOut(torrents, numbers) => write!(
                f,
                "store.redb was damaged: {torrents} torrents could not be read and are gone; for {numbers} others it is not known any more when they were seen"
            ),
            Event::StoreMended => f.write_str(
                "store.redb was damaged: some torrents could not be found by their hash; that was put right",
            ),
            Event::StoreNotSaved(kind) => write!(f, "store.redb could not be saved: {kind}"),
            Event::StoreSavedAgain => f.write_str("store.redb is saved again"),
            Event::StoreMade => f.write_str("a new store.redb was begun"),
            Event::StoreUpgraded => f.write_str(
                "store.redb was brought into the form of this version; the old file stays until the next start",
            ),
            Event::IndexMade(why) => write!(
                f,
                "a new search index is made from store.redb: {why}. No torrent is lost, and until it is done a search does not find all"
            ),
            Event::IndexNotSaved(kind) => write!(
                f,
                "the search index could not be brought up to date: {kind}. A search does not find what is new"
            ),
            Event::IndexSavedAgain => f.write_str("the search index is up to date again"),
            Event::IndexOff => f.write_str(
                "the search index failed again and again: there is no search until the next start. The crawl goes on, and no torrent is lost",
            ),
            Event::IndexNotOurs => f.write_str(
                "Sift did not make the folder index/, or it is a link, so it was left as it is: there is no search. Move it away and start Sift again",
            ),
            Event::IndexCut(n) => write!(
                f,
                "{n} torrents have more words in their paths than the search index takes: not all of them are found"
            ),
            Event::Crawler(pipe::Event::WayOutReady) => f.write_str("the way out is ready"),
            Event::Crawler(pipe::Event::WayOutLost) => {
                f.write_str("the way out is lost: nothing is sent but to bring it back")
            }
            Event::Crawler(pipe::Event::AddressForbidden) => f.write_str(
                "a node saw Sift at an address that egress.forbid names: nothing is sent until Sift is started again",
            ),
            Event::Crawler(pipe::Event::ProxyUnreachable) => {
                f.write_str("there is no connection to the proxy")
            }
            Event::Crawler(pipe::Event::ProxySilent) => {
                f.write_str("the proxy does not answer, or nothing comes back through it")
            }
            Event::Crawler(pipe::Event::ProxyClosed) => f.write_str("the proxy hung up"),
            Event::Crawler(pipe::Event::ProxyLogin) => f.write_str(
                "the proxy does not take the user name and password, or wants one and egress.proxy_login names none",
            ),
            Event::Crawler(pipe::Event::ProxyNoDatagrams) => f.write_str(
                "the proxy does not relay UDP (UDP ASSOCIATE), without which Sift finds nothing: Tor's does not, nor do many others",
            ),
            Event::Crawler(pipe::Event::ProxyRefused) => f.write_str(
                "the proxy refused to relay UDP (UDP ASSOCIATE) this time: it may be busy or have trouble of its own, or not do it at all",
            ),
            Event::Crawler(pipe::Event::ProxyRelay) => f.write_str(
                "the proxy wants UDP sent to another address than its own, which Sift does not do",
            ),
            Event::Crawler(pipe::Event::ProxyNonsense) => {
                f.write_str("what answers at egress.proxy does not speak SOCKS5")
            }
            Event::Crawler(pipe::Event::NoLandlock) => {
                f.write_str("this kernel has no Landlock: one of two locks on files is missing")
            }
            Event::Sandboxed if sandbox::THERE => f.write_str("the crawler runs in its sandbox"),
            Event::Sandboxed => {
                f.write_str("the crawler runs, and the system does not hold it in a sandbox")
            }
            Event::NotOffline => f.write_str("the system did not take the network from the keeper"),
            Event::CrawlerCutShort(n) => write!(f, "{n} events of the crawler were left out"),
            Event::CrawlerEnded(fault) => fault.fmt(f),
            Event::Lost(n) => write!(f, "{n} lines were not written"),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(NAME, e.kind())
    }
}

pub struct Log {
    path: PathBuf,
    older: PathBuf,
    file: Option<File>,
    len: u64,
    /// The file may end in the middle of a line.
    torn: bool,
    lost: u64,
}

impl Log {
    /// Refuses a log that others can open: it would stay open to them.
    pub fn open(data: &Data) -> Result<Log, Error> {
        let mut log = Log {
            path: data.dir().join(NAME),
            older: data.dir().join("sift.log.1"),
            file: None,
            len: 0,
            torn: false,
            lost: 0,
        };
        log.start()?;
        Ok(log)
    }

    fn start(&mut self) -> Result<(), Error> {
        let open = || OpenOptions::new().read(true).append(true).open(&self.path);
        let mut file = match open() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                drop(owner_only::create(&self.path)?);
                open()?
            }
            other => other?,
        };
        files::owners_alone(owner_only::is(&file), NAME)?;
        self.len = file.metadata()?.len();
        self.torn = self.len > 0 && {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            last != *b"\n"
        };
        self.file = Some(file);
        Ok(())
    }

    /// Writes one line. A log that cannot be written stops nothing: what was lost is counted, and said once it works
    /// again.
    pub fn write(&mut self, event: Event, now: SystemTime) {
        if self.put(event, now).is_err() {
            // Opened afresh for the next line, which also looks at how this one ended
            self.file = None;
            self.lost += 1;
        }
    }

    fn put(&mut self, event: Event, now: SystemTime) -> Result<(), Error> {
        // Before the text is made: only the file says how its last line ended
        if self.file.is_none() {
            self.start()?;
        }
        let mut text = self.text(event, now);
        if self.len + text.len() as u64 > MAX_BYTES {
            self.rotate()?;
            text = self.text(event, now);
        }
        let file = self
            .file
            .as_mut()
            .ok_or(Error::Io(NAME, io::ErrorKind::NotFound))?;
        file.write_all(text.as_bytes())?;
        self.len += text.len() as u64;
        self.torn = false;
        self.lost = 0;
        Ok(())
    }

    fn text(&self, event: Event, now: SystemTime) -> String {
        let mut text = String::new();
        if self.torn {
            text.push('\n');
        }
        if self.lost > 0 {
            text += &line(Event::Lost(self.lost), now);
        }
        text + &line(event, now)
    }

    fn rotate(&mut self) -> Result<(), Error> {
        self.file = None;
        if files::rename(&self.path, &self.older, NAME).is_err() {
            // Another program holds one of the two, which Windows allows. Better to lose the old lines than to grow
            // without end or to fall silent.
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path)?;
        }
        self.start()
    }
}

fn line(event: Event, now: SystemTime) -> String {
    stamped(&event.to_string(), now)
}

/// The only way to a line, so nothing gets around the second guard.
fn stamped(text: &str, now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    format!("{} {}\n", utc(secs), redact(text))
}

/// Such as `2026-12-26T08:30:00Z`.
fn utc(secs: u64) -> String {
    let (day, s) = (secs / 86_400, secs % 86_400);
    // Days to a date, with years that begin in March so that a leap day comes last (Howard Hinnant's method). Every
    // time here is after 1970, so nothing is negative.
    let z = day + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    let (h, min, sec) = (s / 3_600, s / 60 % 60, s % 60);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{sec:02}Z")
}

/// The second guard (SPEC 11): takes out IPv4 addresses, then runs of 32 or more hex digits. Not caught: a
/// WireGuard key, which is base64, and an info-hash written in base32. It would rather take out too much: a number with
/// five parts goes as well.
pub fn redact(text: &str) -> String {
    let rest = replace_runs(
        text,
        |c| c.is_ascii_digit() || c == '.',
        |run| address(run).then_some("[address]"),
    );
    replace_runs(
        &rest,
        |c| c.is_ascii_hexdigit(),
        |run| (run.len() >= 32).then_some("[hidden]"),
    )
}

/// Four numbers of at most 255 side by side, anywhere in a run of digits and dots.
fn address(run: &str) -> bool {
    let parts: Vec<_> = run.split('.').collect();
    let part = |p: &&str| p.parse::<u8>().is_ok();
    parts.windows(4).any(|w| w.iter().all(part))
}

/// Hands every longest run of `of` to `with` and puts its answer in place of the run.
fn replace_runs(
    text: &str,
    of: impl Fn(char) -> bool,
    with: impl Fn(&str) -> Option<&'static str>,
) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(&of) {
        let (before, run) = rest.split_at(start);
        let (run, after) = run.split_at(run.find(|c| !of(c)).unwrap_or(run.len()));
        out += before;
        out += with(run).unwrap_or(run);
        rest = after;
    }
    out += rest;
    out
}

#[cfg(test)]
mod tests;
