//! `sift.toml` (SPEC 11), read into closed types.
//!
//! An unknown key is an error, and so is a value out of bounds: a budget typed wrong must not quietly become another
//! one. There is no key for either filter (SPEC 4.1).
//!
//! An error says the line, and the key when it is one of ours. It never repeats what the file holds: a private key pasted
//! on the wrong line would end up in a terminal or a bug report. The parser's own messages quote the line, so they are
//! not passed on.

use std::{
    fmt, fs,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddrV4},
    path::{Component, Path, PathBuf, Prefix},
};
use toml::de::{DeTable, DeValue};

/// Everything the file may hold. The parser refuses whatever is not in here.
const KEYS: [(&str, &[&str]); 6] = [
    (
        "egress",
        &[
            "mode",
            "wireguard",
            "interface",
            "proxy",
            "dns",
            "forbid",
            "i_understand",
        ],
    ),
    (
        "budget",
        &[
            "queries",
            "connections",
            "metadata_mb",
            "lookups",
            "info_dict_mb",
        ],
    ),
    ("rules", &["auto"]),
    ("api", &["port", "origins"]),
    ("store", &["dir", "max_gb"]),
    ("bootstrap", &["nodes"]),
];

/// The largest file that is read, and the longest list in it.
pub const MAX_BYTES: u64 = 64 << 10;
pub const MAX_LIST: usize = 32;

const UNDERSTOOD: &str = "my address is visible";

/// The public nodes a first run asks. Names, so they cost one DNS query each, through the egress (SPEC 6.5).
const BOOTSTRAP: [(&str, u16); 4] = [
    ("router.bittorrent.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("dht.libtorrent.org", 25401),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub egress: Egress,
    /// The owner's own addresses: a node that says it sees one of these stops all sending (SPEC 6.4).
    pub forbid: Vec<Prefix4>,
    pub budget: Budget,
    pub rules_auto: bool,
    pub api: Api,
    pub store: Store,
    pub bootstrap: Vec<Node>,
}

/// The way out. Each mode carries what it needs, so there is none with a part missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Egress {
    /// Nothing chosen: no packet is sent (SPEC 6.4).
    Unset,
    WireGuard {
        /// The imported tunnel config, which holds a private key. It is not opened here.
        config: PathBuf,
    },
    Interface {
        name: String,
        /// Always there when a name must be looked up.
        dns: Option<Ipv4Addr>,
    },
    Socks5 {
        proxy: SocketAddrV4,
    },
    Direct {
        /// As for `Interface`.
        dns: Option<Ipv4Addr>,
    },
}

/// The budgets of SPEC 8.4, none over its hard maximum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    /// UDP queries a second, once risen.
    pub queries: u32,
    pub connections: u32,
    pub metadata_bytes: u64,
    /// Queries for one hash beyond the node that named it.
    pub lookups: u32,
    /// Never over `metadata_bytes`.
    pub info_dict_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Api {
    pub port: u16,
    /// Exactly as a browser writes them in `Origin`.
    pub origins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// Where the store and the index go; the data directory when not set.
    pub dir: Option<PathBuf>,
    pub max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Address(SocketAddrV4),
    Name { host: String, port: u16 },
}

/// An address or a prefix. Its text form is the owner's home address, so it is never printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Prefix4 {
    network: u32,
    mask: u32,
}

impl Prefix4 {
    fn parse(s: &str) -> Option<Prefix4> {
        let (address, bits) = match s.split_once('/') {
            Some((a, b)) => (a, whole(b).filter(|b| *b <= 32)?),
            None => (s, 32),
        };
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
        let network = u32::from(address.parse::<Ipv4Addr>().ok()?) & mask;
        Some(Prefix4 { network, mask })
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask == self.network
    }
}

impl fmt::Debug for Prefix4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Prefix4")
    }
}

impl Default for Config {
    fn default() -> Config {
        parse("").expect("an empty file is a config")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Error {
    /// Counted from 1.
    pub line: Option<usize>,
    pub why: Why,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Why {
    /// The file is there and cannot be read.
    Unreadable(io::ErrorKind),
    TooLarge,
    NotText,
    NotToml {
        /// The line has a backslash, which is most often a Windows path in double quotes.
        backslash: bool,
    },
    UnknownSection,
    UnknownKey {
        section: &'static str,
    },
    NotASection {
        section: &'static str,
    },
    Wrong {
        section: &'static str,
        key: &'static str,
        want: &'static str,
    },
    Missing {
        key: &'static str,
        when: &'static str,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sift.toml")?;
        if let Some(line) = self.line {
            write!(f, ", line {line}")?;
        }
        f.write_str(": ")?;
        match &self.why {
            Why::Unreadable(kind) => write!(f, "cannot be read ({kind})"),
            Why::TooLarge => write!(f, "larger than {} KiB", MAX_BYTES >> 10),
            Why::NotText => f.write_str("not UTF-8 text"),
            Why::NotToml { backslash: false } => f.write_str("not valid TOML"),
            Why::NotToml { backslash: true } => {
                f.write_str("not valid TOML. A path with backslashes goes in 'single quotes'")
            }
            Why::UnknownSection => f.write_str("unknown section"),
            Why::UnknownKey { section } => write!(f, "unknown key in [{section}]"),
            Why::NotASection { section } => write!(f, "{section} must be a section, [{section}]"),
            Why::Wrong { section, key, want } => write!(f, "{section}.{key} must be {want}"),
            Why::Missing { key, when } => write!(f, "{key} is needed {when}"),
        }
    }
}

impl std::error::Error for Error {}

fn error(why: Why) -> Error {
    Error { line: None, why }
}

/// The config at `path`, or the defaults when there is none. The file is the owner's: it is never written, moved or set
/// aside.
pub fn load(path: &Path) -> Result<Config, Error> {
    let unreadable = |e: io::Error| error(Why::Unreadable(e.kind()));
    let mut bytes = Vec::new();
    match fs::File::open(path) {
        Ok(f) => f
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(unreadable)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(unreadable(e)),
    };
    if bytes.len() as u64 > MAX_BYTES {
        return Err(error(Why::TooLarge));
    }
    parse(str::from_utf8(&bytes).map_err(|_| error(Why::NotText))?)
}

pub fn parse(text: &str) -> Result<Config, Error> {
    // Windows editors put a mark in front
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let root = DeTable::parse(text).map_err(|e| {
        let at = e.span().map(|s| s.start);
        Error {
            line: at.map(|at| line(text, at)),
            why: Why::NotToml {
                backslash: at.is_some_and(|at| {
                    text.lines()
                        .nth(line(text, at) - 1)
                        .is_some_and(|l| l.contains('\\'))
                }),
            },
        }
    })?;
    let file = File {
        text,
        root: root.get_ref(),
    };
    file.only_known_keys()?;

    let mb = |n: u32| u64::from(n) << 20;
    let bootstrap = match file.list(
        "bootstrap",
        "nodes",
        "a list of at most 32 \"address:port\" or \"name:port\"",
        node,
    )? {
        Some(nodes) => nodes,
        None => BOOTSTRAP
            .map(|(host, port)| Node::Name {
                host: host.into(),
                port,
            })
            .into(),
    };
    let rules_auto = file
        .value("rules", "auto", "true or false", |v| v.as_bool())?
        .unwrap_or(true);
    let names = rules_auto || bootstrap.iter().any(|n| matches!(n, Node::Name { .. }));
    let budget = Budget {
        queries: file
            .number("budget", "queries", "a number from 1 to 400", 1, 400)?
            .unwrap_or(200),
        connections: file
            .number("budget", "connections", "a number from 1 to 512", 1, 512)?
            .unwrap_or(128),
        metadata_bytes: mb(file
            .number("budget", "metadata_mb", "a number from 1 to 256", 1, 256)?
            .unwrap_or(64)),
        lookups: file
            .number("budget", "lookups", "a number from 0 to 16", 0, 16)?
            .unwrap_or(8),
        info_dict_bytes: mb(file
            .number("budget", "info_dict_mb", "a number from 1 to 16", 1, 16)?
            .unwrap_or(4)),
    };
    // Such a dict could never be fetched
    if budget.info_dict_bytes > budget.metadata_bytes {
        return Err(file.wrong(
            "budget",
            "metadata_mb",
            "at least info_dict_mb (4 when not set)",
        ));
    }
    Ok(Config {
        egress: file.egress(names)?,
        forbid: file
            .list("egress", "forbid", "a list of at most 32 IPv4 addresses or prefixes, such as \"192.0.2.0/24\"", Prefix4::parse)?
            .unwrap_or_default(),
        budget,
        rules_auto,
        api: Api {
            port: file.number("api", "port", "a number from 1024 to 65535", 1024, 65535)?.unwrap_or(6785) as u16,
            origins: file
                .list("api", "origins", "a list of at most 32 origins as a browser sends them, such as \"https://example.org\"", origin)?
                .unwrap_or_default(),
        },
        store: Store {
            dir: file.text("store", "dir", PATH, local_path)?,
            max_bytes: u64::from(file.number("store", "max_gb", "a number from 1 to 100000", 1, 100_000)?.unwrap_or(20)) << 30,
        },
        bootstrap,
    })
}

const PATH: &str = "the full path of a place on this machine";

struct File<'a> {
    text: &'a str,
    root: &'a DeTable<'a>,
}

impl File<'_> {
    fn only_known_keys(&self) -> Result<(), Error> {
        for (name, value) in self.root {
            let at = |why| Error {
                line: Some(line(self.text, name.span().start)),
                why,
            };
            let known = KEYS.iter().find(|(s, _)| *s == name.get_ref());
            let &(section, keys) = known.ok_or_else(|| at(Why::UnknownSection))?;
            let table = value.get_ref().as_table();
            for key in table
                .ok_or_else(|| at(Why::NotASection { section }))?
                .keys()
            {
                if !keys.contains(&&**key.get_ref()) {
                    return Err(Error {
                        line: Some(line(self.text, key.span().start)),
                        why: Why::UnknownKey { section },
                    });
                }
            }
        }
        Ok(())
    }

    fn find(&self, section: &str, key: &str) -> Option<(&DeValue<'_>, usize)> {
        debug_assert!(KEYS.iter().any(|(s, k)| *s == section && k.contains(&key)));
        let value = self.root.get(section)?.get_ref().as_table()?.get(key)?;
        Some((value.get_ref(), line(self.text, value.span().start)))
    }

    fn wrong(&self, section: &'static str, key: &'static str, want: &'static str) -> Error {
        Error {
            line: self.find(section, key).map(|(_, line)| line),
            why: Why::Wrong { section, key, want },
        }
    }

    /// The value, `None` when the key is not there, an error when `read` does not take it.
    fn value<T>(
        &self,
        section: &'static str,
        key: &'static str,
        want: &'static str,
        read: impl FnOnce(&DeValue<'_>) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        let Some((value, _)) = self.find(section, key) else {
            return Ok(None);
        };
        let read = read(value).ok_or_else(|| self.wrong(section, key, want))?;
        Ok(Some(read))
    }

    fn number(
        &self,
        section: &'static str,
        key: &'static str,
        want: &'static str,
        min: u32,
        max: u32,
    ) -> Result<Option<u32>, Error> {
        self.value(section, key, want, |v| {
            let n = v.as_integer()?;
            let n = u32::from_str_radix(n.as_str(), n.radix()).ok()?;
            (min..=max).contains(&n).then_some(n)
        })
    }

    fn text<T>(
        &self,
        section: &'static str,
        key: &'static str,
        want: &'static str,
        read: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        self.value(section, key, want, |v| read(v.as_str()?))
    }

    fn list<T>(
        &self,
        section: &'static str,
        key: &'static str,
        want: &'static str,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<Vec<T>>, Error> {
        self.value(section, key, want, |v| {
            let all = v.as_array()?;
            if all.len() > MAX_LIST {
                return None;
            }
            all.iter().map(|v| read(v.get_ref().as_str()?)).collect()
        })
    }

    /// Reads every key, also those of a mode that is not chosen: a value kept for later is checked now and not used.
    /// `names` says whether something will have to be looked up.
    fn egress(&self, names: bool) -> Result<Egress, Error> {
        let mode = self.text(
            "egress",
            "mode",
            "\"wireguard\", \"interface\", \"socks5\" or \"direct\"",
            |s| {
                ["wireguard", "interface", "socks5", "direct"]
                    .into_iter()
                    .find(|m| *m == s)
            },
        )?;
        let config = self.text("egress", "wireguard", PATH, local_path)?;
        let name = self.text(
            "egress",
            "interface",
            "the name of a network interface",
            |s| {
                let fine = (1..=255).contains(&s.len()) && !s.contains(char::is_control);
                fine.then(|| s.to_owned())
            },
        )?;
        let proxy = self.text(
            "egress",
            "proxy",
            "an IPv4 address and a port, such as \"192.0.2.1:1080\", without a user name",
            |s| s.parse().ok().filter(target),
        )?;
        let dns = self.text(
            "egress",
            "dns",
            "the IPv4 address of a resolver that is not on this machine",
            // One on this machine asks onward by its own way, not by the egress
            |s| s.parse().ok().filter(|a| usable(*a) && !a.is_loopback()),
        )?;
        let understood = self.text("egress", "i_understand", "\"my address is visible\"", |s| {
            (s == UNDERSTOOD).then_some(())
        })?;

        let missing = |key, when| error(Why::Missing { key, when });
        let need_dns = || {
            if names && dns.is_none() {
                return Err(missing(
                    "egress.dns",
                    "to look up names: rules.auto is on, or bootstrap.nodes holds a name",
                ));
            }
            Ok(dns)
        };
        Ok(match mode {
            None => Egress::Unset,
            Some("wireguard") => Egress::WireGuard {
                config: config.ok_or_else(|| missing("egress.wireguard", "in this mode"))?,
            },
            Some("interface") => Egress::Interface {
                name: name.ok_or_else(|| missing("egress.interface", "in this mode"))?,
                dns: need_dns()?,
            },
            Some("socks5") => Egress::Socks5 {
                proxy: proxy.ok_or_else(|| missing("egress.proxy", "in this mode"))?,
            },
            Some(_) => {
                understood.ok_or_else(|| {
                    missing(
                        "egress.i_understand = \"my address is visible\"",
                        "in this mode",
                    )
                })?;
                Egress::Direct { dns: need_dns()? }
            }
        })
    }
}

fn line(text: &str, at: usize) -> usize {
    let before = &text.as_bytes()[..at.min(text.len())];
    1 + before.iter().filter(|b| **b == b'\n').count()
}

/// Digits only: `parse` alone would take a `+`.
fn whole(s: &str) -> Option<u32> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())?
}

fn port(s: &str) -> Option<u16> {
    whole(s)?.try_into().ok().filter(|p| *p != 0)
}

/// An address something can be sent to. Private ones are fine: the owner wrote it, not a stranger.
fn usable(a: Ipv4Addr) -> bool {
    a.octets()[0] != 0 && a.octets()[0] < 224
}

fn target(a: &SocketAddrV4) -> bool {
    usable(*a.ip()) && a.port() != 0
}

/// Not a share: opening one makes Windows send packets that no egress covers.
fn local_path(s: &str) -> Option<PathBuf> {
    let path = PathBuf::from(s);
    let share = matches!(path.components().next(), Some(Component::Prefix(p))
        if !matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    (path.is_absolute() && !share && !s.contains(char::is_control)).then_some(path)
}

/// A host name in small letters, whose last part is not a number: `192.0.2.256` is a mistake, not a name.
fn host(s: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = s.rsplit('.').next().unwrap_or(s);
    s.len() <= 253 && s.split('.').all(label) && !last.bytes().all(|b| b.is_ascii_digit())
}

fn node(s: &str) -> Option<Node> {
    if let Ok(a) = s.parse::<SocketAddrV4>() {
        return target(&a).then_some(Node::Address(a));
    }
    let (name, number) = s.rsplit_once(':')?;
    let name = name.to_ascii_lowercase();
    // A name without a dot means something on this network, not a public node
    (host(&name) && name.contains('.')).then_some(Node::Name {
        host: name,
        port: port(number)?,
    })
}

/// Only what a browser would really send, since the header is compared letter by letter: small letters, no path, no `*`,
/// and no port that is the scheme's own.
fn origin(s: &str) -> Option<String> {
    let (rest, own) = match s.strip_prefix("https://") {
        Some(rest) => (rest, 443),
        None => (s.strip_prefix("http://")?, 80),
    };
    let name = match rest.split_once(':') {
        Some((name, number)) => {
            let n = port(number)?;
            (n != own && n.to_string() == number).then_some(name)?
        }
        None => rest,
    };
    (host(name) || name.parse::<Ipv4Addr>().is_ok()).then(|| s.to_owned())
}

#[cfg(test)]
mod tests;
