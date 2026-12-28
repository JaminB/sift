//! What keeper and crawler say to each other (SPEC 3): the messages and their bytes. The processes, and reading and
//! writing, are in `sift-keeper` and `sift-crawler`.
//!
//! The crawler reads hostile bytes and may be taken over by them, so the keeper believes nothing here. What a torrent
//! that was refused leaves behind is a [`Mark`]; events and counters are numbers from closed lists. None of the three has
//! a place for a name, a path, a hash or any text:
//!
//! ```compile_fail,E0308
//! use sift_core::pipe::ToKeeper;
//! let _ = ToKeeper::Refused("a name");
//! ```
//!
//! ```compile_fail,E0308
//! use sift_core::pipe::ToKeeper;
//! let _ = ToKeeper::Refused(sift_wire::id::InfoHash([1; 20]));
//! ```
//!
//! ```compile_fail,E0308
//! use sift_core::pipe::ToKeeper;
//! let _ = ToKeeper::Event("a name");
//! ```
//!
//! That a torrent was met again is told with [`Again`], its hash and how often. What the crawler knows of the nodes that said
//! so has no place in it (SPEC 10.1).
//!
//! The keeper cannot open a connection, so it asks the crawler for the files of SPEC 6.2 that come by HTTPS. It names one of
//! a closed list and no address. What comes back is [`Unchecked`].

pub mod frame;

use crate::{
    mark::{InstallKey, Mark},
    nodes,
    record::{self, Record},
    shape::{self, Figures, Kinds, Snapshot},
};
use frame::{Bad, Frame, Message, Reader, TooLong, Writer};
use sift_wire::{
    dns::Name,
    egress::{Prefix4, Resolver, Understood, YES_LASTS},
    http::Day,
    id::InfoHash,
    krpc,
    socks::{Login, MAX_LOGIN, Proxy},
    wiped::Wiped,
};
use std::{fmt, net::SocketAddrV4, time::Duration};

/// The longest record on the pipe. One that is longer counts as over a cap (SPEC 13): refused whole.
pub const MAX_RECORD: usize = 16 << 20;
// Nothing that fits the size limit for info dicts as it is set at first can be too long. Under a higher one, up to the
// 16 MiB it may have, a torrent can be: one with much text that is no UTF-8, which grows when it is cleaned.
const _: () = assert!(record::longest(INFO_DICT_BYTES as usize) <= MAX_RECORD);
/// The size limit for info dicts, unless the config says otherwise (SPEC 8.4).
const INFO_DICT_BYTES: u64 = 4 << 20;
/// The tunnel config is a text file of a few lines.
pub const MAX_TUNNEL: usize = 64 << 10;
/// What `egress.forbid` may hold.
pub const MAX_FORBID: usize = 32;
/// What `bootstrap.nodes` may hold (SPEC 6.5).
pub const MAX_BOOTSTRAP: usize = 32;
/// The longest name of a host, written out.
const MAX_HOST: usize = 255;
/// What is long goes in pieces of this size.
const PIECE: usize = 1 << 20;

/// An enum without fields, its code on the pipe, and a list of all of it. It can hold nothing but which one it is.
macro_rules! closed {
    ($(#[$doc:meta])* $name:ident { $($(#[$d:meta])* $case:ident = $code:literal,)* }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        pub enum $name { $($(#[$d])* $case = $code,)* }

        impl $name {
            pub const ALL: &[$name] = &[$($name::$case,)*];

            fn read(code: u8) -> Option<Self> {
                Self::ALL.iter().copied().find(|c| *c as u8 == code)
            }
        }

        // One byte has no room for text or a pointer to one. A case with a field does not compile here.
        const _: () = assert!(size_of::<$name>() == 1);
    };
}

closed! {
    /// Something the crawler wants in the log.
    Event {
        /// Packets may leave.
        WayOutReady = 1,
        /// Nothing leaves until the way out is back.
        WayOutLost = 2,
        /// Linux: the kernel has no Landlock, so one of two locks on files is missing (SPEC 3).
        NoLandlock = 3,
        /// A node saw Sift at an address of `egress.forbid`. Nothing leaves any more in this run (SPEC 6.4).
        AddressForbidden = 4,
        // Why the way out through a proxy is lost
        /// There was no connection to it.
        ProxyUnreachable = 5,
        /// It did not answer, or its relay gave nothing back.
        ProxySilent = 6,
        /// It ended the connection that the relay hangs on.
        ProxyClosed = 7,
        /// It does not take the user name and password, or wants one and there is none.
        ProxyLogin = 8,
        /// It does not relay datagrams.
        ProxyNoDatagrams = 9,
        /// It wants datagrams sent to another address than its own.
        ProxyRelay = 10,
        /// It does not speak SOCKS5.
        ProxyNonsense = 11,
        /// It gave no relay for datagrams, and no reason that would last.
        ProxyRefused = 12,
    }
}

closed! {
    /// What is counted.
    ///
    /// A counter of refusals by reason must be sent as a sum over many: sent one by one, next to its mark, it would tell
    /// the reason of each (SPEC 4.4).
    ///
    /// None says how many info dicts were fetched. Less the number of records it would be the number of refusals, and whether
    /// Sift may show that is not decided.
    Counter {
        QueriesSent = 1,
        AnswersHeard = 2,
        PeersTried = 3,
        /// Hashes in answers, as often as they came: known or new, kept or refused.
        SamplesHeard = 4,
    }
}

impl Counter {
    /// More than a crawler can come to in an hour with the highest budgets (SPEC 8.4). What says more is not believed.
    pub const fn most_an_hour(self) -> u64 {
        const QUESTIONS: u64 = 400 * 3600;
        match self {
            Self::QueriesSent | Self::AnswersHeard => QUESTIONS,
            Self::PeersTried => 300 * 3600,
            Self::SamplesHeard => QUESTIONS * krpc::MAX_SAMPLES as u64,
        }
    }
}

closed! {
    /// A file the keeper can ask for. Where it is, the crawler knows (SPEC 6.2, row 8).
    Wanted {
        /// The rule set, with its signature behind it.
        Rules = 1,
    }
}

impl Wanted {
    /// The longest it may be (SPEC 13).
    pub const fn cap(self) -> usize {
        match self {
            // And a signature of Ed25519
            Self::Rules => MAX_RULES + 64,
        }
    }
}

closed! {
    /// How asking for a file ended. Nothing in it is of what a host said.
    Fetched {
        /// All of it came. That says nothing about who made it.
        Whole = 1,
        /// It is no newer than the day asked with.
        NotNewer = 2,
        /// None was chosen, so nothing was sent (SPEC 6.4).
        NoWayOut = 3,
        /// The way out was not there, or was lost meanwhile.
        Lost = 4,
        NoAddress = 5,
        Unreachable = 6,
        Slow = 7,
        Certificate = 8,
        Tls = 9,
        Nonsense = 10,
        TooLarge = 11,
        /// The host does not give it.
        Refused = 12,
        Cut = 13,
        /// It was sent on to a host that is not on the list.
        Elsewhere = 14,
        TooOften = 15,
    }
}

/// Bytes from a web server, or from whoever took the crawler over. They count for nothing until the signature on them was
/// checked, so they come out in one way only, and a scan in `workspace.rs` holds where that is called.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Unchecked(Vec<u8>);

impl Unchecked {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Puts the next piece behind it.
    pub fn push(&mut self, piece: &Self) {
        self.0.extend(&piece.0);
    }

    /// For the check of the signature, and nothing else.
    pub fn to_be_checked(self) -> Vec<u8> {
        self.0
    }

    /// The messages that hand it over: its pieces, and that it is whole.
    pub fn frames(&self) -> impl Iterator<Item = Frame> + '_ {
        let pieces = self.0.chunks(PIECE);
        let pieces = pieces.map(|p| ToKeeper::Piece(Self(p.to_vec())));
        let all = pieces.chain([ToKeeper::Fetched(Fetched::Whole)]);
        all.map(|message| message.frame().expect("a piece fits"))
    }
}

impl fmt::Debug for Unchecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// How a torrent was met before its info dict was here. Claims of strangers, and numbers only (SPEC 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Met {
    /// So many addresses had it among their samples.
    pub nodes: u16,
    /// So many peers one node named.
    pub peers: u16,
}

impl Met {
    /// The crawler tells no more nodes apart. The keeper takes no larger number, whatever it is sent.
    pub const MOST_NODES: u16 = 16;
}

/// Torrents that are stored and were samples again, each with how often (SPEC 7). The crawler's filter over the stored
/// hashes takes a few others for one of them, so the keeper drops what it does not know, without a word.
#[derive(Clone, PartialEq, Eq)]
pub struct Again(Vec<(InfoHash, u16)>);

impl Again {
    /// So many go into one message.
    pub const MOST: usize = 1024;
    const EACH: usize = 20 + 2;

    /// None if there are too many or none, or one was met no time.
    pub fn new(met: Vec<(InfoHash, u16)>) -> Option<Self> {
        let fine = (1..=Self::MOST).contains(&met.len()) && met.iter().all(|(_, n)| *n > 0);
        fine.then_some(Self(met))
    }

    pub fn iter(&self) -> impl Iterator<Item = (InfoHash, u16)> + '_ {
        self.0.iter().copied()
    }
}

impl fmt::Debug for Again {
    /// Without the hashes: one that is not stored may have been refused.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} met again", self.0.len())
    }
}

/// What goes over the pipe of the next `nodes.bin`: see [`nodes`].
#[derive(Clone, PartialEq, Eq)]
pub struct NodesPart(Vec<u8>);

impl NodesPart {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for NodesPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// The messages that hand a node cache over: its pieces, and that it is whole.
pub fn nodes_frames(cache: &[u8]) -> impl Iterator<Item = Frame> + '_ {
    let pieces = cache.chunks(PIECE);
    let pieces = pieces.map(|p| ToKeeper::Nodes(NodesPart(p.to_vec())));
    let all = pieces.chain([ToKeeper::NodesWhole]);
    all.map(|message| message.frame().expect("a piece fits"))
}

// Nothing but the 32 keyed bytes.
const _: () = assert!(size_of::<Mark>() == 32);

/// From the crawler. A new case needs its number and cap below, and a line in the test that asks what a stranger could
/// put into it.
// One is held at a time; what waits in the queue are frames
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToKeeper {
    /// The start message was read whole. Comes first.
    Ready,
    /// A torrent the filter let through, and how it was met.
    Record(Record, Met),
    /// One it did not.
    Refused(Mark),
    /// This many more.
    Count(Counter, u32),
    Event(Event),
    /// Everything has been sent. Comes last.
    Done,
    /// The system refused a part of the sandbox. Comes alone: there is no crawl.
    NoSandbox,
    /// Of the file that was asked for. More follows.
    Piece(Unchecked),
    /// What came of it. The file is the pieces before this.
    Fetched(Fetched),
    Again(Again),
    /// Of the next `nodes.bin`. More follows.
    Nodes(NodesPart),
    /// The pieces before this are all of it.
    NodesWhole,
    /// What there is to say of the coverage panel, once an hour (SPEC 8.5).
    Figures(Figures),
    /// Counts of nodes since the day began, or since the crawler did (SPEC 10.4).
    Shape(Snapshot),
    /// Once an hour from the first day of a run on, of all torrents that passed the filter in it.
    Kinds(Kinds),
}

impl ToKeeper {
    pub fn frame(&self) -> Result<Frame, TooLong> {
        let kind = match self {
            Self::Ready => 1,
            Self::Record(..) => 2,
            Self::Refused(_) => 3,
            Self::Count(..) => 4,
            Self::Event(_) => 5,
            Self::Done => 6,
            Self::NoSandbox => 7,
            Self::Piece(_) => 8,
            Self::Fetched(_) => 9,
            Self::Again(_) => 10,
            Self::Nodes(_) => 11,
            Self::NodesWhole => 12,
            Self::Figures(_) => 13,
            Self::Shape(_) => 14,
            Self::Kinds(_) => 15,
        };
        Frame::new::<Self>(kind, |w| {
            match self {
                Self::Ready | Self::Done | Self::NoSandbox | Self::NodesWhole => {}
                Self::Record(r, met) => {
                    r.write(w, MAX_RECORD)?;
                    w.raw(&met.nodes.to_le_bytes());
                    w.raw(&met.peers.to_le_bytes());
                }
                Self::Refused(m) => w.raw(m.bytes()),
                Self::Count(c, n) => {
                    w.u8(*c as u8);
                    w.u32(*n);
                }
                Self::Event(e) => w.u8(*e as u8),
                Self::Piece(p) if p.len() > PIECE => return Err(TooLong),
                Self::Piece(p) => w.raw(&p.0),
                Self::Fetched(f) => w.u8(*f as u8),
                Self::Again(again) => {
                    for (hash, times) in again.iter() {
                        w.raw(&hash.0);
                        w.raw(&times.to_le_bytes());
                    }
                }
                Self::Nodes(p) if p.0.len() > PIECE => return Err(TooLong),
                Self::Nodes(p) => w.raw(&p.0),
                Self::Figures(f) => f.write(w),
                Self::Shape(s) => {
                    w.reserve(4 + shape::BYTES);
                    w.u32(s.day);
                    w.raw(&s.bytes());
                }
                Self::Kinds(k) => w.raw(&k.all()),
            }
            Ok(())
        })
    }
}

impl Message for ToKeeper {
    fn cap(kind: u8) -> Option<usize> {
        Some(match kind {
            1 | 6 | 7 | 12 => 0,
            2 => MAX_RECORD + 4,
            3 => 32,
            4 => 5,
            5 | 9 => 1,
            8 | 11 => PIECE,
            10 => Again::MOST * Again::EACH,
            13 => Figures::BYTES,
            14 => 4 + shape::BYTES,
            15 => 3,
            _ => return None,
        })
    }

    fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        Some(match kind {
            1 => Self::Ready,
            2 => {
                let record = Record::read(r)?;
                let mut number = || r.array().map(u16::from_le_bytes);
                let (nodes, peers) = (number()?, number()?);
                Self::Record(record, Met { nodes, peers })
            }
            3 => Self::Refused(Mark::from_pipe(r.array()?)),
            4 => Self::Count(Counter::read(r.u8()?)?, r.u32()?),
            5 => Self::Event(Event::read(r.u8()?)?),
            6 => Self::Done,
            7 => Self::NoSandbox,
            8 => Self::Piece(Unchecked(r.rest().to_vec())),
            9 => Self::Fetched(Fetched::read(r.u8()?)?),
            10 => {
                let mut met = Vec::with_capacity(r.left() / Again::EACH);
                while r.left() > 0 {
                    met.push((InfoHash(r.array()?), u16::from_le_bytes(r.array()?)));
                }
                Self::Again(Again::new(met)?)
            }
            11 => Self::Nodes(NodesPart(r.rest().to_vec())),
            12 => Self::NodesWhole,
            13 => Self::Figures(Figures::read(r)?),
            14 => Self::Shape(Snapshot::of(r.u32()?, r.rest())?),
            15 => Self::Kinds(Kinds::read(r.array()?)?),
            _ => return None,
        })
    }
}

/// The budgets of SPEC 8.4. The config holds them to their hard maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl Default for Budget {
    fn default() -> Self {
        Self {
            queries: 200,
            connections: 128,
            metadata_bytes: 64 << 20,
            lookups: 8,
            info_dict_bytes: INFO_DICT_BYTES,
        }
    }
}

/// A proxy, and the user name and password for it.
#[derive(Debug, PartialEq, Eq)]
pub struct ProxyWay {
    pub at: Proxy,
    pub login: Option<Login>,
}

/// A node of the owner's bootstrap list (SPEC 6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bootstrap {
    At(SocketAddrV4),
    /// Looked up through the way out, and only when the list is needed.
    Named(Name, u16),
}

/// The short part of the start message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Without it no refusal could be marked, so nothing may be fetched.
    pub install_key: Option<InstallKey>,
    /// The imported tunnel config, private key included. Without a way out no packet is sent (SPEC 6.4).
    pub tunnel: Option<Wiped>,
    /// The way out is `direct`, and the owner knows what that shows. Never beside a tunnel or a proxy.
    pub direct: Option<Understood>,
    /// The way out is this proxy. Never beside another.
    pub proxy: Option<ProxyWay>,
    /// Who is asked for the address of a name in `direct` mode. A tunnel's config names its own.
    pub dns: Option<Resolver>,
    /// Where Sift must never be seen, at most [`MAX_FORBID`] of them.
    pub forbid: Vec<Prefix4>,
    /// Whom to ask when no node is known, at most [`MAX_BOOTSTRAP`] of them.
    pub bootstrap: Vec<Bootstrap>,
    pub budget: Budget,
}

impl Settings {
    fn write(&self, w: &mut Writer) -> Result<(), TooLong> {
        // First, so that a crawler from another version stops here: an update may replace the program under a running
        // keeper
        w.bytes(VERSION.as_bytes(), VERSION.len())?;
        w.u8(self.install_key.is_some().into());
        if let Some(key) = &self.install_key {
            w.raw(key.bytes());
        }
        w.u8(self.tunnel.is_some().into());
        if let Some(tunnel) = &self.tunnel {
            w.bytes(tunnel, MAX_TUNNEL)?;
        }
        // The words themselves, so that the crawler too opens nothing without them
        let words = self.direct.map_or("", |_| Understood::WORDS);
        w.bytes(words.as_bytes(), Understood::WORDS.len())?;
        w.u8(self.proxy.is_some().into());
        if let Some(ProxyWay { at, login }) = &self.proxy {
            let at = at.addr();
            w.raw(&at.ip().octets());
            w.raw(&at.port().to_be_bytes());
            w.bytes(login.as_ref().map_or(&[], Login::message), MAX_LOGIN)?;
        }
        w.u8(self.dns.is_some().into());
        if let Some(dns) = self.dns {
            w.raw(&dns.addr().ip().octets());
        }
        if self.forbid.len() > MAX_FORBID {
            return Err(TooLong);
        }
        w.u8(self.forbid.len() as u8);
        for prefix in &self.forbid {
            w.raw(&prefix.network().octets());
            w.u8(prefix.bits());
        }
        if self.bootstrap.len() > MAX_BOOTSTRAP {
            return Err(TooLong);
        }
        w.u8(self.bootstrap.len() as u8);
        for node in &self.bootstrap {
            // An empty name stands for an address
            let (name, ip, port) = match node {
                Bootstrap::At(at) => (String::new(), Some(at.ip()), at.port()),
                Bootstrap::Named(name, port) => (name.text(), None, *port),
            };
            w.bytes(name.as_bytes(), MAX_HOST)?;
            if let Some(ip) = ip {
                w.raw(&ip.octets());
            }
            w.raw(&port.to_be_bytes());
        }
        let b = &self.budget;
        w.u32(b.queries);
        w.u32(b.connections);
        w.u64(b.metadata_bytes);
        w.u32(b.lookups);
        w.u64(b.info_dict_bytes);
        Ok(())
    }

    fn read(r: &mut Reader) -> Option<Self> {
        if r.bytes(VERSION.len())? != VERSION.as_bytes() {
            return None;
        }
        let install_key = match r.u8()? {
            0 => None,
            1 => Some(InstallKey::new(r.array()?)),
            _ => return None,
        };
        let tunnel = match r.u8()? {
            0 => None,
            1 => Some(r.bytes(MAX_TUNNEL)?.to_vec().into()),
            _ => return None,
        };
        let direct = match r.bytes(Understood::WORDS.len())? {
            b"" => None,
            words => Some(Understood::read(str::from_utf8(words).ok()?)?),
        };
        let proxy = match r.u8()? {
            0 => None,
            1 => {
                let ip = r.array::<4>()?;
                let port = u16::from_be_bytes(r.array()?);
                let at = Proxy::new(SocketAddrV4::new(ip.into(), port))?;
                let login = match r.bytes(MAX_LOGIN)? {
                    b"" => None,
                    message => Some(Login::from_message(message)?),
                };
                Some(ProxyWay { at, login })
            }
            _ => return None,
        };
        // Two ways out would mean that one of them was not chosen
        let ways = [tunnel.is_some(), direct.is_some(), proxy.is_some()];
        if ways.iter().filter(|chosen| **chosen).count() > 1 {
            return None;
        }
        let dns = match r.u8()? {
            0 => None,
            1 => Some(Resolver::new(r.array::<4>()?.into())?),
            _ => return None,
        };
        let count = usize::from(r.u8()?);
        if count > MAX_FORBID {
            return None;
        }
        let prefix = |_| Prefix4::new(r.array::<4>()?.into(), r.u8()?);
        let forbid = (0..count).map(prefix).collect::<Option<_>>()?;
        let count = usize::from(r.u8()?);
        if count > MAX_BOOTSTRAP {
            return None;
        }
        let bootstrap = (0..count).map(|_| bootstrap(r)).collect::<Option<_>>()?;
        let budget = Budget {
            queries: r.u32()?,
            connections: r.u32()?,
            metadata_bytes: r.u64()?,
            lookups: r.u32()?,
            info_dict_bytes: r.u64()?,
        };
        Some(Self {
            install_key,
            tunnel,
            direct,
            proxy,
            dns,
            forbid,
            bootstrap,
            budget,
        })
    }
}

fn bootstrap(r: &mut Reader) -> Option<Bootstrap> {
    let name = r.text(MAX_HOST)?;
    let ip = if name.is_empty() {
        Some(r.array::<4>()?.into())
    } else {
        None
    };
    let port = u16::from_be_bytes(r.array()?);
    Some(match ip {
        Some(ip) => Bootstrap::At(SocketAddrV4::new(ip, port)),
        None => Bootstrap::Named(Name::new(name)?, port),
    })
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

closed! {
    /// The long parts of the start message. Their formats belong to the crates that make and read them.
    Part {
        /// The compiled rule set, whose signature the keeper checked (SPEC 4.9). Without its signature.
        Rules = 0,
        /// The node cache.
        Nodes = 1,
        /// The filter over the hashes in the store.
        Stored = 2,
        /// The do-not-fetch set.
        Denied = 3,
    }
}

/// The longest rule set, without its signature (SPEC 13).
const MAX_RULES: usize = 4 << 20;

impl Part {
    /// The longest this part may be. Rule set: SPEC 13. The node cache: what [`nodes`] can make. The stored-hash filter:
    /// over a hundred million entries. The do-not-fetch set: what `sift-store` can make (SPEC 4.4).
    pub fn cap(self) -> usize {
        match self {
            Self::Rules => MAX_RULES,
            Self::Nodes => nodes::LONGEST,
            Self::Stored => 1 << 30,
            Self::Denied => 64 << 20,
        }
    }
}

/// Everything the crawler gets. It cannot ask for more, and it reads no file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub settings: Settings,
    parts: [Option<Wiped>; Part::ALL.len()],
}

impl Start {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }

    /// None if it was not handed over, which is not the same as an empty one: without a rule set, or with a
    /// do-not-fetch set that is missing, nothing may be fetched (SPEC 4.9).
    pub fn part(&self, part: Part) -> Option<&[u8]> {
        self.parts[part as usize].as_deref()
    }

    /// For every part but the rule set, which has [`Self::set_rules`].
    pub fn set(&mut self, part: Part, bytes: Wiped) {
        assert_ne!(part, Part::Rules, "a rule set has a way of its own");
        self.parts[part as usize] = Some(bytes);
    }

    /// The crawler believes what is handed over here. So the keeper calls it in one place only, with a rule set whose
    /// signature was good, and a scan in `workspace.rs` holds that.
    pub fn set_rules(&mut self, bytes: Wiped) {
        self.parts[Part::Rules as usize] = Some(bytes);
    }

    /// The whole start message. Each frame is made only when it is asked for, so a long part is not held twice.
    pub fn frames(&self) -> Result<impl Iterator<Item = Frame> + '_, TooLong> {
        let there = |part: &Part| Some((*part, self.part(*part)?));
        let parts = || Part::ALL.iter().filter_map(there);
        if parts().any(|(part, bytes)| bytes.len() > part.cap()) {
            return Err(TooLong);
        }
        let settings = Frame::new::<ToCrawler>(SETTINGS, |w| self.settings.write(w))?;
        let parts = parts().flat_map(|(part, bytes)| {
            let head = made(PART, |w| {
                w.u8(part as u8);
                w.u32(bytes.len().try_into().expect("a cap fits"));
            });
            let pieces = bytes.chunks(PIECE);
            std::iter::once(head).chain(pieces.map(|piece| made(PIECES, |w| w.raw(piece))))
        });
        Ok(std::iter::once(settings)
            .chain(parts)
            .chain(std::iter::once(empty(GO))))
    }
}

/// Asks the crawler to finish what it holds and to end.
pub fn stop() -> Frame {
    empty(STOP)
}

/// Asks for a file: always, or only if it is newer than the beginning of a day.
pub fn fetch(what: Wanted, newer_than: Option<Day>) -> Frame {
    made(FETCH, |w| {
        w.u8(what as u8);
        w.u8(newer_than.is_some().into());
        if let Some(day) = newer_than {
            w.u32(day.number());
        }
    })
}

/// Says for how long from now on packets may leave in `direct` mode: [`YES_LASTS`] at most, and zero is a no (SPEC 6.4). A
/// yes is as old as the look it comes from, and only the keeper knows how much of it is used up.
pub fn may_leave(left: Duration) -> Frame {
    let left = left.min(YES_LASTS).as_millis() as u32;
    made(LEAVE, |w| w.u32(left))
}

fn empty(kind: u8) -> Frame {
    made(kind, |_| {})
}

/// For bodies that are known to fit.
fn made(kind: u8, body: impl FnOnce(&mut Writer)) -> Frame {
    let body = |w: &mut Writer| {
        body(w);
        Ok(())
    };
    Frame::new::<ToCrawler>(kind, body).expect("it fits")
}

// Not the numbers of the other direction, so that a pipe the wrong way round fails at once
const SETTINGS: u8 = 0x81;
const PART: u8 = 0x82;
const GO: u8 = 0x83;
const STOP: u8 = 0x84;
const PIECES: u8 = 0x85;
const LEAVE: u8 = 0x86;
const FETCH: u8 = 0x87;
/// One code for each: of two that are the same, the second message would be read as the first.
const CODES: [u8; 7] = [SETTINGS, PART, GO, STOP, PIECES, LEAVE, FETCH];
const _: () = {
    let mut at = 1;
    while at < CODES.len() {
        assert!(
            CODES[at - 1] < CODES[at],
            "two messages with one code, or out of order"
        );
        at += 1;
    }
};

/// From the keeper.
#[derive(Debug, PartialEq, Eq)]
pub enum ToCrawler {
    Settings(Settings),
    /// This part was handed over and is so long. Its pieces follow.
    Part(Part, u32),
    Piece(Wiped),
    /// The start message is whole.
    Go,
    Stop,
    /// See [`fetch`].
    Fetch(Wanted, Option<Day>),
    /// Whether packets may leave, in `direct` mode. Comes again and again, and a yes is good for a while only.
    MayLeave(Duration),
}

impl Message for ToCrawler {
    fn cap(kind: u8) -> Option<usize> {
        Some(match kind {
            // The other fields around the tunnel config take less than 1 KiB
            SETTINGS => MAX_TUNNEL + 1024 + MAX_BOOTSTRAP * (4 + MAX_HOST + 2),
            PART => 1 + 4,
            PIECES => PIECE,
            GO | STOP => 0,
            FETCH => 1 + 1 + 4,
            LEAVE => 4,
            _ => return None,
        })
    }

    fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        Some(match kind {
            SETTINGS => Self::Settings(Settings::read(r)?),
            PART => Self::Part(Part::read(r.u8()?)?, r.u32()?),
            PIECES => Self::Piece(r.rest().to_vec().into()),
            GO => Self::Go,
            STOP => Self::Stop,
            FETCH => {
                let what = Wanted::read(r.u8()?)?;
                let day = match r.u8()? {
                    0 => None,
                    1 => Some(Day::new(r.u32()?)?),
                    _ => return None,
                };
                Self::Fetch(what, day)
            }
            LEAVE => {
                let left = Duration::from_millis(r.u32()?.into());
                Self::MayLeave((left <= YES_LASTS).then_some(left)?)
            }
            _ => return None,
        })
    }
}

/// Puts the start message together again.
#[derive(Default)]
pub struct Gather {
    settings: Option<Settings>,
    start: Start,
    /// The part whose pieces come now, and how many bytes of it are still to come.
    coming: Option<(Part, usize)>,
    started: bool,
}

/// What a message from the keeper came to.
// There is one start in a run
#[allow(clippy::large_enum_variant)]
#[derive(Debug, PartialEq, Eq)]
pub enum Heard {
    /// The start message has more to come.
    More,
    Start(Start),
    Stop,
    Fetch(Wanted, Option<Day>),
    MayLeave(Duration),
}

impl Gather {
    pub fn take(&mut self, message: ToCrawler) -> Result<Heard, Bad> {
        match message {
            ToCrawler::Stop => return Ok(Heard::Stop),
            ToCrawler::MayLeave(left) => return Ok(Heard::MayLeave(left)),
            // Before, nothing is known of a way out
            ToCrawler::Fetch(what, day) if self.started => return Ok(Heard::Fetch(what, day)),
            ToCrawler::Settings(s) if self.settings.is_none() => self.settings = Some(s),
            ToCrawler::Part(part, len) if self.settings.is_some() && self.whole() => {
                let len = len as usize;
                if len > part.cap() {
                    return Err(Bad::Long);
                }
                if self.start.part(part).is_some() {
                    return Err(Bad::Order);
                }
                // All at once: growing step by step would leave copies and take up to three times as much
                self.start.parts[part as usize] = Some(Wiped::with_capacity(len));
                self.coming = Some((part, len));
            }
            ToCrawler::Piece(piece) => {
                let (part, left) = self.coming.as_mut().ok_or(Bad::Order)?;
                *left = left.checked_sub(piece.len()).ok_or(Bad::Long)?;
                if let Some(bytes) = &mut self.start.parts[*part as usize] {
                    bytes.push(&piece);
                }
            }
            ToCrawler::Go if self.whole() => {
                let settings = self.settings.take().ok_or(Bad::Order)?;
                let start = std::mem::take(&mut self.start);
                self.started = true;
                return Ok(Heard::Start(Start { settings, ..start }));
            }
            ToCrawler::Settings(_) | ToCrawler::Part(..) | ToCrawler::Go | ToCrawler::Fetch(..) => {
                return Err(Bad::Order);
            }
        }
        Ok(Heard::More)
    }

    /// Whether nothing is missing of the last part.
    fn whole(&self) -> bool {
        self.coming.is_none_or(|(_, left)| left == 0)
    }
}

#[cfg(test)]
mod tests;
