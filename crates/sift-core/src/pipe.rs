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

pub mod frame;

use crate::{
    mark::{InstallKey, Mark},
    record::Record,
};
use frame::{Bad, Frame, Message, Reader, TooLong, Writer};
use std::fmt;

/// The longest record on the pipe. One that is longer counts as over a cap (SPEC 13): refused whole.
pub const MAX_RECORD: usize = 16 << 20;
/// The tunnel config is a text file of a few lines.
pub const MAX_TUNNEL: usize = 64 << 10;
/// Long parts of the start message go in pieces of this size.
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
    }
}

closed! {
    /// What is counted.
    ///
    /// A counter of refusals by reason must be sent as a sum over many: sent one by one, next to its mark, it would tell
    /// the reason of each (SPEC 4.4).
    Counter {
        QueriesSent = 1,
        AnswersHeard = 2,
        PeersTried = 3,
        InfoDictsFetched = 4,
    }
}

// Nothing but the 32 keyed bytes.
const _: () = assert!(size_of::<Mark>() == 32);

/// From the crawler. A new case needs its number and cap below, and a line in the test that asks what a stranger could
/// put into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToKeeper {
    /// The start message was read whole. Comes first.
    Ready,
    /// A torrent the filter let through.
    Record(Record),
    /// One it did not.
    Refused(Mark),
    /// This many more.
    Count(Counter, u32),
    Event(Event),
    /// Everything has been sent. Comes last.
    Done,
}

impl ToKeeper {
    pub fn frame(&self) -> Result<Frame, TooLong> {
        let kind = match self {
            Self::Ready => 1,
            Self::Record(_) => 2,
            Self::Refused(_) => 3,
            Self::Count(..) => 4,
            Self::Event(_) => 5,
            Self::Done => 6,
        };
        Frame::new::<Self>(kind, |w| {
            match self {
                Self::Ready | Self::Done => {}
                Self::Record(r) => r.write(w)?,
                Self::Refused(m) => w.raw(m.bytes()),
                Self::Count(c, n) => {
                    w.u8(*c as u8);
                    w.u32(*n);
                }
                Self::Event(e) => w.u8(*e as u8),
            }
            Ok(())
        })
    }
}

impl Message for ToKeeper {
    fn cap(kind: u8) -> Option<usize> {
        Some(match kind {
            1 | 6 => 0,
            2 => MAX_RECORD,
            3 => 32,
            4 => 5,
            5 => 1,
            _ => return None,
        })
    }

    fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        Some(match kind {
            1 => Self::Ready,
            2 => Self::Record(Record::read(r)?),
            3 => Self::Refused(Mark::from_pipe(r.array()?)),
            4 => Self::Count(Counter::read(r.u8()?)?, r.u32()?),
            5 => Self::Event(Event::read(r.u8()?)?),
            6 => Self::Done,
            _ => return None,
        })
    }
}

/// Bytes that must not be seen: a private key, or lists that are nobody's business.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hidden(pub Vec<u8>);

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hidden")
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
            info_dict_bytes: 4 << 20,
        }
    }
}

/// The short part of the start message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Without it no refusal could be marked, so nothing may be fetched.
    pub install_key: Option<InstallKey>,
    /// The imported tunnel config, private key included. Without a way out no packet is sent (SPEC 6.4).
    pub tunnel: Option<Hidden>,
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
            w.bytes(&tunnel.0, MAX_TUNNEL)?;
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
            1 => Some(Hidden(r.bytes(MAX_TUNNEL)?.to_vec())),
            _ => return None,
        };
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
            budget,
        })
    }
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

closed! {
    /// The long parts of the start message. Their formats belong to the crates that make and read them.
    Part {
        /// The signed, compiled rule set.
        Rules = 0,
        /// The node cache.
        Nodes = 1,
        /// The filter over the hashes in the store.
        Stored = 2,
        /// The do-not-fetch set.
        Denied = 3,
    }
}

impl Part {
    /// The longest this part may be. Rule set: SPEC 13. The two sets: over a hundred million entries (SPEC 4.4).
    pub fn cap(self) -> usize {
        match self {
            Self::Rules => 4 << 20,
            Self::Nodes => 16 << 20,
            Self::Stored | Self::Denied => 1 << 30,
        }
    }
}

/// Everything the crawler gets. It cannot ask for more, and it reads no file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub settings: Settings,
    parts: [Hidden; Part::ALL.len()],
}

impl Start {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }

    pub fn part(&self, part: Part) -> &[u8] {
        &self.parts[part as usize].0
    }

    pub fn part_mut(&mut self, part: Part) -> &mut Vec<u8> {
        &mut self.parts[part as usize].0
    }

    /// The whole start message. Each frame is made only when it is asked for, so a long part is not held twice.
    pub fn frames(&self) -> Result<impl Iterator<Item = Frame> + '_, TooLong> {
        if Part::ALL.iter().any(|p| self.part(*p).len() > p.cap()) {
            return Err(TooLong);
        }
        let settings = Frame::new::<ToCrawler>(SETTINGS, |w| self.settings.write(w))?;
        let pieces = Part::ALL.iter().flat_map(|part| {
            self.part(*part).chunks(PIECE).map(|piece| {
                Frame::new::<ToCrawler>(PART, |w| {
                    w.u8(*part as u8);
                    w.raw(piece);
                    Ok(())
                })
                .expect("a piece fits")
            })
        });
        Ok(std::iter::once(settings)
            .chain(pieces)
            .chain(std::iter::once(empty(GO))))
    }
}

/// Asks the crawler to finish what it holds and to end.
pub fn stop() -> Frame {
    empty(STOP)
}

fn empty(kind: u8) -> Frame {
    Frame::new::<ToCrawler>(kind, |_| Ok(())).expect("an empty body fits")
}

// Not the numbers of the other direction, so that a pipe the wrong way round fails at once
const SETTINGS: u8 = 0x81;
const PART: u8 = 0x82;
const GO: u8 = 0x83;
const STOP: u8 = 0x84;

/// From the keeper.
#[derive(Debug, PartialEq, Eq)]
pub enum ToCrawler {
    Settings(Settings),
    Piece(Part, Hidden),
    /// The start message is whole.
    Go,
    Stop,
}

impl Message for ToCrawler {
    fn cap(kind: u8) -> Option<usize> {
        Some(match kind {
            // The fields around the tunnel config take less than 1 KiB
            SETTINGS => MAX_TUNNEL + 1024,
            PART => 1 + PIECE,
            GO | STOP => 0,
            _ => return None,
        })
    }

    fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        Some(match kind {
            SETTINGS => Self::Settings(Settings::read(r)?),
            PART => Self::Piece(Part::read(r.u8()?)?, Hidden(r.rest().to_vec())),
            GO => Self::Go,
            STOP => Self::Stop,
            _ => return None,
        })
    }
}

/// Puts the start message together again.
#[derive(Default)]
pub struct Gather {
    settings: Option<Settings>,
    start: Start,
}

/// What a message from the keeper came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Heard {
    /// The start message has more to come.
    More,
    Start(Start),
    Stop,
}

impl Gather {
    pub fn take(&mut self, message: ToCrawler) -> Result<Heard, Bad> {
        match message {
            ToCrawler::Stop => return Ok(Heard::Stop),
            ToCrawler::Settings(s) if self.settings.is_none() => self.settings = Some(s),
            ToCrawler::Piece(part, piece) if self.settings.is_some() => {
                let whole = self.start.part_mut(part);
                if whole.len() + piece.0.len() > part.cap() {
                    return Err(Bad::Long);
                }
                whole.extend_from_slice(&piece.0);
            }
            ToCrawler::Go => {
                let settings = self.settings.take().ok_or(Bad::Order)?;
                let mut start = std::mem::take(&mut self.start);
                start.parts.iter_mut().for_each(|p| p.0.shrink_to_fit());
                return Ok(Heard::Start(Start { settings, ..start }));
            }
            ToCrawler::Settings(_) | ToCrawler::Piece(..) => return Err(Bad::Order),
        }
        Ok(Heard::More)
    }
}

#[cfg(test)]
mod tests;
