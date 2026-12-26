//! Fetching one info dict from one peer: the handshake, the extended handshake (BEP 10) and `ut_metadata` (BEP 9).
//!
//! [`Fetch`] is given the bytes that arrived and says what to do next. It can say three things to a peer and no more:
//! the two handshakes, sent together, and requests for pieces of the info dict (SPEC 6.2). Whatever else the peer sends
//! is passed over unread and unanswered (6.3).
//!
//! What a peer says is a claim until the hash matched. Memory follows the bytes that came, never a number in them.

use crate::{
    bencode::{self, Limits},
    id::InfoHash,
    wiped::Wiped,
};
use say::Say;
pub use say::ToSend;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::{collections::BTreeMap, fmt};

/// A piece of an info dict. Only the last one may be shorter (BEP 9).
pub const PIECE: usize = 16_384;
/// The largest info dict that can be asked for, whatever the settings say (SPEC 13).
pub const MAX_DICT: u32 = 16 << 20;
/// Bytes one peer may send that Sift has no use for: other messages, repeated pieces. A `bitfield` of eight million
/// pieces fits.
pub const MAX_UNUSED: u32 = 1 << 20;

/// Requests a peer has at most before it at once. A reject ends the connection, and asking for everything at once earns
/// one from Transmission for any dict over 1 MiB. Read in the sources of both on 2026-12-26, for the 256 pieces of a
/// 4 MiB dict and the 15 s a fetch may take (SPEC 13):
///
/// * Transmission (main, `peer-msgs.cc`, `peer-mgr.cc`) holds 64 requests and rejects the next. It answers all it
///   holds every 0.5 s. That is 256 / 32 = 8 rounds: 4 s, or 8 s when round trip and transfer take longer than 0.5 s
///   and every other round is missed. A window of 10 would need 26 rounds, 13 to 26 s.
/// * libtorrent (RC_2_0, `ut_metadata.cpp`) answers at once while less than 160 KiB wait to be sent, which is ten
///   pieces, and queues the rest for a tick every second that adds up to ten. A request is queued only when ten
///   answers are on their way, so ten pieces a round trip is the least: 26 round trips, 7.8 s at 0.3 s each. At the
///   end at most 22 may still be queued: three ticks, 3 s.
///
/// Both leave room for connecting, given a peer that can send half a megabyte a second. A dict of 16 MiB, which the
/// settings allow, takes Transmission 32 rounds, 16 s or more: too slow.
const WINDOW: u32 = 32;

const PROTOCOL: &[u8; 20] = b"\x13BitTorrent protocol";
/// Protocol, reserved bits, info-hash, peer id.
const HANDSHAKE: usize = 68;
/// The bit in the sixth reserved byte that says BEP 10 is spoken.
const EXTENSIONS: u8 = 0x10;
/// The message that holds all of BEP 10. Its next byte is 0 for the extended handshake.
const EXTENDED: u8 = 20;
/// What Sift asks peers to call `ut_metadata` when they write to it.
const OWN_ID: u8 = 1;

/// The peer's extended handshake. Common programs send a few hundred bytes.
const HELLO: Limits = Limits {
    bytes: 16_384,
    depth: 8,
    items: 1024,
};
/// The dictionary in front of a piece.
const HEAD: Limits = Limits {
    bytes: 1024,
    depth: 8,
    items: 64,
};

/// Twenty bytes from the operating system's generator, new for every connection. Nothing in them may say which program
/// this is (SPEC 6.6).
#[derive(Clone, Copy)]
pub struct PeerId(pub [u8; 20]);

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerId")
    }
}

/// What the peer owes us. The caller keeps the clock: the handshake limit of SPEC 13 covers the first two together, the
/// stall limit the third.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Handshake,
    ExtendedHandshake,
    Pieces,
    /// Done or failed. Close the connection.
    Over,
}

/// What came of the bytes just read.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing that brings the dict nearer, however much was sent. Leave the stall timer running.
    Wait,
    /// A handshake or a whole new piece arrived.
    Progress,
    /// Progress, and these bytes are to be sent: the next requests, as many as the window has room for.
    Ask(ToSend),
    /// The dict, matching its hash.
    Done(Verified),
}

/// An info dict whose hash is the one asked for. Only a [`Fetch`] makes one, so having it means the hash was checked. It
/// is still a stranger's text, unparsed and unfiltered. Its memory is wiped when it is dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    bytes: Wiped,
    matched: HashKind,
}

impl Verified {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn matched(&self) -> HashKind {
        self.matched
    }
}

/// Which hash of the dict was the one asked for. The DHT does not say which kind a hash is, so both are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    /// SHA-1.
    V1,
    /// The first 20 bytes of SHA-256 (BEP 52).
    V2,
}

/// Why a peer was given up. All of them end the connection. None says anything about the torrent: another peer may
/// have it, and any peer can lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    NotBitTorrent,
    /// It answered for another torrent.
    OtherHash,
    /// It does not speak BEP 10.
    NoExtensions,
    /// It speaks BEP 10 and does not offer the info dict, or gives no size for it.
    NoMetadata,
    /// The size is zero or negative.
    BadSize,
    /// The size it claims is over the limit. A claim: the hash must not be barred for it.
    TooLarge,
    /// An extended message that is no bencode, or lacks what it must hold.
    Malformed,
    /// An extended message for us that is longer than one can be.
    TooLong,
    /// Over [`MAX_UNUSED`].
    TooMuch,
    Rejected,
    /// A piece that does not exist, or of another length than it must have.
    WrongPiece,
    /// All of it arrived and it is something else.
    WrongHash,
    /// Asked to go on after the end.
    Over,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Fault::NotBitTorrent => "not a BitTorrent handshake",
            Fault::OtherHash => "a handshake for another torrent",
            Fault::NoExtensions => "no extension messages",
            Fault::NoMetadata => "no info dict on offer",
            Fault::BadSize => "an info dict of no size",
            Fault::TooLarge => "an info dict over the limit",
            Fault::Malformed => "a malformed extension message",
            Fault::TooLong => "an extension message over the limit",
            Fault::TooMuch => "too much that was not asked for",
            Fault::Rejected => "the request was rejected",
            Fault::WrongPiece => "a piece that cannot be",
            Fault::WrongHash => "the hash does not match",
            Fault::Over => "already over",
        })
    }
}

impl std::error::Error for Fault {}

/// One connection to one peer, for one info dict.
pub struct Fetch {
    want: InfoHash,
    max: u32,
    phase: Phase,
    /// The start of a message, until it is whole or known to be of no use.
    unread: Wiped,
    /// What is left of a message being passed over.
    pass: u32,
    /// What is left of [`MAX_UNUSED`].
    spare: u32,
    /// The peer's claim, checked against `max`. 0 until it made one.
    size: u32,
    /// What the peer calls `ut_metadata`.
    theirs: u8,
    /// Every piece before this one was asked for, or came unasked.
    asked: u32,
    pieces: BTreeMap<u32, Wiped>,
}

/// What to do about the message at hand.
enum Next {
    /// Read until there are this many bytes of it.
    Need(usize),
    Whole,
    /// Of no use, and this long in all.
    Pass(u64),
}

impl Fetch {
    /// A fetch, and the bytes to send as soon as the connection stands: both handshakes in one flight, which saves a
    /// round trip (SPEC 8.1). `max` is the largest info dict wanted.
    pub fn new(want: InfoHash, own: &PeerId, max: u32) -> (Fetch, ToSend) {
        let hello = Say::Handshakes(&want, own).encode();
        let fetch = Fetch {
            want,
            max: max.min(MAX_DICT),
            phase: Phase::Handshake,
            unread: Wiped::default(),
            pass: 0,
            spare: MAX_UNUSED,
            size: 0,
            theirs: 0,
            asked: 0,
            pieces: BTreeMap::new(),
        };
        (fetch, hello)
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The size the peer claims, once it did and it is within the limit.
    pub fn size(&self) -> Option<u32> {
        (self.size > 0).then_some(self.size)
    }

    /// Bytes of memory the peer's data takes up now, for the budget all fetches share (SPEC 8.4). While the last piece
    /// is put in place it is up to twice the size for a moment.
    pub fn held(&self) -> usize {
        self.unread.capacity() + self.pieces.values().map(Wiped::capacity).sum::<usize>()
    }

    /// Takes what arrived, in portions of any size. After a [`Fault`] or [`Step::Done`] nothing is held any more and
    /// there is nothing left to do but close.
    pub fn receive(&mut self, input: &[u8]) -> Result<Step, Fault> {
        if self.phase == Phase::Over {
            return Err(Fault::Over);
        }
        let step = self.read(input);
        if matches!(step, Err(_) | Ok(Step::Done(_))) {
            self.phase = Phase::Over;
            self.unread = Wiped::default();
            self.pieces.clear();
        }
        step
    }

    fn read(&mut self, mut input: &[u8]) -> Result<Step, Fault> {
        let mut step = Step::Wait;
        loop {
            if self.pass > 0 {
                if input.is_empty() {
                    break;
                }
                self.pass -= take(&mut input, self.pass as usize).len() as u32;
                continue;
            }
            match self.next()? {
                Next::Need(_) if input.is_empty() => break,
                Next::Need(n) => {
                    let more = take(&mut input, n - self.unread.len());
                    self.unread.push(more);
                }
                Next::Pass(total) => {
                    self.spend(total)?;
                    // `total` fits: it was within `spare`
                    self.pass = total as u32 - self.unread.len() as u32;
                    self.unread = Wiped::default();
                }
                Next::Whole => match self.message()? {
                    Step::Wait => {}
                    Step::Done(dict) => return Ok(Step::Done(dict)),
                    news => step = news,
                },
            }
        }
        // Once for all that came, so that no request is written over by a later one
        Ok(match self.next_requests() {
            Some(requests) => Step::Ask(requests),
            None => step,
        })
    }

    /// Fills the window again. Only a piece that came makes room in it, so this is always progress.
    fn next_requests(&mut self) -> Option<ToSend> {
        let answered = self.pieces.range(..self.asked).count() as u32;
        let room = WINDOW - (self.asked - answered);
        let next: Vec<u32> = (self.asked..self.count())
            .filter(|n| !self.pieces.contains_key(n))
            .take(room as usize)
            .collect();
        self.asked = next.last()? + 1;
        Some(Say::Requests(self.theirs, &next).encode())
    }

    /// Looks at as much of a message as there is.
    fn next(&self) -> Result<Next, Fault> {
        let unread = &*self.unread;
        if self.phase == Phase::Handshake {
            // At the first wrong byte, not after 68: other programs answer on these ports too
            return match unread.iter().zip(PROTOCOL).all(|(a, b)| a == b) {
                false => Err(Fault::NotBitTorrent),
                true if unread.len() < HANDSHAKE => Ok(Next::Need(HANDSHAKE)),
                true => Ok(Next::Whole),
            };
        }
        let Some((len, body)) = unread.split_first_chunk::<4>() else {
            return Ok(Next::Need(4));
        };
        let len = u32::from_be_bytes(*len);
        let most = match (self.phase, body) {
            (_, []) if len > 0 => return Ok(Next::Need(5)),
            (_, [EXTENDED]) if len > 1 => return Ok(Next::Need(6)),
            (Phase::ExtendedHandshake, [EXTENDED, 0, ..]) => 2 + HELLO.bytes,
            (Phase::Pieces, [EXTENDED, OWN_ID, ..]) => 2 + HEAD.bytes + PIECE,
            _ => return Ok(Next::Pass(4 + u64::from(len))),
        };
        let len = len as usize;
        if len > most {
            return Err(Fault::TooLong);
        }
        match unread.len() == 4 + len {
            true => Ok(Next::Whole),
            false => Ok(Next::Need(4 + len)),
        }
    }

    fn message(&mut self) -> Result<Step, Fault> {
        let message = std::mem::take(&mut self.unread);
        match self.phase {
            Phase::Handshake => self.handshake(&message),
            Phase::ExtendedHandshake => self.extended_handshake(&message[6..]),
            _ => self.metadata(&message[6..]),
        }
    }

    fn handshake(&mut self, message: &[u8]) -> Result<Step, Fault> {
        if message[28..48] != self.want.0 {
            return Err(Fault::OtherHash);
        }
        if message[25] & EXTENSIONS == 0 {
            return Err(Fault::NoExtensions);
        }
        self.phase = Phase::ExtendedHandshake;
        Ok(Step::Progress)
    }

    fn extended_handshake(&mut self, body: &[u8]) -> Result<Step, Fault> {
        let (doc, _) = bencode::parse_prefix(body, &HELLO).map_err(|_| Fault::Malformed)?;
        let int = |v: Option<bencode::Value>| v.and_then(|v| v.int());
        let names = doc.root().get(b"m");
        self.theirs = int(names.and_then(|m| m.get(b"ut_metadata")))
            .and_then(|n| u8::try_from(n).ok())
            // 0 is how an extension is turned off
            .filter(|n| *n != 0)
            .ok_or(Fault::NoMetadata)?;
        let size = int(doc.root().get(b"metadata_size")).ok_or(Fault::NoMetadata)?;
        if size <= 0 {
            return Err(Fault::BadSize);
        }
        self.size = u32::try_from(size)
            .ok()
            .filter(|n| *n <= self.max)
            .ok_or(Fault::TooLarge)?;
        self.phase = Phase::Pieces;
        Ok(Step::Progress)
    }

    /// A `ut_metadata` message: a dictionary, and behind it the piece if it is one.
    fn metadata(&mut self, body: &[u8]) -> Result<Step, Fault> {
        let (doc, used) = bencode::parse_prefix(body, &HEAD).map_err(|_| Fault::Malformed)?;
        let int = |key: &[u8]| doc.root().get(key).and_then(|v| v.int());
        match int(b"msg_type").ok_or(Fault::Malformed)? {
            1 => {}
            2 => return Err(Fault::Rejected),
            // A request, or something BEP 9 does not know yet. Neither gets an answer
            _ => return self.unused(body),
        }
        let data = &body[used..];
        let piece = int(b"piece")
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n < self.count() && data.len() == self.piece_len(*n))
            .ok_or(Fault::WrongPiece)?;
        if self.pieces.contains_key(&piece) {
            return self.unused(body);
        }
        let mut kept = Wiped::with_capacity(data.len());
        kept.push(data);
        self.pieces.insert(piece, kept);
        if self.pieces.len() < self.count() as usize {
            return Ok(Step::Progress);
        }
        self.finish()
    }

    fn finish(&mut self) -> Result<Step, Fault> {
        let mut bytes = Wiped::with_capacity(self.size as usize);
        while let Some((_, piece)) = self.pieces.pop_first() {
            bytes.push(&piece);
        }
        let matched = matching(&bytes, &self.want).ok_or(Fault::WrongHash)?;
        Ok(Step::Done(Verified { bytes, matched }))
    }

    fn count(&self) -> u32 {
        self.size.div_ceil(PIECE as u32)
    }

    fn piece_len(&self, piece: u32) -> usize {
        (self.size as usize - piece as usize * PIECE).min(PIECE)
    }

    fn unused(&mut self, body: &[u8]) -> Result<Step, Fault> {
        self.spend(6 + body.len() as u64)?;
        Ok(Step::Wait)
    }

    fn spend(&mut self, bytes: u64) -> Result<(), Fault> {
        self.spare = u32::try_from(bytes)
            .ok()
            .and_then(|n| self.spare.checked_sub(n))
            .ok_or(Fault::TooMuch)?;
        Ok(())
    }
}

impl fmt::Debug for Fetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fetch in {:?}, {} bytes held", self.phase, self.held())
    }
}

/// Up to `n` bytes off the front of `input`.
fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (front, rest) = input.split_at(n.min(input.len()));
    *input = rest;
    front
}

fn matching(dict: &[u8], want: &InfoHash) -> Option<HashKind> {
    if Sha1::digest(dict)[..] == want.0 {
        Some(HashKind::V1)
    } else if Sha256::digest(dict)[..20] == want.0 {
        Some(HashKind::V2)
    } else {
        None
    }
}

mod say;
#[cfg(test)]
mod tests;
