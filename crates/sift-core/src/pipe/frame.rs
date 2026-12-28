//! Frames: the length of the body in four bytes, lowest first, one byte for the kind, the body.
//!
//! The reading side trusts nothing: the kind says how long a body may be, and that is checked on the header, before a
//! byte of the body is taken in.

use sift_wire::wiped::Wiped;
use std::{fmt, marker::PhantomData};

const HEADER: usize = 5;
/// Buffers larger than this are given back once they are empty.
const KEEP: usize = 1 << 20;

/// What was wrong with what the other process sent. No case has room for the bytes themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// No such message.
    Kind,
    /// Longer than its kind may be.
    Long,
    /// The body is not what the kind promises.
    Body,
    /// A message that has no place at this point.
    Order,
}

/// More than one message, or one field of it, may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

/// The messages of one direction.
pub trait Message: Sized {
    /// The longest body of this kind; none if there is no such kind.
    fn cap(kind: u8) -> Option<usize>;
    fn read(kind: u8, r: &mut Reader) -> Option<Self>;
}

/// A message ready to be written, whole or not at all. Wiped when it is dropped: it may hold a key.
#[derive(PartialEq, Eq)]
pub struct Frame(Wiped);

impl Frame {
    pub(crate) fn new<M: Message>(
        kind: u8,
        body: impl FnOnce(&mut Writer) -> Result<(), TooLong>,
    ) -> Result<Self, TooLong> {
        let mut w = Writer::default();
        w.raw(&[0, 0, 0, 0, kind]);
        body(&mut w)?;
        let len = w.0.len() - HEADER;
        if M::cap(kind).is_none_or(|cap| len > cap) {
            return Err(TooLong);
        }
        let len = u32::try_from(len).map_err(|_| TooLong)?;
        w.0[..4].copy_from_slice(&len.to_le_bytes());
        Ok(Self(w.0))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Frame {
    /// Without the bytes: they may be a key or a name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Frame")
    }
}

/// Takes in bytes as they come and gives out messages. Holds at most one message and what was fed beyond it.
pub struct Decoder<M> {
    held: Vec<u8>,
    /// Where in `held` the next frame begins.
    at: usize,
    bad: Option<Bad>,
    of: PhantomData<fn() -> M>,
}

impl<M> Default for Decoder<M> {
    fn default() -> Self {
        Self {
            held: Vec::new(),
            at: 0,
            bad: None,
            of: PhantomData,
        }
    }
}

impl<M: Message> Decoder<M> {
    /// Call [`next`](Self::next) until it has nothing more before feeding again.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.held.drain(..self.at);
        self.at = 0;
        if self.held.is_empty() && self.held.capacity() > KEEP {
            self.held = Vec::new();
        }
        self.held.extend_from_slice(bytes);
    }

    /// The next message, or none until more is fed. After an error there is only that error: where the next frame
    /// begins cannot be known.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<M>, Bad> {
        match self.bad {
            Some(bad) => Err(bad),
            None => self.read().inspect_err(|bad| self.bad = Some(*bad)),
        }
    }

    fn read(&mut self) -> Result<Option<M>, Bad> {
        let rest = &self.held[self.at..];
        let Some((header, rest)) = rest.split_first_chunk::<HEADER>() else {
            return Ok(None);
        };
        let [a, b, c, d, kind] = *header;
        let len = u32::from_le_bytes([a, b, c, d]) as usize;
        if len > M::cap(kind).ok_or(Bad::Kind)? {
            return Err(Bad::Long);
        }
        let Some(body) = rest.get(..len) else {
            return Ok(None);
        };
        let mut r = Reader::new(body);
        let message = M::read(kind, &mut r).ok_or(Bad::Body)?;
        if !r.0.is_empty() {
            return Err(Bad::Body);
        }
        self.at += HEADER + len;
        Ok(Some(message))
    }
}

/// Puts a body together.
#[derive(Default)]
pub struct Writer(pub(crate) Wiped);

impl Writer {
    /// Makes room for a long body, so that it need not move on the way.
    pub(crate) fn reserve(&mut self, more: usize) {
        let mut roomy = Wiped::with_capacity(self.0.len() + more);
        roomy.push(&self.0);
        self.0 = roomy;
    }

    pub(crate) fn raw(&mut self, bytes: &[u8]) {
        self.0.push(bytes);
    }

    pub(crate) fn u8(&mut self, n: u8) {
        self.raw(&[n]);
    }

    pub(crate) fn u32(&mut self, n: u32) {
        self.raw(&n.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, n: u64) {
        self.raw(&n.to_le_bytes());
    }

    /// The length first.
    pub(crate) fn bytes(&mut self, bytes: &[u8], max: usize) -> Result<(), TooLong> {
        if bytes.len() > max {
            return Err(TooLong);
        }
        self.u32(u32::try_from(bytes.len()).map_err(|_| TooLong)?);
        self.raw(bytes);
        Ok(())
    }
}

/// Takes a body apart. Nothing is copied before it is known to be there and short enough.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(body: &'a [u8]) -> Self {
        Self(body)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array().map(|[n]| n)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    pub(crate) fn bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > max {
            return None;
        }
        self.some(len)
    }

    /// So many bytes.
    pub(crate) fn some(&mut self, len: usize) -> Option<&'a [u8]> {
        let (first, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(first)
    }

    pub(crate) fn text(&mut self, max: usize) -> Option<&'a str> {
        std::str::from_utf8(self.bytes(max)?).ok()
    }

    /// How many bytes are left.
    pub(crate) fn left(&self) -> usize {
        self.0.len()
    }

    /// All that is left.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

#[cfg(test)]
mod tests;
