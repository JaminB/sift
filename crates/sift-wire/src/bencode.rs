//! Bencode (BEP 3): a reader for bytes from strangers, and a small writer for the few messages Sift sends.
//!
//! The reader copies nothing. It checks the whole input once, without recursion, and keeps one 16-byte entry per
//! value, so what a hostile input can make it hold is bounded by [`Limits`]. A [`Value`] gives back its exact bytes
//! ([`Value::raw`]): an info-hash is taken over the bytes as received, never over a re-encoding.

use std::{borrow::Cow, collections::BTreeMap, fmt};

/// How much one input may hold. There is no default on purpose: each use says what it expects.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of the value. Never more than `u32::MAX`, whatever this says.
    pub bytes: usize,
    /// Dictionaries and lists inside each other.
    pub depth: usize,
    /// Values in all, dictionary keys included.
    pub items: usize,
}

impl Limits {
    /// One DHT packet (SPEC 13). No more values fit in 2,048 bytes, so the last number only says so.
    pub const PACKET: Limits = Limits {
        bytes: 2048,
        depth: 8,
        items: 1024,
    };

    /// An info dictionary of at most `bytes` (SPEC 13). One value for every three bytes: any torrent inside the other
    /// limits fits, and one made of nothing but the smallest values does not. At 4 MiB that is at most 32 MiB held.
    pub const fn info(bytes: usize) -> Limits {
        Limits {
            bytes,
            depth: 64,
            items: bytes / 3 + 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside a value. What came before may already be wrong: more bytes need not help.
    Truncated,
    TooLarge,
    TooDeep,
    TooManyItems,
    /// Not a plain decimal number that fits in an `i64`: a leading zero, `-0`, a sign alone, a stray character.
    BadInteger,
    /// A string length with a leading zero or too many digits.
    BadLength,
    /// A dictionary key that is no string, or a key without a value.
    BadKey,
    /// A byte that starts no value.
    BadByte,
    /// Bytes after the value.
    Trailing,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "the input ends inside a value",
            Error::TooLarge => "too many bytes",
            Error::TooDeep => "nested too deeply",
            Error::TooManyItems => "too many values",
            Error::BadInteger => "not a valid integer",
            Error::BadLength => "not a valid string length",
            Error::BadKey => "not a valid dictionary key",
            Error::BadByte => "not a bencoded value",
            Error::Trailing => "bytes after the value",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Int,
    Bytes,
    List,
    Dict,
}

/// One value: where it lies in the input, and the entry after it and everything inside it.
#[derive(Debug, Clone, Copy)]
struct Node {
    kind: Kind,
    start: u32,
    end: u32,
    next: u32,
}

/// A checked input.
pub struct Doc<'a> {
    data: &'a [u8],
    nodes: Vec<Node>,
    strict_keys: bool,
}

/// Reads exactly one value and refuses anything after it.
pub fn parse<'a>(data: &'a [u8], limits: &Limits) -> Result<Doc<'a>, Error> {
    if data.len() > limits.bytes {
        return Err(Error::TooLarge);
    }
    let (doc, used) = parse_prefix(data, limits)?;
    if used != data.len() {
        return Err(Error::Trailing);
    }
    Ok(doc)
}

/// Reads one value at the start of `data` and says how many bytes it took: a `ut_metadata` message is a dictionary
/// with raw data behind it. The limit on bytes is for the value, not for what follows.
pub fn parse_prefix<'a>(data: &'a [u8], limits: &Limits) -> Result<(Doc<'a>, usize), Error> {
    let cap = limits.bytes.min(u32::MAX as usize);
    let cut = data.len() > cap;
    let data = &data[..data.len().min(cap)];
    let mut reader = Reader {
        data,
        at: 0,
        nodes: Vec::new(),
        open: Vec::new(),
        strict_keys: true,
        limits: *limits,
    };
    match reader.run() {
        // It ended because of the cap, not because the sender stopped
        Err(Error::Truncated) if cut => return Err(Error::TooLarge),
        other => other?,
    }
    let used = reader.at;
    let doc = Doc {
        data,
        nodes: reader.nodes,
        strict_keys: reader.strict_keys,
    };
    Ok((doc, used))
}

/// A list or dictionary not closed yet.
struct Open {
    node: usize,
    dict: bool,
    /// The last key read, and whether its value is still to come.
    key: Option<(u32, u32)>,
    value_due: bool,
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    nodes: Vec<Node>,
    open: Vec<Open>,
    strict_keys: bool,
    limits: Limits,
}

impl Reader<'_> {
    fn run(&mut self) -> Result<(), Error> {
        loop {
            let byte = *self.data.get(self.at).ok_or(Error::Truncated)?;
            if byte == b'e' {
                self.close()?;
            } else {
                self.value(byte)?;
            }
            if self.open.is_empty() {
                return Ok(());
            }
        }
    }

    fn value(&mut self, byte: u8) -> Result<(), Error> {
        let key_due = self.open.last().is_some_and(|o| o.dict && !o.value_due);
        if key_due && !byte.is_ascii_digit() {
            return Err(Error::BadKey);
        }
        if self.nodes.len() >= self.limits.items.min(u32::MAX as usize) {
            return Err(Error::TooManyItems);
        }
        let start = self.at;
        match byte {
            b'i' => {
                self.at = int_end(self.data, start)?;
                self.push(Kind::Int, start);
            }
            b'0'..=b'9' => {
                let body = self.string(start)?;
                self.push(Kind::Bytes, start);
                if key_due {
                    self.key(body);
                    return Ok(());
                }
            }
            b'l' | b'd' => {
                if self.open.len() >= self.limits.depth {
                    return Err(Error::TooDeep);
                }
                self.at += 1;
                self.push(Kind::List, start);
                let dict = byte == b'd';
                let node = self.nodes.len() - 1;
                if dict {
                    self.nodes[node].kind = Kind::Dict;
                }
                self.open.push(Open {
                    node,
                    dict,
                    key: None,
                    value_due: false,
                });
                return Ok(());
            }
            _ => return Err(Error::BadByte),
        }
        self.value_done();
        Ok(())
    }

    fn close(&mut self) -> Result<(), Error> {
        let open = self.open.pop().ok_or(Error::BadByte)?;
        if open.value_due {
            return Err(Error::BadKey);
        }
        self.at += 1;
        let next = self.nodes.len() as u32;
        let node = &mut self.nodes[open.node];
        node.end = self.at as u32;
        node.next = next;
        self.value_done();
        Ok(())
    }

    /// Reads a string starting at `start` and gives where its bytes begin.
    fn string(&mut self, start: usize) -> Result<u32, Error> {
        let (body, len) = string_head(&self.data[start..])?;
        let body = start + body;
        if len > self.data.len() - body {
            return Err(Error::Truncated);
        }
        self.at = body + len;
        Ok(body as u32)
    }

    fn key(&mut self, body: u32) {
        let (data, end) = (self.data, self.at as u32);
        let Some(open) = self.open.last_mut() else {
            return;
        };
        if let Some((s, e)) = open.key {
            let before = &data[s as usize..e as usize];
            self.strict_keys &= before < &data[body as usize..end as usize];
        }
        open.key = Some((body, end));
        open.value_due = true;
    }

    fn value_done(&mut self) {
        if let Some(open) = self.open.last_mut() {
            open.value_due = false;
        }
    }

    fn push(&mut self, kind: Kind, start: usize) {
        self.nodes.push(Node {
            kind,
            start: start as u32,
            end: self.at as u32,
            next: self.nodes.len() as u32 + 1,
        });
    }
}

/// Where the integer starting at `start` (its `i`) ends, once it is known to be a plain one that fits.
fn int_end(data: &[u8], start: usize) -> Result<usize, Error> {
    // "-9223372036854775808" and the closing `e`
    const LONGEST: usize = 21;
    let rest = &data[start + 1..];
    let window = &rest[..rest.len().min(LONGEST)];
    let len = match window.iter().position(|b| *b == b'e') {
        Some(n) => n,
        None if window.len() < LONGEST
            && window.iter().all(|b| b.is_ascii_digit() || *b == b'-') =>
        {
            return Err(Error::Truncated);
        }
        None => return Err(Error::BadInteger),
    };
    int(&window[..len]).ok_or(Error::BadInteger)?;
    Ok(start + 1 + len + 1)
}

fn int(text: &[u8]) -> Option<i64> {
    let digits = text.strip_prefix(b"-").unwrap_or(text);
    let plain = match digits {
        [] => false,
        [b'0'] => text.len() == 1,
        [b'0', ..] => false,
        _ => digits.iter().all(u8::is_ascii_digit),
    };
    if !plain {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// The length of a string's head (`4:`) and the length it gives.
fn string_head(data: &[u8]) -> Result<(usize, usize), Error> {
    // Ten digits are more than a u32 needs, and the input is never longer than one
    let mut len: u64 = 0;
    for (n, byte) in data.iter().enumerate() {
        match byte {
            b':' if n > 0 => {
                let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
                return Ok((n + 1, len));
            }
            b'0'..=b'9' if n < 10 && !(n == 1 && data[0] == b'0') => {
                len = len * 10 + u64::from(byte - b'0');
            }
            _ => return Err(Error::BadLength),
        }
    }
    Err(Error::Truncated)
}

impl<'a> Doc<'a> {
    pub fn root(&self) -> Value<'_, 'a> {
        Value { doc: self, node: 0 }
    }

    /// Whether every dictionary has its keys in ascending order and none twice, as BEP 3 asks. Reading goes on either
    /// way, but two programs may read a repeated key differently: do not show one value where another could be meant.
    pub fn strict_keys(&self) -> bool {
        self.strict_keys
    }
}

impl fmt::Debug for Doc<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.root().fmt(f)
    }
}

/// One value of a [`Doc`].
#[derive(Clone, Copy)]
pub struct Value<'d, 'a> {
    doc: &'d Doc<'a>,
    node: u32,
}

impl<'d, 'a> Value<'d, 'a> {
    fn entry(&self) -> Node {
        self.doc.nodes[self.node as usize]
    }

    /// The bytes of this value as they were received.
    pub fn raw(&self) -> &'a [u8] {
        let n = self.entry();
        &self.doc.data[n.start as usize..n.end as usize]
    }

    pub fn int(&self) -> Option<i64> {
        let raw = self.raw();
        match self.entry().kind {
            Kind::Int => int(&raw[1..raw.len() - 1]),
            _ => None,
        }
    }

    pub fn bytes(&self) -> Option<&'a [u8]> {
        if self.entry().kind != Kind::Bytes {
            return None;
        }
        let raw = self.raw();
        let (head, _) = string_head(raw).ok()?;
        Some(&raw[head..])
    }

    /// The values of a list, or `None` when this is no list.
    pub fn list(&self) -> Option<Items<'d, 'a>> {
        (self.entry().kind == Kind::List).then(|| self.inside())
    }

    /// The keys and values of a dictionary in the order received, or `None` when this is no dictionary.
    pub fn dict(&self) -> Option<Entries<'d, 'a>> {
        (self.entry().kind == Kind::Dict).then(|| Entries(self.inside()))
    }

    /// The value of the first key of this name.
    pub fn get(&self, key: &[u8]) -> Option<Value<'d, 'a>> {
        self.dict()?.find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    fn inside(&self) -> Items<'d, 'a> {
        Items {
            doc: self.doc,
            at: self.node + 1,
            end: self.entry().next,
        }
    }
}

impl fmt::Debug for Value<'_, '_> {
    /// Says what it is, never what it holds: these are a stranger's bytes, and a log is no place for them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} of {} bytes", self.entry().kind, self.raw().len())
    }
}

pub struct Items<'d, 'a> {
    doc: &'d Doc<'a>,
    at: u32,
    end: u32,
}

impl<'d, 'a> Iterator for Items<'d, 'a> {
    type Item = Value<'d, 'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let value = Value {
            doc: self.doc,
            node: self.at,
        };
        self.at = value.entry().next;
        Some(value)
    }
}

pub struct Entries<'d, 'a>(Items<'d, 'a>);

impl<'d, 'a> Iterator for Entries<'d, 'a> {
    type Item = (&'a [u8], Value<'d, 'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let key = self.0.next()?.bytes()?;
        Some((key, self.0.next()?))
    }
}

/// A value to write. A dictionary is a sorted map, so what is written always has its keys in order and none twice.
#[derive(Clone, PartialEq, Eq)]
pub enum Out<'a> {
    Int(i64),
    Bytes(Cow<'a, [u8]>),
    List(Vec<Out<'a>>),
    Dict(BTreeMap<Cow<'a, [u8]>, Out<'a>>),
}

impl<'a> Out<'a> {
    pub fn bytes(b: &'a [u8]) -> Self {
        Out::Bytes(Cow::Borrowed(b))
    }

    pub fn dict<const N: usize>(entries: [(&'a [u8], Out<'a>); N]) -> Self {
        Out::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (Cow::Borrowed(k), v))
                .collect(),
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Out::Int(n) => out.extend_from_slice(format!("i{n}e").as_bytes()),
            Out::Bytes(b) => write_bytes(b, out),
            Out::List(items) => {
                out.push(b'l');
                items.iter().for_each(|i| i.write(out));
                out.push(b'e');
            }
            Out::Dict(entries) => {
                out.push(b'd');
                for (k, v) in entries {
                    write_bytes(k, out);
                    v.write(out);
                }
                out.push(b'e');
            }
        }
    }
}

impl fmt::Debug for Out<'_> {
    /// As for [`Value`]: a hash or a target is content too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes to write", self.encode().len())
    }
}

fn write_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{}:", b.len()).as_bytes());
    out.extend_from_slice(b);
}

#[cfg(test)]
mod tests;
