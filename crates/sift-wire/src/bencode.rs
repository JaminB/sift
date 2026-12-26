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
    /// One DHT packet (SPEC 13).
    pub const PACKET: Limits = Limits {
        bytes: 2048,
        depth: 8,
        items: 1024,
    };

    /// An info dictionary of at most `bytes` (SPEC 13). 100,000 files with 7 path components each fit in the items; a
    /// torrent of 4 MiB made of nothing but tiny values does not, and would cost 32 MiB if it did.
    pub const fn info(bytes: usize) -> Limits {
        Limits {
            bytes,
            depth: 64,
            items: 1_500_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ends inside a value.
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
#[derive(Debug)]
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
                let len = usize::try_from(len).map_err(|_| Error::BadLength)?;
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

fn write_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{}:", b.len()).as_bytes());
    out.extend_from_slice(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits {
        bytes: 1 << 20,
        depth: 64,
        items: 1 << 16,
    };

    fn err(data: &[u8]) -> Option<Error> {
        parse(data, &L).err()
    }

    fn one_int(data: &[u8]) -> Option<i64> {
        parse(data, &L).unwrap().root().int()
    }

    #[test]
    fn integers() {
        assert_eq!(one_int(b"i0e"), Some(0));
        assert_eq!(one_int(b"i-1e"), Some(-1));
        assert_eq!(one_int(b"i9223372036854775807e"), Some(i64::MAX));
        assert_eq!(one_int(b"i-9223372036854775808e"), Some(i64::MIN));
        for bad in [
            &b"ie"[..],
            b"i-e",
            b"i-0e",
            b"i00e",
            b"i01e",
            b"i-01e",
            b"i+1e",
            b"i 1e",
            b"i1 e",
            b"i1.5e",
            b"i0x1e",
            b"i1-1e",
            b"i--1e",
            b"i9223372036854775808e",
            b"i-9223372036854775809e",
            b"i99999999999999999999999999999999e",
            b"ixxx",
        ] {
            assert_eq!(err(bad), Some(Error::BadInteger), "{bad:?}");
        }
        for cut in [&b"i"[..], b"i-", b"i12", b"i9223372036854775807"] {
            assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
        }
    }

    #[test]
    fn strings() {
        let read = |d| parse(d, &L).unwrap().root().bytes().unwrap().to_vec();
        assert_eq!(read(&b"0:"[..]), b"");
        assert_eq!(read(b"4:sift"), b"sift");
        assert_eq!(read(b"10:0123456789"), b"0123456789");
        assert_eq!(read(b"3:\xff\x00:"), b"\xff\x00:");
        for bad in [
            &b"00:"[..],
            b"04:sift",
            b"4 :sift",
            b"4sift",
            b"99999999999:x",
        ] {
            assert_eq!(err(bad), Some(Error::BadLength), "{bad:?}");
        }
        for cut in [&b"4"[..], b"4:", b"4:sif", b"4294967295:x", b"9999999999:x"] {
            assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
        }
    }

    #[test]
    fn what_is_no_value() {
        assert_eq!(err(b""), Some(Error::Truncated));
        for bad in [&b"e"[..], b"x", b"-1:", b":", b"lxe", b"I1e", b"\0"] {
            assert_eq!(err(bad), Some(Error::BadByte), "{bad:?}");
        }
        for cut in [&b"l"[..], b"d", b"li1e", b"d1:ai1e", b"lle", b"d1:a"] {
            assert_eq!(err(cut), Some(Error::Truncated), "{cut:?}");
        }
        for key in [&b"di1ei2ee"[..], b"dlei1ee", b"d1:ae", b"d1:a1:b1:ce"] {
            assert_eq!(err(key), Some(Error::BadKey), "{key:?}");
        }
        for more in [&b"i1ei2e"[..], b"lee", b"0:x", b"de\n"] {
            assert_eq!(err(more), Some(Error::Trailing), "{more:?}");
        }
    }

    #[test]
    fn walks_nested_values_and_gives_their_raw_bytes() {
        let data = b"d4:infod6:lengthi7e4:name4:sifte4:listli1el1:xe1:ye1:zi-3ee";
        let doc = parse(data, &L).unwrap();
        let root = doc.root();
        assert_eq!(root.raw(), data);
        let info = root.get(b"info").unwrap();
        assert_eq!(info.raw(), b"d6:lengthi7e4:name4:sifte");
        assert_eq!(info.get(b"name").unwrap().bytes(), Some(&b"sift"[..]));
        assert_eq!(info.get(b"length").unwrap().int(), Some(7));
        let raws: Vec<_> = root.get(b"list").unwrap().list().unwrap().collect();
        assert_eq!(raws.len(), 3);
        assert_eq!(raws[1].raw(), b"l1:xe");
        // What follows a nested value is found again
        assert_eq!(root.get(b"z").unwrap().int(), Some(-3));
        assert!(root.get(b"nope").is_none());
        let keys: Vec<_> = root.dict().unwrap().map(|(k, _)| k).collect();
        assert_eq!(keys, [&b"info"[..], b"list", b"z"]);
    }

    #[test]
    fn a_value_is_only_what_it_is() {
        let doc = parse(b"li1e1:xlede1:3e", &L).unwrap();
        let v: Vec<_> = doc.root().list().unwrap().collect();
        let kinds: Vec<_> = v
            .iter()
            .map(|v| {
                (
                    v.int().is_some(),
                    v.bytes().is_some(),
                    v.list().is_some(),
                    v.dict().is_some(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (true, false, false, false),
                (false, true, false, false),
                (false, false, true, false),
                (false, false, false, true),
                (false, true, false, false),
            ]
        );
        assert!(v[0].get(b"x").is_none());
        assert_eq!(v[2].list().unwrap().count(), 0);
        assert_eq!(v[3].dict().unwrap().count(), 0);
    }

    #[test]
    fn odd_key_order_is_read_and_reported() {
        let strict = |d| parse(d, &L).unwrap().strict_keys();
        assert!(strict(&b"d1:ai1e1:bi2ee"[..]));
        assert!(strict(b"d1:a0:2:aa0:e"));
        // The same key in two dictionaries is no repeat
        assert!(strict(b"ld1:bi1eed1:ai1eee"));
        assert!(strict(b"d1:bd1:ai1eee"));
        assert!(!strict(b"d1:bi1e1:ai2ee"));
        assert!(!strict(b"d1:ai1e1:ai2ee"));
        assert!(!strict(b"d1:ad1:zi1e1:yi1eee"));
        assert!(!strict(b"d1:ad1:zi1ee1:ai1ee"));
        let doc = parse(b"d1:ai1e1:ai2ee", &L).unwrap();
        assert_eq!(doc.root().get(b"a").unwrap().int(), Some(1));
        assert_eq!(doc.root().dict().unwrap().count(), 2);
    }

    #[test]
    fn every_limit_has_an_edge() {
        let with = |bytes, depth, items| Limits {
            bytes,
            depth,
            items,
        };
        let e = |d: &[u8], l| parse(d, &l).err();
        assert_eq!(e(b"4:sift", with(6, 1, 1)), None);
        assert_eq!(e(b"4:sift", with(5, 1, 1)), Some(Error::TooLarge));
        assert_eq!(e(b"lllleeee", with(99, 4, 99)), None);
        assert_eq!(e(b"lllleeee", with(99, 3, 99)), Some(Error::TooDeep));
        assert_eq!(e(b"d1:ade1:bdee", with(99, 2, 99)), None);
        assert_eq!(e(b"d1:ade1:bdee", with(99, 1, 99)), Some(Error::TooDeep));
        assert_eq!(e(b"i1e", with(99, 0, 1)), None);
        assert_eq!(e(b"le", with(99, 0, 1)), Some(Error::TooDeep));
        // The list, and a key counts too
        assert_eq!(e(b"li1ei2ee", with(99, 9, 3)), None);
        assert_eq!(e(b"li1ei2ee", with(99, 9, 2)), Some(Error::TooManyItems));
        assert_eq!(e(b"d1:ai1ee", with(99, 9, 3)), None);
        assert_eq!(e(b"d1:ai1ee", with(99, 9, 2)), Some(Error::TooManyItems));
    }

    #[test]
    fn deep_nesting_ends_at_the_limit_and_not_in_the_stack() {
        assert_eq!(err(&vec![b'l'; 1 << 20]), Some(Error::TooDeep));
        let loose = Limits {
            depth: usize::MAX,
            items: usize::MAX,
            ..L
        };
        let deep = [vec![b'l'; 200_000], vec![b'e'; 200_000]].concat();
        let doc = parse(&deep, &loose).unwrap();
        assert_eq!(doc.root().raw().len(), deep.len());
    }

    #[test]
    fn a_length_in_the_input_never_sizes_memory() {
        let doc = parse(b"l2:abe", &L).unwrap();
        assert!(doc.nodes.capacity() < 16);
        assert_eq!(size_of::<Node>(), 16);
        assert_eq!(err(b"l4000000000:ab"), Some(Error::Truncated));
    }

    #[test]
    fn a_prefix_leaves_the_rest_alone() {
        let data = b"d8:msg_typei1e5:piecei0eeRAWDATA";
        let (doc, used) = parse_prefix(data, &L).unwrap();
        assert_eq!(doc.root().get(b"msg_type").unwrap().int(), Some(1));
        assert_eq!(&data[used..], b"RAWDATA");
        let tight = |bytes| Limits { bytes, ..L };
        assert_eq!(parse_prefix(data, &tight(used)).unwrap().1, used);
        assert_eq!(
            parse_prefix(data, &tight(used - 1)).err(),
            Some(Error::TooLarge)
        );
        assert_eq!(
            parse_prefix(&data[..used - 1], &L).err(),
            Some(Error::Truncated)
        );
    }

    #[test]
    fn debug_never_shows_the_content() {
        let doc = parse(b"5:quokk", &L).unwrap();
        assert_eq!(format!("{:?}", doc.root()), "Bytes of 7 bytes");
        assert!(!format!("{doc:?}").contains("quokk"));
    }

    #[test]
    fn errors_say_what_is_wrong() {
        let all = [
            Error::Truncated,
            Error::TooLarge,
            Error::TooDeep,
            Error::TooManyItems,
            Error::BadInteger,
            Error::BadLength,
            Error::BadKey,
            Error::BadByte,
            Error::Trailing,
        ];
        let texts: std::collections::BTreeSet<_> = all.iter().map(Error::to_string).collect();
        assert_eq!(texts.len(), all.len());
    }

    #[test]
    fn writes_sorted_keys() {
        let out = Out::dict([
            (b"z", Out::Int(-1)),
            (b"a", Out::bytes(b"xy")),
            (b"m", Out::List(vec![Out::Int(0), Out::bytes(b"")])),
        ]);
        assert_eq!(out.encode(), b"d1:a2:xy1:mli0e0:e1:zi-1ee");
    }

    /// A small generator (SplitMix64), so the tests need no crate and a failure can be repeated from its seed.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn string(&mut self) -> Cow<'static, [u8]> {
            let len = self.below(12);
            Cow::Owned((0..len).map(|_| self.next() as u8).collect())
        }

        fn value(&mut self, depth: u32) -> Out<'static> {
            match self.below(if depth == 0 { 2 } else { 4 }) {
                0 => Out::Int(self.next() as i64 >> self.below(64)),
                1 => Out::Bytes(self.string()),
                2 => Out::List((0..self.below(5)).map(|_| self.value(depth - 1)).collect()),
                _ => Out::Dict(
                    (0..self.below(5))
                        .map(|_| (self.string(), self.value(depth - 1)))
                        .collect(),
                ),
            }
        }
    }

    fn read_back(v: Value<'_, '_>) -> Out<'static> {
        if let Some(n) = v.int() {
            Out::Int(n)
        } else if let Some(b) = v.bytes() {
            Out::Bytes(Cow::Owned(b.to_vec()))
        } else if let Some(l) = v.list() {
            Out::List(l.map(read_back).collect())
        } else {
            let entries = v.dict().unwrap();
            Out::Dict(
                entries
                    .map(|(k, v)| (Cow::Owned(k.to_vec()), read_back(v)))
                    .collect(),
            )
        }
    }

    #[test]
    fn what_is_written_reads_back_the_same() {
        for seed in 0..3000 {
            let out = Rng(seed).value(5);
            let data = out.encode();
            let doc = parse(&data, &L).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert!(doc.strict_keys(), "seed {seed}");
            assert_eq!(read_back(doc.root()), out, "seed {seed}");
        }
    }

    #[test]
    fn damaged_input_is_refused_or_read_but_never_panics() {
        for seed in 0..20_000 {
            let mut rng = Rng(seed);
            let mut data = rng.value(4).encode();
            for _ in 0..=rng.below(3) {
                let at = rng.below(data.len() as u64) as usize;
                match rng.below(3) {
                    0 => data[at] = b"0123456789ilde:-"[rng.below(16) as usize],
                    1 => data.truncate(at.max(1)),
                    _ => data.insert(at, rng.next() as u8),
                }
            }
            if let Ok((doc, used)) = parse_prefix(&data, &L) {
                assert_eq!(doc.root().raw(), &data[..used], "seed {seed}");
                // Every value inside lies in its parent and can be read
                read_back(doc.root());
            }
        }
    }
}
