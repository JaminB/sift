//! Writing bencode, for the few messages Sift sends.
//!
//! Private to this crate, so that no other can put together a message Sift must never send (SPEC 6.3). Only the
//! simulator's nodes and peers, which do answer, get it through the feature `testkit`.

use std::{borrow::Cow, collections::BTreeMap, fmt};

/// A value to write. A dictionary is a sorted map, so what is written always has its keys in order and none twice.
#[derive(Clone, PartialEq, Eq)]
pub enum Out<'a> {
    Int(i64),
    Bytes(Cow<'a, [u8]>),
    /// Nothing Sift sends holds a list.
    #[cfg(any(test, feature = "testkit"))]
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
            #[cfg(any(test, feature = "testkit"))]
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
    /// Not what it holds: a hash or a target is content too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes to write", self.encode().len())
    }
}

fn write_bytes(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(format!("{}:", b.len()).as_bytes());
    out.extend_from_slice(b);
}
