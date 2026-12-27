//! KRPC, the messages of the DHT (BEP 5, 33, 42, 43, 51).
//!
//! Sift asks and never answers. There are three queries to write ([`Query`]) and on purpose nothing that writes a
//! response, an error, a `ping` or an `announce_peer` (SPEC 6.3). What strangers ask Sift is read for its info-hash and
//! left unanswered (6.8).

use crate::{
    addr::{Contact, Filter},
    bencode::{self, Limits, Value},
    encode::Out,
    id::{InfoHash, NodeId},
};
use std::{fmt, net::Ipv4Addr};

/// Usable nodes taken from one answer, and samples; the rest is ignored (SPEC 13).
pub const MAX_NODES: usize = 16;
pub const MAX_SAMPLES: usize = 100;
/// The longest a node may ask to be left alone, in seconds (BEP 51).
pub const MAX_INTERVAL: u32 = 21_600;

/// Ties an answer to its question. Four bytes from the operating system's generator, new for every query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tx(pub [u8; 4]);

/// Everything Sift ever says to a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query {
    FindNode { target: NodeId },
    SampleInfohashes { target: NodeId },
    GetPeers { info_hash: InfoHash },
}

impl Query {
    /// The packet to send. It always says that Sift is read-only (BEP 43) and never which program it is (no `v`).
    pub fn encode(&self, own: &NodeId, tx: Tx) -> Vec<u8> {
        let id = (&b"id"[..], Out::bytes(&own.0));
        let (name, args) = match self {
            Query::FindNode { target } => (
                &b"find_node"[..],
                Out::dict([id, (b"target", Out::bytes(&target.0))]),
            ),
            Query::SampleInfohashes { target } => (
                &b"sample_infohashes"[..],
                Out::dict([id, (b"target", Out::bytes(&target.0))]),
            ),
            Query::GetPeers { info_hash } => (
                &b"get_peers"[..],
                // Never with `scrape` (BEP 33): libtorrent then answers with the filters in place of the peers
                Out::dict([id, (b"info_hash", Out::bytes(&info_hash.0))]),
            ),
        };
        Out::dict([
            (b"a", args),
            (b"q", Out::bytes(name)),
            (b"ro", Out::Int(1)),
            (b"t", Out::bytes(&tx.0)),
            (b"y", Out::bytes(b"q")),
        ])
        .encode()
    }
}

/// What one packet held.
#[derive(Debug)]
pub struct Packet {
    /// Our address as the sender saw it (BEP 42), whatever else is wrong with the packet: a node that refuses Sift's
    /// random id says it in the error. For the owner's `egress.forbid` guard only, never stored or logged.
    pub seen_as: Option<Seen>,
    pub message: Result<Message, Dropped>,
}

/// A packet that was understood. Whether an answer belongs to a question of ours, and came from the address asked, is
/// for the caller to check: nothing in here may be used before that.
#[derive(Debug)]
pub enum Message {
    Response(Tx, Response),
    /// The node refused. The code only, since the text is a stranger's.
    Error(Tx, Option<i64>),
    /// Someone asked us something. There is no way to answer.
    Query(Option<InfoHash>),
}

/// An answer. A field is there when the node sent it well formed.
#[derive(Debug)]
pub struct Response {
    pub id: NodeId,
    /// At most [`MAX_NODES`], each with an address that may be contacted.
    pub nodes: Vec<Node>,
    pub samples: Option<Samples>,
    /// Peers that may be contacted.
    pub peers: Vec<Contact>,
    pub seeds: Option<Box<Bloom>>,
    pub downloaders: Option<Box<Bloom>>,
    /// Seconds before this node may be asked for samples again: the longest when it did not say, or said it twice.
    pub interval: u32,
    /// The two letters its program names itself with, when they are two letters.
    pub client: Option<[u8; 2]>,
}

/// One of the bloom filters of BEP 33: 2,048 bits that count addresses. A claim like any other.
#[derive(Clone, PartialEq, Eq)]
pub struct Bloom(pub [u8; 256]);

impl fmt::Debug for Bloom {
    /// Without the bits: a known address can be looked up in them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bloom")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub contact: Contact,
}

/// The answer to `sample_infohashes`.
#[derive(Debug, PartialEq, Eq)]
pub struct Samples {
    /// At most [`MAX_SAMPLES`], which is more than fit in the packets Sift accepts.
    pub hashes: Vec<InfoHash>,
    /// How many hashes the node says it holds.
    pub total: Option<u64>,
}

/// An address of ours.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Seen(pub Ipv4Addr);

impl fmt::Debug for Seen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seen")
    }
}

/// Why a packet was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// No bencode, or over a limit.
    Bencode(bencode::Error),
    /// Neither question, answer nor error, or the parts do not fit.
    Malformed,
    /// An answer whose transaction id cannot be one of ours.
    NotOurs,
}

/// Reads one packet. Samples that are not whole hashes drop it (SPEC 12); of the other lists, what is no usable entry
/// is passed over.
pub fn parse(packet: &[u8], filter: &Filter) -> Packet {
    let doc = match bencode::parse(packet, &Limits::PACKET) {
        Ok(doc) => doc,
        Err(e) => {
            return Packet {
                seen_as: None,
                message: Err(Dropped::Bencode(e)),
            };
        }
    };
    Packet {
        seen_as: text(doc.root(), b"ip").and_then(seen_as),
        message: message(doc.root(), doc.strict_keys(), filter),
    }
}

/// The transaction id of a question of ours.
pub fn asked(packet: &[u8]) -> Option<Tx> {
    let doc = bencode::parse(packet, &Limits::PACKET).ok()?;
    let question = text(doc.root(), b"y") == Some(b"q");
    question.then(|| our_tx(doc.root()).ok()).flatten()
}

/// The transaction id of an answer or a refusal, and our address as the sender saw it ([`Packet::seen_as`]). Whatever else
/// is wrong with it.
pub fn answered(packet: &[u8]) -> Option<(Tx, Option<Seen>)> {
    let doc = bencode::parse(packet, &Limits::PACKET).ok()?;
    let answer = matches!(text(doc.root(), b"y"), Some(b"r" | b"e"));
    let tx = answer.then(|| our_tx(doc.root()).ok()).flatten()?;
    Some((tx, text(doc.root(), b"ip").and_then(seen_as)))
}

fn message(root: Value, strict_keys: bool, filter: &Filter) -> Result<Message, Dropped> {
    match text(root, b"y") {
        Some(b"r") => {
            let tx = our_tx(root)?;
            let r = root.get(b"r").ok_or(Dropped::Malformed)?;
            Ok(Message::Response(
                tx,
                response(root, r, strict_keys, filter)?,
            ))
        }
        Some(b"e") => {
            let tx = our_tx(root)?;
            let code = root.get(b"e").and_then(|e| e.list()?.next()?.int());
            Ok(Message::Error(tx, code))
        }
        Some(b"q") => {
            let hash = match text(root, b"q") {
                Some(b"get_peers" | b"announce_peer") => root
                    .get(b"a")
                    .and_then(|a| exactly(text(a, b"info_hash")?))
                    .map(InfoHash),
                _ => None,
            };
            Ok(Message::Query(hash))
        }
        _ => Err(Dropped::Malformed),
    }
}

fn response(
    root: Value,
    r: Value,
    strict_keys: bool,
    filter: &Filter,
) -> Result<Response, Dropped> {
    let id = text(r, b"id").and_then(exactly).ok_or(Dropped::Malformed)?;
    let bloom = |key| Some(Box::new(Bloom(exactly(text(r, key)?)?)));
    Ok(Response {
        id: NodeId(id),
        nodes: nodes(r, filter),
        samples: samples(r)?,
        interval: if strict_keys {
            interval(r)
        } else {
            MAX_INTERVAL
        },
        peers: peers(r, filter),
        seeds: bloom(b"BFsd"),
        downloaders: bloom(b"BFpe"),
        client: text(root, b"v").and_then(client),
    })
}

/// Compact node info: an id, then an address.
fn nodes(r: Value, filter: &Filter) -> Vec<Node> {
    let (entries, _) = text(r, b"nodes").unwrap_or_default().as_chunks::<26>();
    let usable = entries.iter().filter_map(|e| {
        let (id, addr) = e.split_first_chunk::<20>()?;
        Some(Node {
            id: NodeId(*id),
            contact: filter.compact(addr.first_chunk()?)?,
        })
    });
    usable.take(MAX_NODES).collect()
}

fn samples(r: Value) -> Result<Option<Samples>, Dropped> {
    let Some(value) = r.get(b"samples") else {
        return Ok(None);
    };
    let (hashes, []) = value.bytes().ok_or(Dropped::Malformed)?.as_chunks::<20>() else {
        return Err(Dropped::Malformed);
    };
    Ok(Some(Samples {
        hashes: hashes
            .iter()
            .take(MAX_SAMPLES)
            .map(|h| InfoHash(*h))
            .collect(),
        total: r
            .get(b"num")
            .and_then(|v| v.int())
            .and_then(|n| u64::try_from(n).ok()),
    }))
}

fn interval(r: Value) -> u32 {
    r.get(b"interval")
        .and_then(|v| v.int())
        .and_then(|n| u32::try_from(n).ok())
        .map_or(MAX_INTERVAL, |n| n.min(MAX_INTERVAL))
}

/// Peers come as a list of 6-byte strings. The first DHT client puts them all in one string instead; 18 bytes are left
/// out there, since that is one IPv6 peer.
fn peers(r: Value, filter: &Filter) -> Vec<Contact> {
    let Some(values) = r.get(b"values").and_then(|v| v.list()) else {
        return Vec::new();
    };
    let strings: Vec<&[u8]> = values.filter_map(|v| v.bytes()).collect();
    let entries: Vec<&[u8]> = match strings[..] {
        [one] if one.len() % 6 == 0 && one.len() != 18 => one.chunks(6).collect(),
        _ => strings,
    };
    let entries = entries.into_iter().filter_map(exactly);
    entries.filter_map(|e| filter.compact(&e)).collect()
}

fn our_tx(root: Value) -> Result<Tx, Dropped> {
    let t = text(root, b"t").ok_or(Dropped::Malformed)?;
    exactly(t).map(Tx).ok_or(Dropped::NotOurs)
}

/// BEP 42 gives address and port; some send the address alone.
fn seen_as(ip: &[u8]) -> Option<Seen> {
    match *ip {
        [a, b, c, d] | [a, b, c, d, _, _] => Some(Seen(Ipv4Addr::new(a, b, c, d))),
        _ => None,
    }
}

fn client(v: &[u8]) -> Option<[u8; 2]> {
    let tag = *v.first_chunk::<2>()?;
    tag.iter().all(u8::is_ascii_alphabetic).then_some(tag)
}

fn text<'a>(v: Value<'_, 'a>, key: &[u8]) -> Option<&'a [u8]> {
    v.get(key)?.bytes()
}

fn exactly<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.try_into().ok()
}

#[cfg(test)]
mod tests;
