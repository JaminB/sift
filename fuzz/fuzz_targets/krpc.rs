//! A packet of the DHT: no address that may not be contacted comes out of it, nothing in it is made up, and what Sift
//! asks reads as what was meant.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_fuzz::{holds, ordinary};
use sift_wire::{
    addr::{Contact, Filter},
    bencode::{self, Limits},
    id::{InfoHash, NodeId},
    krpc::{MAX_INTERVAL, MAX_NODES, MAX_SAMPLES, Message, Query, Tx, parse},
};
use std::net::Ipv4Addr;

/// An ordinary address that is this machine's own.
const OWN: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

fn contact(data: &[u8], contact: Contact) {
    let to = contact.addr();
    assert!(ordinary(*to.ip()) && *to.ip() != OWN && to.port() != 0);
    let compact = [&to.ip().octets()[..], &to.port().to_be_bytes()].concat();
    assert!(holds(data, &compact));
}

fn answer(data: &[u8]) {
    let packet = parse(data, &Filter::new(vec![OWN]));
    if let Some(seen) = packet.seen_as {
        assert!(holds(data, &seen.0.octets()));
    }
    let Ok(message) = packet.message else {
        return;
    };
    assert!(data.len() <= Limits::PACKET.bytes);
    match message {
        Message::Response(tx, r) => {
            assert!(holds(data, &tx.0) && holds(data, &r.id.0));
            assert!(r.nodes.len() <= MAX_NODES && r.interval <= MAX_INTERVAL);
            for node in &r.nodes {
                assert!(holds(data, &node.id.0));
                contact(data, node.contact);
            }
            assert!(r.peers.len() <= data.len() / 6);
            r.peers.iter().for_each(|p| contact(data, *p));
            if let Some(samples) = &r.samples {
                assert!(samples.hashes.len() <= MAX_SAMPLES);
                assert!(samples.hashes.iter().all(|h| holds(data, &h.0)));
            }
            for bloom in [&r.seeds, &r.downloaders].into_iter().flatten() {
                assert!(holds(data, &bloom.0));
            }
            assert!(
                r.client
                    .is_none_or(|c| c.iter().all(u8::is_ascii_alphabetic))
            );
        }
        Message::Error(tx, _) => assert!(holds(data, &tx.0)),
        Message::Query(hash) => assert!(hash.is_none_or(|h| holds(data, &h.0))),
    }
}

/// Reads one of Sift's own questions.
fn question(data: &[u8]) {
    let (Some(own), Some(about), Some(tx)) = (
        data.first_chunk::<20>(),
        data.get(20..).and_then(|d| d.first_chunk::<20>()),
        data.get(40..).and_then(|d| d.first_chunk::<4>()),
    ) else {
        return;
    };
    let (target, info_hash) = (NodeId(*about), InfoHash(*about));
    for (query, name, key) in [
        (
            Query::FindNode { target },
            &b"find_node"[..],
            &b"target"[..],
        ),
        (
            Query::SampleInfohashes { target },
            b"sample_infohashes",
            b"target",
        ),
        (Query::GetPeers { info_hash }, b"get_peers", b"info_hash"),
    ] {
        let sent = query.encode(&NodeId(*own), Tx(*tx));
        let doc = bencode::parse(&sent, &Limits::PACKET).expect("bencode");
        let text =
            |v: bencode::Value, key: &[u8]| v.get(key).and_then(|v| v.bytes().map(<[u8]>::to_vec));
        let args = doc.root().get(b"a").expect("arguments");
        assert!(doc.strict_keys());
        assert!(text(doc.root(), b"q").as_deref() == Some(name));
        assert!(text(doc.root(), b"t").as_deref() == Some(&tx[..]));
        assert!(text(args, b"id").as_deref() == Some(&own[..]));
        assert!(text(args, key).as_deref() == Some(&about[..]));
        let heard = match parse(&sent, &Filter::new(Vec::new())).message {
            Ok(Message::Query(hash)) => hash,
            _ => panic!("a question reads as something else"),
        };
        assert!(heard == (key == b"info_hash").then_some(info_hash));
    }
}

fuzz_target!(|data: &[u8]| {
    answer(data);
    question(data);
});
