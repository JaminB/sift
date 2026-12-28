//! An info dict to a record: no panic, no string in the record that the filter was not shown, whole paths included, and
//! the same record at the other end of the pipe.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use sift_core::{
    info::{Filter, Place, Unfiltered},
    pipe::{Met, ToKeeper, frame::Decoder},
};
use sift_wire::{
    id::InfoHash,
    peer::{Fetch, PIECE, PeerId, Step, Verified},
};
use std::collections::HashSet;

/// What it was shown, as Sift would keep it. Paths are put together again from their parts.
#[derive(Default)]
struct Seen {
    path: Vec<Vec<u8>>,
    all: HashSet<Vec<u8>>,
}

impl Filter for Seen {
    fn read(&mut self, place: Place, ways: [&[u8]; 5]) {
        let kept = ways[1].to_vec();
        self.all.insert(match place {
            Place::Component { depth } => {
                assert!(depth <= self.path.len());
                self.path.truncate(depth);
                self.path.push(kept);
                self.path.join(&b'/')
            }
            _ => kept,
        });
    }

    fn passes(&mut self) -> bool {
        true
    }
}

/// The input as a peer would send it. Only a finished fetch makes a `Verified`.
fn fetched(dict: &[u8], asked: InfoHash) -> Verified {
    let (mut fetch, _) = Fetch::new(asked, &PeerId([1; 20]), 1 << 20);
    let hello = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{}ee", dict.len());
    let mut sent = [
        &b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0"[..],
        &asked.0,
        &[2; 20],
    ]
    .concat();
    let mut message = |id: u8, body: &[&[u8]]| {
        let body = body.concat();
        sent.extend((body.len() as u32 + 2).to_be_bytes());
        sent.extend([20, id]);
        sent.extend(body);
    };
    message(0, &[hello.as_bytes()]);
    for (n, piece) in dict.chunks(PIECE).enumerate() {
        message(
            1,
            &[format!("d8:msg_typei1e5:piecei{n}ee").as_bytes(), piece],
        );
    }
    match fetch.receive(&sent) {
        Ok(Step::Done(dict)) => dict,
        other => panic!("{other:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // Whichever kind it turns out to be
    let v1 = InfoHash(Sha1::digest(data).into());
    let v2 = InfoHash(Sha256::digest(data)[..20].try_into().unwrap());
    let both = [v1, v2].map(|hash| fetched(data, hash));
    let Some(info) = both.iter().find_map(|d| Unfiltered::parse(d, 1 << 20).ok()) else {
        return;
    };
    let mut seen = Seen::default();
    let record = info.filter(&mut seen).unwrap().record();
    let others = [&record.source, &record.publisher, &record.publisher_url];
    let kept = record
        .files
        .iter()
        .map(|f| f.path.as_str())
        .chain(others.into_iter().flatten().map(String::as_str))
        .chain(record.other_keys.iter().map(String::as_str))
        .chain([record.name.as_str()]);
    for s in kept {
        assert!(seen.all.contains(s.as_bytes()));
    }
    // The keeper takes it, and has the same. A dict of 1 MiB cannot give one that is too long
    let sent = ToKeeper::Record(record, Met { nodes: 1, peers: 9 });
    let mut pipe = Decoder::<ToKeeper>::default();
    pipe.feed(sent.frame().unwrap().bytes());
    assert!(pipe.next().unwrap() == Some(sent));
});
