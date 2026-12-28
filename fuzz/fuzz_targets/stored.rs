//! A record as the store keeps it, with any content: refused or read, never a panic. What is read is a record that the pipe
//! lets through as well, and has one form only: it is written again as it was. Two bytes in front say how long the first
//! of the two parts is.
//!
//! The seal, deflate and redb are in front of this. None of them is a parser of ours.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::{
    pipe::{Met, ToKeeper, frame::Decoder},
    record::{Record, Stored},
};

fuzz_target!(|data: &[u8]| {
    let Some((len, rest)) = data.split_first_chunk() else {
        return;
    };
    let Some((head, list)) = rest.split_at_checked(u16::from_le_bytes(*len).into()) else {
        return;
    };
    let Some(record) = Record::from_store(head, list) else {
        return;
    };
    let same = |s: Stored| s.head == head && s.list == list;
    // Without printing any of it
    assert!(record.to_store().is_some_and(same), "another form");
    let sent = ToKeeper::Record(record, Met { nodes: 1, peers: 9 });
    let mut pipe = Decoder::<ToKeeper>::default();
    pipe.feed(sent.frame().unwrap().bytes());
    assert!(pipe.next().unwrap() == Some(sent), "not fit for the pipe");
});
