//! What a crawler that was taken over may write: no panic, and a record only if it is written the one way there is, with
//! numbers and places that hold, and counts for the plates only in the steps they are told in. The input is a kind and a
//! body; the length is put in front, or little would get past it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::{
    pipe::{ToCrawler, ToKeeper, frame::Decoder},
    shape::{BYTES, Table},
};

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    let mut body = body.to_vec();
    // A snapshot has one length, far beyond what the fuzzer makes. The rest of it is zeros
    if *kind == 14 && body.len() < 4 + BYTES {
        body.resize(4 + BYTES, 0);
    }
    let frame = [&(body.len() as u32).to_le_bytes()[..], &[*kind], &body].concat();
    let mut crawler = Decoder::<ToCrawler>::default();
    crawler.feed(&frame);
    while let Ok(Some(_)) = crawler.next() {}

    let mut keeper = Decoder::<ToKeeper>::default();
    keeper.feed(&frame);
    while let Ok(Some(message)) = keeper.next() {
        assert!(message.frame().unwrap().bytes() == frame);
        match &message {
            ToKeeper::Figures(f) => {
                assert!((1..=24).contains(&f.hours) && f.once <= f.seen);
                assert!(f.live_at_least[1] <= 1_000_000_000_000_000_000);
                assert!(f.coverage_at_most.is_none_or(|n| n <= 100));
            }
            ToKeeper::Shape(day) => {
                for count in Table::ALL.iter().flat_map(|t| day.table(*t)) {
                    assert!(count.at_least().is_none_or(|n| n >= 5 && n % 5 == 0));
                }
            }
            ToKeeper::Kinds(kinds) => {
                let all = kinds.all();
                assert!(all.iter().map(|n| u32::from(*n)).sum::<u32>() <= 100);
                assert!(all.iter().all(|n| n % 5 == 0));
            }
            _ => {}
        }
        if let ToKeeper::Record(r, _) = message {
            let total: u64 = r.files.iter().map(|f| f.length).sum();
            assert_eq!(total, r.derived.total);
            assert!(i64::try_from(total).is_ok());
            let largest = &r.files[r.derived.largest as usize];
            assert!(r.files.iter().all(|f| f.length <= largest.length));
            assert!(r.piece_length > 0);
            for path in r.files.iter().map(|f| &f.path) {
                assert!(path.split('/').count() <= 32);
                assert!(!path.contains(char::is_control));
            }
        }
    }
});
