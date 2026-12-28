//! What a crawler that was taken over may write: no panic, and a record only if it is written the one way there is, with
//! numbers and places that hold. The input is a kind and a body; the length is put in front, or little would get past it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sift_core::pipe::{ToCrawler, ToKeeper, frame::Decoder};

fuzz_target!(|data: &[u8]| {
    let Some((kind, body)) = data.split_first() else {
        return;
    };
    let frame = [&(body.len() as u32).to_le_bytes()[..], &[*kind], body].concat();
    let mut crawler = Decoder::<ToCrawler>::default();
    crawler.feed(&frame);
    while let Ok(Some(_)) = crawler.next() {}

    let mut keeper = Decoder::<ToKeeper>::default();
    keeper.feed(&frame);
    while let Ok(Some(message)) = keeper.next() {
        assert!(message.frame().unwrap().bytes() == frame);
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
