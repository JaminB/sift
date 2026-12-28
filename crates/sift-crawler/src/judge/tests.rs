use super::*;
use crate::{
    budget::{Budgets, Metadata},
    peers::Claim,
    pipe::Frames,
    tests::{fetched, rule_set, with},
};
use sha1::{Digest, Sha1};
use sift_core::pipe::{ToKeeper, frame::Decoder};
use sift_wire::id::InfoHash;

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

fn judge(most: usize) -> Judge {
    Judge {
        sieve: crate::sieve(&with(&rule_set())).unwrap(),
        key: key(),
        most,
    }
}

fn dict(name: &str) -> Vec<u8> {
    let head = format!("d6:lengthi5e4:name{}:{name}", name.len());
    let tail = format!("12:piece lengthi16384e6:pieces20:{}e", "p".repeat(20));
    (head + &tail).into_bytes()
}

/// A dict as the workers hand it over, and where its end is told.
fn torrent(dict: &[u8], metadata: &Metadata) -> (Fetched, impl Fn() -> Vec<End> + use<>) {
    let hash = InfoHash(Sha1::digest(dict).into());
    let (claim, ended) = Claim::alone(hash);
    let fetched = Fetched {
        dict: fetched(dict, hash),
        seen: 9,
        sampled: 2,
        claim,
        room: metadata.hold(dict.len() as u64).unwrap(),
    };
    let ends = move || {
        let ended = crate::budget::lock(&ended);
        ended.iter().map(|(_, end)| *end).collect()
    };
    (fetched, ends)
}

fn heard(frames: &mut Frames) -> Vec<ToKeeper> {
    let mut decoder = Decoder::default();
    while let Ok((frame, _)) = frames.try_recv() {
        decoder.feed(frame.bytes());
    }
    std::iter::from_fn(|| decoder.next().unwrap()).collect()
}

fn block_on<T>(test: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_current_thread().build();
    rt.unwrap().block_on(test)
}

/// Read in either place, one after the other: what passes, what the filter refuses, what cannot be read, and what is over
/// the limit by one byte.
#[test]
fn a_dict_becomes_a_record_or_two_marks() {
    let good = dict("plum");
    let most = good.len();
    let refused = [dict("quokkel"), b"d6:lengthi5ee".to_vec(), dict("plums")];
    for place in [Where::Here, Where::Aside] {
        block_on(async {
            let metadata = Metadata::new(&Budgets::default());
            let (out, mut frames) = Outbox::new(100, 1 << 20);
            let (give, take) = mpsc::channel(10);
            let mut ends = Vec::new();
            for dict in std::iter::once(&good).chain(&refused) {
                let (fetched, end) = torrent(dict, &metadata);
                give.try_send(fetched).unwrap();
                ends.push(end);
            }
            drop(give);
            assert!(metadata.used() > 0);
            run(judge(most), take, out, place).await;
            assert_eq!(metadata.used(), 0);

            let mut heard = heard(&mut frames).into_iter();
            let Some(ToKeeper::Record(record, met)) = heard.next() else {
                panic!("no record");
            };
            assert_eq!(record.name, "plum");
            assert_eq!(met, Met { nodes: 2, peers: 9 });
            assert!(matches!(ends[0]()[..], [End::Kept([a, _])] if a == record.hashes.key()));
            for (dict, end) in refused.iter().zip(&ends[1..]) {
                let marks = Mark::both(&key(), &fetched(dict, InfoHash(Sha1::digest(dict).into())));
                assert_eq!(end(), [End::Refused(marks)]);
                let two = [heard.next(), heard.next()];
                assert_eq!(two, marks.map(|mark| Some(ToKeeper::Refused(mark))));
            }
            assert_eq!(heard.next(), None);
        });
    }
}

/// SPEC 13: one that is too long for the pipe is over a cap like any other, though the filter passed it.
#[test]
fn a_record_that_is_too_long_is_refused_after_all() {
    let marks = [1, 2].map(|n| Mark::of(&key(), &InfoHash([n; 20])));
    // Its paths alone are longer
    let mut record = sift_core::testkit::record("plum", 7);
    let file = record.files[0].clone();
    record.files = vec![file; 5000];
    for file in &mut record.files {
        file.path = "x".repeat(4000);
    }
    let judged = Judged {
        record: Some(record),
        kept: End::Kept([InfoHash([1; 20]); 2]),
        marks,
    };
    let (out, mut frames) = Outbox::new(10, 1 << 20);
    let met = Met { nodes: 1, peers: 1 };
    let end = block_on(hand_over(judged, met, &out));
    assert_eq!(end, End::Refused(marks));
    assert_eq!(heard(&mut frames), marks.map(ToKeeper::Refused));
}

/// Without a keeper nothing is decided: not kept, since nobody has it, and not refused, since nobody remembers it.
#[test]
fn without_a_keeper_nothing_is_decided() {
    block_on(async {
        let metadata = Metadata::new(&Budgets::default());
        let (out, frames) = Outbox::new(100, 1 << 20);
        drop(frames);
        let (give, take) = mpsc::channel(10);
        let mut ends = Vec::new();
        for dict in [dict("plum"), dict("quokkel")] {
            let (fetched, end) = torrent(&dict, &metadata);
            give.try_send(fetched).unwrap();
            ends.push(end);
        }
        drop(give);
        run(judge(1 << 20), take, out, Where::Here).await;
        for end in ends {
            assert_eq!(end(), [End::GivenUp]);
        }
    });
}

/// SPEC 4.1, 8.2: the next dict is not touched while the keeper does not take what came of the last.
#[test]
fn one_dict_at_a_time() {
    block_on(async {
        let metadata = Metadata::new(&Budgets::default());
        // Room for one message
        let (out, mut frames) = Outbox::new(1, 1 << 20);
        let (give, take) = mpsc::channel(10);
        let used = |metadata: &Metadata| metadata.used();
        for n in 0..5 {
            let (fetched, _) = torrent(&dict(&format!("plum {n}")), &metadata);
            give.try_send(fetched).unwrap();
        }
        let one = used(&metadata) / 5;
        drop(give);
        let run = tokio::spawn(run(judge(1 << 20), take, out, Where::Here));
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        // One is written and one waits for that. Three are as they came
        assert_eq!(used(&metadata), 3 * one);
        while let Some((frame, _)) = frames.recv().await {
            drop(frame);
        }
        run.await.unwrap();
        assert_eq!(used(&metadata), 0);
    });
}
