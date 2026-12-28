use super::*;
use sift_core::pipe::{ToKeeper, frame::Decoder};

fn hash(n: usize) -> InfoHash {
    let mut hash = [0; 20];
    hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
    InfoHash(hash)
}

fn told(batches: Vec<Batch>) -> Vec<ToKeeper> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let (out, mut frames) = Outbox::new(10_000, 32 << 20);
        let (give, take) = mpsc::channel(batches.len());
        for batch in batches {
            give.try_send(batch).ok().unwrap();
        }
        drop(give);
        run(take, out).await;
        let mut decoder = Decoder::default();
        while let Some((frame, _)) = frames.recv().await {
            decoder.feed(frame.bytes());
        }
        std::iter::from_fn(|| decoder.next().unwrap()).collect()
    })
}

#[test]
fn what_was_added_up_goes_in_lots_and_the_nodes_last() {
    let mut one = Batch::default();
    for n in (0..Again::MOST + 5).rev() {
        one.met(hash(n));
    }
    one.met(hash(3));
    one.count(Counter::PeersTried, 2);
    one.count(Counter::PeersTried, u32::MAX);
    one.nodes(vec![1; 9]);
    one.nodes(vec![2; 9]);
    let all = told(vec![one, Batch::default()]);
    let [
        ToKeeper::Again(a),
        ToKeeper::Again(b),
        ToKeeper::Count(Counter::PeersTried, u32::MAX),
        ToKeeper::Nodes(nodes),
        ToKeeper::NodesWhole,
    ] = &all[..]
    else {
        panic!("{all:?}");
    };
    let met: Vec<_> = a.iter().chain(b.iter()).collect();
    let want = |n| (hash(n), if n == 3 { 2 } else { 1 });
    assert_eq!(met, (0..Again::MOST + 5).map(want).collect::<Vec<_>>());
    assert_eq!(nodes.bytes(), [2; 9]);
}

/// The keeper may be behind for as long as it likes.
#[test]
fn a_batch_that_waits_has_a_limit() {
    let mut batch = Batch::default();
    for n in 0..MOST + 10 {
        batch.met(hash(n));
    }
    batch.met(hash(0));
    assert_eq!(batch.again.len(), MOST);
    assert_eq!(batch.again[&hash(0)], 2);
    (0..70_000).for_each(|_| batch.met(hash(1)));
    assert_eq!(batch.again[&hash(1)], u16::MAX);
}
