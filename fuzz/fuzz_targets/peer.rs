//! What a peer sends during a fetch: the same end however it is cut up, memory that follows the bytes that came, and
//! only requests for pieces there are, each once. An input is a list of messages, right ones and others.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha1::{Digest, Sha1};
use sift_fuzz::Input;
use sift_wire::{
    id::InfoHash,
    peer::{Fault, Fetch, HashKind, PIECE, PeerId, Phase, Step},
};
use std::sync::LazyLock;

/// Dicts at the edges of a piece and of the window of requests, with their hashes.
static DICTS: LazyLock<Vec<(Vec<u8>, InfoHash)>> = LazyLock::new(|| {
    let sizes = [
        1,
        57,
        PIECE - 1,
        PIECE,
        PIECE + 1,
        3 * PIECE,
        31 * PIECE,
        40 * PIECE + 5,
    ];
    let made = sizes.into_iter().map(|size| {
        let dict: Vec<u8> = (0..size).map(|i| (i ^ i >> 8) as u8).collect();
        let hash = InfoHash(Sha1::digest(&dict).into());
        (dict, hash)
    });
    made.collect()
});
/// Room for a whole fetch of the largest one, and for more than Sift reads of what it has no use for.
const MOST: usize = 3 << 20;

/// An extended message.
fn extended(id: u8, body: &[&[u8]]) -> Vec<u8> {
    let body = body.concat();
    [&(body.len() as u32 + 2).to_be_bytes()[..], &[20, id], &body].concat()
}

fn data(dict: &[u8], n: usize) -> &[u8] {
    dict.chunks(PIECE).nth(n).unwrap_or(&[])
}

fn piece(dict: &[u8], n: usize) -> Vec<u8> {
    let head = format!("d8:msg_typei1e5:piecei{n}ee");
    extended(1, &[head.as_bytes(), data(dict, n)])
}

/// One entry of the list.
fn message(kind: u8, dict: &[u8], hash: &InfoHash, input: &mut Input) -> Option<Vec<u8>> {
    Some(match kind & 7 {
        0 => {
            let bits = [0, 0, 0, 0, 0, 0x10 | input.byte()?, 0, 0];
            [&b"\x13BitTorrent protocol"[..], &bits, &hash.0, &[2; 20]].concat()
        }
        1 => {
            let (id, size) = (input.byte()?, dict.len());
            let head = format!("d1:md11:ut_metadatai{id}ee13:metadata_sizei{size}ee");
            extended(0, &[head.as_bytes()])
        }
        2 => {
            let (from, count) = (usize::from(input.byte()?), usize::from(input.byte()?));
            let all = (from..from + count.min(41)).map(|n| piece(dict, n % 41));
            all.collect::<Vec<_>>().concat()
        }
        // A head from the input, with the bytes of a piece behind it
        3 => {
            let (n, len) = (usize::from(input.byte()?), input.byte()?);
            extended(1, &[input.take(len.into()), data(dict, n)])
        }
        4 | 5 => {
            let (id, len) = (input.byte()? % 3, input.number()?);
            extended(id, &[input.take(len.into())])
        }
        // Something of no use, as long as it says
        6 => {
            let (id, len) = (input.byte()?, u32::from(input.number()?) << 3);
            let mut m = [&(len + 1).to_be_bytes()[..], &[id]].concat();
            m.resize(m.len() + len as usize, 0);
            m
        }
        _ => {
            let len = input.byte()?;
            input.take(len.into()).to_vec()
        }
    })
}

/// The pieces these requests ask for, read without Sift's own parser.
fn requests(mut sent: &[u8]) -> Vec<usize> {
    let mut all = Vec::new();
    while let Some((len, rest)) = sent.split_first_chunk::<4>() {
        let (body, rest) = rest.split_at(u32::from_be_bytes(*len) as usize);
        let [20, theirs, body @ ..] = body else {
            panic!("no extended message");
        };
        assert!(*theirs != 0);
        let number = body.strip_prefix(b"d8:msg_typei0e5:piecei");
        let number = number.and_then(|n| n.strip_suffix(b"ee"));
        let number = std::str::from_utf8(number.expect("a request")).unwrap();
        all.push(number.parse().expect("a number"));
        sent = rest;
    }
    assert!(sent.is_empty());
    all
}

#[derive(PartialEq)]
enum End {
    Open(Phase, Option<u32>),
    Failed(Fault),
    Done,
}

/// Feeds a fetch in these portions, and says how it ended.
fn fetch<'a>(dict: &[u8], hash: InfoHash, portions: impl Iterator<Item = &'a [u8]>) -> End {
    let (mut fetch, hello) = Fetch::new(hash, &PeerId([1; 20]), 1 << 20);
    assert!(hello.len() == 98);
    let (mut fed, mut asked) = (0, Vec::new());
    for portion in portions {
        fed += portion.len();
        let step = fetch.receive(portion);
        assert!(fetch.held() <= 2 * fed);
        match step {
            Ok(Step::Wait | Step::Progress) => {}
            Ok(Step::Ask(sent)) => {
                let size = fetch.size().expect("known before anything is asked");
                for n in requests(&sent) {
                    assert!(n * PIECE < size as usize && !asked.contains(&n));
                    asked.push(n);
                }
                // A window of 32, and one more for each that was answered, with a head of 25 bytes at least
                assert!(asked.len() <= 32 + fed / 25);
            }
            Ok(Step::Done(got)) => {
                assert!(got.bytes() == dict && got.matched() == HashKind::V1);
                assert!(fetch.held() == 0 && fetch.phase() == Phase::Over);
                return End::Done;
            }
            Err(fault) => {
                assert!(fetch.held() == 0 && fetch.receive(&[]) == Err(Fault::Over));
                return End::Failed(fault);
            }
        }
    }
    End::Open(fetch.phase(), fetch.size())
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let Some(which) = input.byte() else {
        return;
    };
    let (dict, hash) = &DICTS[usize::from(which & 7)];
    let (mut sent, mut cuts) = (Vec::new(), vec![0]);
    while sent.len() <= MOST
        && let Some(kind) = input.byte()
        && let Some(message) = message(kind, dict, hash, &mut input)
    {
        sent.extend(message);
        if kind & 8 != 0 {
            // Before the end of the message as often as behind it
            let back = usize::from(kind >> 4) * 5;
            cuts.push(sent.len().saturating_sub(back).max(cuts[cuts.len() - 1]));
        }
    }
    cuts.push(sent.len());
    let portions = cuts.windows(2).map(|w| &sent[w[0]..w[1]]);
    let parts = fetch(dict, *hash, portions);
    let whole = fetch(dict, *hash, [&sent[..]].into_iter());
    assert!(parts == whole, "another end");
});
