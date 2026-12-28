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

const SEC: Duration = Duration::from_secs(1);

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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build();
    rt.unwrap().block_on(test)
}

/// Nobody asks it to stop.
fn go_on() -> Stopping {
    let (stop, stopping) = Stopping::when_told();
    std::mem::forget(stop);
    stopping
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
            run(judge(most), take, out, place, go_on()).await;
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
        run(judge(1 << 20), take, out, Where::Here, go_on()).await;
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
        let run = tokio::spawn(run(judge(1 << 20), take, out, Where::Here, go_on()));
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

/// SPEC 8.2: after a stop it reads for a bounded time. What is left is given up, which leaves no trace: no record, and no mark,
/// since nobody read it. While nobody asks it to stop each is read, however long that takes.
#[test]
fn after_a_stop_it_reads_for_a_moment_only() {
    assert_eq!((BEGIN, READ), (SEC, 2 * SEC));
    // How long a dict takes in ms, when the stop comes, how many of 20 are read then, and when it is over
    for (long, stop, read, over) in [
        (0, Some(0), 20, 0),
        // Begun at 0, 0.3, 0.6 and 0.9 s
        (300, Some(0), 4, 1200),
        (300, Some(3000), 14, 4200),
        // The one that is being read at the end of the second is still waited for, and at the end of the next no longer
        (1900, Some(0), 1, 1900),
        (2100, Some(0), 0, 2000),
        (1 << 30, Some(500), 0, 2500),
        (1900, None, 20, 38_000),
    ] {
        sift_net::sim::run(async {
            let began = tokio::time::Instant::now();
            let metadata = Metadata::new(&Budgets::default());
            let (out, mut frames) = Outbox::new(100, 1 << 20);
            let (give, take) = mpsc::channel(20);
            let mut ends = Vec::new();
            for n in 0..20 {
                // Every other one would be refused
                let name = ["plum", "quokkel"][n % 2];
                let (fetched, end) = torrent(&dict(&format!("{name} {n}")), &metadata);
                give.try_send(fetched).unwrap();
                ends.push(end);
            }
            drop(give);
            let (tell, stopping) = Stopping::when_told();
            let telling = tokio::spawn(async move {
                match stop {
                    Some(at) => tokio::time::sleep(Duration::from_millis(at)).await,
                    None => std::future::pending().await,
                }
                tell.send_replace(true);
                std::future::pending::<()>().await
            });
            let place = Where::Slow(Duration::from_millis(long));
            run(judge(1 << 20), take, out, place, stopping).await;
            let what = format!("{long} ms, stop at {stop:?}");
            assert_eq!(began.elapsed().as_millis(), over, "{what}");
            telling.abort();
            assert_eq!(metadata.used(), 0, "{what}");
            let ends: Vec<_> = ends.iter().map(|end| end()).collect();
            let given_up = |end: &Vec<End>| end[..] == [End::GivenUp];
            assert!(ends.iter().all(|end| end.len() == 1), "{what}");
            assert!(!ends[..read].iter().any(given_up), "{what}");
            assert!(ends[read..].iter().all(given_up), "{what}");
            let heard = heard(&mut frames);
            let marks = |m: &&ToKeeper| matches!(m, ToKeeper::Refused(_));
            let marks = heard.iter().filter(marks).count();
            assert_eq!(marks, read / 2 * 2, "{what}");
            assert_eq!(heard.len() - marks, read.div_ceil(2), "{what}");
        });
    }
}

/// The time counts from the stop, also when the keeper takes nothing at that moment.
#[test]
fn a_stop_is_noticed_while_the_keeper_is_slow() {
    sift_net::sim::run(async {
        let metadata = Metadata::new(&Budgets::default());
        // Room for one message
        let (out, mut frames) = Outbox::new(1, 1 << 20);
        let (give, take) = mpsc::channel(20);
        let mut ends = Vec::new();
        for n in 0..20 {
            let (fetched, end) = torrent(&dict(&format!("plum {n}")), &metadata);
            give.try_send(fetched).unwrap();
            ends.push(end);
        }
        drop(give);
        let (tell, stopping) = Stopping::when_told();
        let keeper = tokio::spawn(async move {
            tokio::time::sleep(SEC).await;
            tell.send_replace(true);
            tokio::time::sleep(3 * SEC / 2).await;
            while let Some((frame, _)) = frames.recv().await {
                drop(frame);
            }
        });
        run(judge(1 << 20), take, out, Where::Here, stopping).await;
        keeper.await.unwrap();
        // One was sent and one waited for its place. The others came too late
        let given_up = ends.iter().map(|end| end()[..] == [End::GivenUp]);
        let given_up: Vec<_> = given_up.collect();
        assert_eq!(given_up.iter().position(|given_up| *given_up), Some(2));
        assert!(given_up[2..].iter().all(|given_up| *given_up));
        assert_eq!(metadata.used(), 0);
    });
}

/// SPEC 4.1, 13: over any cap by one, a dict is refused whole and marked with both its hashes, and what is just within it is a
/// record. The names are all good, so it is the cap and not the filter.
#[test]
fn a_dict_over_any_cap_is_refused_and_marked() {
    use sift_core::info::{
        MAX_COMPONENT, MAX_DEPTH, MAX_EXTRA, MAX_FILES, MAX_NAME, MAX_OTHER_KEYS, MAX_PARTS,
    };
    let text = |s: &str| format!("{}:{s}", s.len());
    let torrent = |files: &[Vec<String>], name: &str, keys: &[String]| {
        // Sorted, and all of them before "files" or after "pieces"
        let list: String = files
            .iter()
            .map(|path| {
                let path: String = path.iter().map(|part| text(part)).collect();
                format!("d6:lengthi0e4:pathl{path}ee")
            })
            .collect();
        let others: String = keys.iter().map(|key| text(key) + "i1e").collect();
        let tail = format!("4:name{}12:piece lengthi16384e6:pieces0:", text(name));
        format!("d5:filesl{list}e{tail}{others}e").into_bytes()
    };
    let one = |parts: Vec<String>| vec![parts];
    let keys = |n: usize| (0..n).map(|n| format!("x{n:02}")).collect::<Vec<_>>();
    let a = |n: usize| "a".repeat(n);
    let plum = || vec![a(1)];
    // Each path has 32 parts of its own
    let parts = |n: usize| {
        let all = (0..n).map(|n| n.to_string()).collect::<Vec<_>>();
        all.chunks(MAX_DEPTH).map(<[_]>::to_vec).collect::<Vec<_>>()
    };
    let files = |n: usize| (0..n).map(|n| vec![n.to_string()]).collect::<Vec<_>>();
    type Make<'a> = &'a dyn Fn(usize) -> Vec<u8>;
    let cases: [(&str, usize, Make); 7] = [
        ("name", MAX_NAME, &|n| torrent(&one(plum()), &a(n), &[])),
        ("part", MAX_COMPONENT, &|n| {
            torrent(&one(vec![a(n)]), "plum", &[])
        }),
        ("depth", MAX_DEPTH, &|n| {
            torrent(&one(vec![a(1); n]), "plum", &[])
        }),
        ("key", MAX_EXTRA, &|n| {
            torrent(&one(plum()), "plum", &["x".repeat(n)])
        }),
        ("keys", MAX_OTHER_KEYS, &|n| {
            torrent(&one(plum()), "plum", &keys(n))
        }),
        ("files", MAX_FILES, &|n| torrent(&files(n), "plum", &[])),
        ("parts", MAX_PARTS, &|n| torrent(&parts(n), "plum", &[])),
    ];
    let mut judge = judge(16 << 20);
    let metadata = Metadata::new(&Budgets::default());
    let mut read = |dict: &[u8]| {
        let hash = InfoHash(Sha1::digest(dict).into());
        let verified = fetched(dict, hash);
        let room = metadata.hold(1).unwrap();
        let judged = judge.judge(&verified, &room);
        assert!(judged.marks == Mark::both(&key(), &verified));
        judged.record.is_some()
    };
    for (what, most, make) in cases {
        assert!(read(&make(most)), "{what}");
        assert!(!read(&make(most + 1)), "{what}");
    }
}

/// SPEC 4.4: as a sum over a thousand refused torrents, with nothing said of the last few.
#[test]
fn why_torrents_were_refused_is_told_of_many_together() {
    let mut sums = Sums::default();
    let mut after = |torrents: u32, all| {
        let told = (0..torrents).map(|_| sums.after(all));
        let told: Vec<_> = told.collect();
        assert!(told[..told.len() - 1].iter().all(Option::is_none));
        told[told.len() - 1]
    };
    assert_eq!(MANY, 1000);
    assert_eq!(after(999, [3, 1]), None);
    assert_eq!(after(1, [4, 1]), Some([4, 1]));
    assert_eq!(after(999, [9, 1]), None);
    assert_eq!(after(1, [9, 1]), Some([5, 0]));
    assert_eq!(after(1000, [9, 1]), Some([0, 0]));
}

/// The same through the whole stage: no number comes behind any mark but the last of each thousand torrents.
#[test]
fn no_count_stands_beside_a_single_refusal() {
    let unreadable = |n: u32| {
        let name = [&b"pl\xf6m "[..], format!("{n:04}").as_bytes()].concat();
        let head = [b"d6:lengthi5e4:name9:", &name[..]].concat();
        [
            &head[..],
            b"12:piece lengthi16384e6:pieces20:",
            &[b'p'; 20],
            b"e",
        ]
        .concat()
    };
    block_on(async {
        let metadata = Metadata::new(&Budgets::default());
        let (out, mut frames) = Outbox::new(10_000, 32 << 20);
        let (give, take) = mpsc::channel(3000);
        for n in 0..2500 {
            // Every tenth has a name that is no UTF-8. In between is one that is kept
            let dict = match n % 10 {
                0 => unreadable(n),
                1 => dict(&format!("plum {n:04}")),
                _ => dict(&format!("quokkel {n:04}")),
            };
            give.try_send(torrent(&dict, &metadata).0).unwrap();
        }
        drop(give);
        run(judge(1 << 20), take, out, Where::Here, go_on()).await;
        let (mut marks, mut counts) = (0, Vec::new());
        for message in heard(&mut frames) {
            match message {
                ToKeeper::Refused(_) => marks += 1,
                ToKeeper::Count(counter, sum) => counts.push((marks, counter, sum)),
                ToKeeper::Record(..) => {}
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(marks, 2 * 2250);
        let unreadable = |at, sum| (at, Counter::Unreadable, sum);
        // Of 10 torrents 9 are refused, so the thousandth is in the 112th ten
        assert_eq!(counts, [unreadable(2000, 112), unreadable(4000, 111)]);
    });
}
