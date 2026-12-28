use super::*;
use crate::files::tests::Dir;
use sift_core::{record::Hashes, testkit};
use sift_store::records::MAX_WAITING;
use sift_wire::id::InfoHash;
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

/// A clock that is set by hand, and what the writer said.
#[derive(Clone)]
struct Bench {
    seconds: Arc<AtomicU64>,
    said: Arc<Mutex<Vec<Event>>>,
    failed: Arc<Mutex<Option<files::Error>>>,
    /// Is called whenever the writer asks for the time, which it does before each commit and each file.
    looks: Arc<Mutex<Option<Look>>>,
    /// What the keeper knows as refused, and what the writer refused itself.
    known: Arc<Mutex<Vec<InfoHash>>>,
    refused: Arc<Mutex<Vec<Hashes>>>,
    /// Is called whenever the writer asks whether a torrent was refused before.
    asked: Arc<Mutex<Option<Look>>>,
    /// Is called when the marks of the writer are to be saved.
    rest: Arc<Mutex<Option<Look>>>,
}

type Look = Box<dyn FnMut() + Send>;

impl Bench {
    fn new() -> Bench {
        Bench {
            seconds: Arc::default(),
            said: Arc::default(),
            failed: Arc::default(),
            looks: Arc::default(),
            known: Arc::default(),
            refused: Arc::default(),
            asked: Arc::default(),
            rest: Arc::default(),
        }
    }

    fn work(&self, dir: &Dir) -> Work<Bench> {
        let data = Arc::new(Data::open(&dir.0).unwrap());
        let (records, _) = Records::open(&data, None, self.now()).unwrap();
        Work {
            writer: Writer {
                records,
                sieve: sieve(),
                data,
                around: self.clone(),
            },
            queue: Queue::default(),
            failing: Failing::default(),
            nodes: None,
            wrote: None,
            nodes_fail: false,
            index: None,
        }
    }
}

impl Around for Bench {
    fn now(&self) -> Now {
        if let Some(look) = &mut *self.looks.lock().unwrap() {
            look();
        }
        let running = Duration::from_secs(self.seconds.load(Ordering::Relaxed));
        Now {
            wall: at(running.as_secs()),
            running,
        }
    }

    fn log(&self, event: Event) {
        self.said.lock().unwrap().push(event);
    }

    fn failed(&self, why: files::Error) {
        self.failed.lock().unwrap().get_or_insert(why);
    }

    fn knows_as_refused(&self, hashes: &Hashes) -> bool {
        if let Some(asked) = &mut *self.asked.lock().unwrap() {
            asked();
        }
        self.known.lock().unwrap().contains(&hashes.key())
    }

    fn bar(&self, hashes: &Hashes) {
        self.refused.lock().unwrap().push(*hashes);
    }

    fn save_the_rest(&self) {
        if let Some(rest) = &mut *self.rest.lock().unwrap() {
            rest();
        }
    }
}

/// It refuses one invented word.
fn sieve() -> Sieve {
    let rules = sift_filter::rules::RuleSet::load(&crate::testkit::rule_set(1), sift_core::VERSION);
    Sieve::new(Arc::new(rules.unwrap()))
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
}

fn hash(n: u32) -> InfoHash {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&n.to_le_bytes());
    InfoHash(out)
}

/// With `len` bytes of text that is all different, so that it does not shrink.
fn torrent(n: u32, len: usize) -> Record {
    let mut record = testkit::record("plum", n + 1);
    if len > 0 {
        let mut state = u64::from(n) + 1;
        let mut letter = || {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            char::from(b'0' + (state >> 58) as u8)
        };
        let files = (0..len.div_ceil(1000)).map(|_| sift_core::record::File {
            path: (0..1000)
                .map(|_| letter())
                .collect::<String>()
                .replace(['/', '\\'], "x"),
            ..record.files[0].clone()
        });
        record = testkit::torrent("plum", files.collect());
    }
    record.hashes = Hashes::V1(hash(n));
    record
}

const MET: Met = Met { nodes: 3, peers: 8 };

fn never() -> bool {
    false
}

/// Times, nodes and peers of each that is in the store.
fn held(dir: &Dir) -> Vec<(u32, u32, u32, u64)> {
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let now = Bench::new().now();
    let (records, _) = Records::open(&data, None, now).unwrap();
    let shelf = records.shelf().snapshot().unwrap();
    let mut all = Vec::new();
    for n in 0..100 {
        if let Some(id) = shelf.id(&hash(n)).unwrap() {
            let seen = shelf.seen(id).unwrap().unwrap();
            all.push((n, seen.times, seen.nodes, seen.last - 1_800_000_000));
        }
    }
    all
}

/// It has a thread of its own, begun and ended with this one.
#[test]
fn the_index_follows_the_store_and_is_heard() {
    let dir = Dir::new("storing-index");
    let bench = Bench::new();
    let run = |wait_for: Option<Event>| {
        let work = bench.work(&dir);
        let (queue, writer) = (work.queue, work.writer);
        queue.begin();
        for n in 0..3 {
            queue.record(torrent(n, 0), MET, at(5), never);
        }
        thread::scope(|scope| {
            scope.spawn(|| writer.run(&queue));
            let began = Instant::now();
            let said = |e| bench.said.lock().unwrap().contains(&e);
            // Judged only once the writer can end, or a failure would wait for it for good
            while !wait_for.is_none_or(said) && began.elapsed().as_secs() < 30 {
                thread::sleep(MOMENT);
            }
            queue.close(Duration::from_secs(5), Instant::now());
            assert!(wait_for.is_none_or(said));
        });
    };
    use crate::index::{State, Why};
    run(Some(Event::IndexMade(Why::None)));
    // The next one goes on with that index, and takes over what the last run left at the end
    bench.said.lock().unwrap().clear();
    run(None);
    assert_eq!(*bench.said.lock().unwrap(), []);
    let work = bench.work(&dir);
    let index = work.writer.records.index().unwrap();
    let began = Instant::now();
    while index.state() != State::Ready {
        assert!(began.elapsed() < Duration::from_secs(60));
        thread::sleep(MOMENT);
    }
    assert_eq!(index.news(), []);
    let found = index.index().unwrap().find("plum", 10).unwrap();
    assert_eq!(found.len(), 3);
    // What it says that it has, the store does not tell again
    let mut work = work;
    let mark = work.writer.records.shelf().snapshot().unwrap().mark();
    work.writer.records.delete(hash(1));
    work.writer.records.commit(bench.now()).unwrap();
    index.purge().unwrap();
    while index.purged() != Some(crate::index::Purge::Done) {
        assert!(began.elapsed() < Duration::from_secs(60));
        thread::sleep(MOMENT);
    }
    work.index = Some(index);
    assert!(work.tick());
    work.last(Instant::now());
    let shelf = work.writer.records.shelf().snapshot().unwrap();
    assert_eq!(shelf.changed(&mark.unwrap(), None, 9), Ok(None));
    assert_eq!(*bench.failed.lock().unwrap(), None);
}

/// Such as when another one has it already.
#[test]
fn without_an_index_the_store_is_written_all_the_same() {
    let dir = Dir::new("storing-no-index");
    let bench = Bench::new();
    let work = bench.work(&dir);
    let other = work.writer.records.index().unwrap();
    work.queue.begin();
    work.queue.record(torrent(1, 0), MET, at(5), never);
    work.queue.close(Duration::from_secs(5), Instant::now());
    let queue = work.queue.clone();
    work.writer.run(&queue);
    assert!(other.stop(Duration::from_secs(60)));
    let said = bench.said.lock().unwrap().clone();
    assert_eq!(said, [Event::IndexNotSaved(io::ErrorKind::AlreadyExists)]);
    assert_eq!(held(&dir).len(), 1);
}

#[test]
fn what_was_handed_over_is_there_at_the_end_with_what_was_seen_of_it() {
    let dir = Dir::new("storing");
    let bench = Bench::new();
    let work = bench.work(&dir);
    let queue = work.queue.clone();
    queue.begin();
    queue.record(torrent(1, 0), MET, at(5), never);
    queue.record(torrent(2, 0), MET, at(6), never);
    // The third is not there: deleted in the meantime, or taken for stored by the crawler's filter by mistake
    let again = Again::new(vec![(hash(1), 7), (hash(3), 1)]).unwrap();
    queue.again(again, at(9), never);
    queue.nodes(b"one".to_vec());
    queue.nodes(b"two".to_vec());
    queue.close(Duration::from_secs(60), Instant::now());
    work.writer.run(&queue);
    queue.wait(Duration::from_secs(600));
    assert_eq!(held(&dir), [(1, 10, 3, 9), (2, 3, 3, 6)]);
    assert_eq!(fs::read(dir.0.join("nodes.bin")).unwrap(), b"two");
    // Nothing of what came of a torrent is said. That there is a new index comes in time or not
    let made = Event::IndexMade(crate::index::Why::None);
    assert!(bench.said.lock().unwrap().iter().all(|e| *e == made));
    assert_eq!(*bench.failed.lock().unwrap(), None);
    // Too late for that one, and nobody waits
    queue.record(torrent(4, 0), MET, at(9), never);
    assert_eq!(held(&dir).len(), 2);
}

/// More than the store takes at once is committed in between, and nothing is left out.
#[test]
fn a_store_that_is_full_is_committed_and_given_the_same_again() {
    let dir = Dir::new("storing-full");
    let mut work = Bench::new().work(&dir);
    assert!(work.take(Job::Record(Box::new(torrent(0, 0)), MET, at(1))));
    // Small ones, which are much quicker to make than 16 MiB of records
    let again = || Again::new(vec![(hash(0), 1); 1024]).unwrap();
    let lots = MAX_WAITING / 256 / 1024;
    for _ in 0..lots + 2 {
        assert!(work.take(Job::Again(again(), at(1))));
    }
    assert!(work.take(Job::Record(Box::new(torrent(1, 0)), MET, at(1))));
    work.last(Instant::now() + Duration::from_secs(60));
    drop(work);
    let times = 3 + 1024 * (lots as u32 + 2);
    assert_eq!(held(&dir), [(0, times, 3, 1), (1, 3, 3, 1)]);
}

/// A record with a short path can have much text elsewhere: names of keys, the publisher.
#[test]
fn all_text_of_a_record_counts() {
    let bare = torrent(1, 0);
    let text = || "x".repeat(512);
    let full = Record {
        source: Some(text()),
        publisher: Some(text()),
        publisher_url: Some(text()),
        other_keys: (0..16).map(|_| text()).collect(),
        ..bare.clone()
    };
    assert!(weight(&full) >= weight(&bare) + 19 * 512 + 16 * size_of::<String>());
    let queue = Queue::default();
    for _ in 0..10_000 {
        queue.record(full.clone(), MET, at(1), || true);
    }
    let waiting = queue.with(|waiting, _| waiting.jobs.len());
    assert!(waiting * 19 * 512 < BYTES, "{waiting}");
}

/// One waits at most, the newest, and it is there also when Sift ends with a full queue.
#[test]
fn the_last_node_cache_is_never_left_out() {
    let queue = Queue::default();
    let large = torrent(1, 4 << 20);
    queue.nodes(b"one".to_vec());
    for _ in 0..40 {
        queue.record(large.clone(), MET, at(1), || true);
    }
    queue.nodes(b"two".to_vec());
    queue.with(|waiting, _| {
        let nodes = waiting.jobs.iter().filter_map(|(job, _)| match job {
            Job::Nodes(bytes) => Some(&bytes[..]),
            _ => None,
        });
        assert_eq!(nodes.collect::<Vec<_>>(), [b"two"]);
    });
}

/// The reader of the pipe goes on while there is room, waits then, and does not when Sift ends.
#[test]
fn the_queue_has_an_end_and_whoever_ends_does_not_wait_for_it() {
    let queue = Queue::default();
    let large = Arc::new(torrent(1, 4 << 20));
    let fill = || {
        let before = queue.with(|waiting, _| waiting.jobs.len());
        queue.record(Record::clone(&large), MET, at(1), || true);
        queue.with(|waiting, _| (waiting.jobs.len() > before, waiting.bytes))
    };
    let taken: Vec<_> = std::iter::repeat_with(fill).take(40).collect();
    let fits = taken.iter().take_while(|(taken, _)| *taken).count();
    assert!((10..20).contains(&fits), "{fits}");
    assert!(taken.iter().all(|(_, bytes)| *bytes <= BYTES));
    assert!(taken[fits..].iter().all(|(taken, _)| !taken));

    // Without an end to come it waits, and goes on as soon as there is room
    let (waits, asked) = (queue.clone(), Arc::new(AtomicU64::new(0)));
    let (ask, one) = (asked.clone(), large.clone());
    let pushing = thread::spawn(move || {
        waits.record(Record::clone(&one), MET, at(1), || {
            ask.fetch_add(1, Ordering::Relaxed);
            false
        });
    });
    while asked.load(Ordering::Relaxed) < 2 {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!pushing.is_finished());
    assert!(matches!(queue.next(LOOK), Ok(Some(Job::Record(..)))));
    pushing.join().unwrap();
    // And when the writer gave up
    let waits = queue.clone();
    let pushing = thread::spawn(move || {
        (0..40).for_each(|_| waits.record(Record::clone(&large), MET, at(1), never));
    });
    queue.over();
    pushing.join().unwrap();
    queue.with(|waiting, _| assert!(waiting.jobs.is_empty() && waiting.bytes == 0));
}

fn disk() -> files::Error {
    files::Error::Io("store.redb", io::ErrorKind::StorageFull)
}

/// SPEC 4.9, by the same rule as for refusals.
#[test]
fn a_disk_that_takes_nothing_for_a_minute_ends_it() {
    let dir = Dir::new("storing-fails");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let mut after = |seconds, done| {
        bench.seconds.store(seconds, Ordering::Relaxed);
        work.after(done, bench.now())
    };
    assert!(after(1, Ok(())));
    assert!(after(10, Err(disk())));
    assert!(after(60, Err(disk())));
    assert!(after(61, Ok(())));
    assert!(after(70, Err(disk())));
    assert!(after(129, Err(disk())));
    assert_eq!(*bench.failed.lock().unwrap(), None);
    assert!(!after(130, Err(disk())));
    assert_eq!(*bench.failed.lock().unwrap(), Some(disk()));
    let kind = io::ErrorKind::StorageFull;
    let said = [
        Event::StoreNotSaved(kind),
        Event::StoreSavedAgain,
        Event::StoreNotSaved(kind),
    ];
    assert_eq!(*bench.said.lock().unwrap(), said);
}

/// Sift says so when what was found last is lost, and not when a file was only held for a moment.
#[test]
fn a_last_commit_that_fails_is_told_when_the_time_is_up() {
    let dir = Dir::new("storing-last");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let mut tries = |limit: Duration, works_at: u32| {
        let mut n = 0;
        work.commit_by(Instant::now() + limit, |_, _| {
            n += 1;
            if n == works_at {
                Ok(Done::default())
            } else {
                Err(disk())
            }
        });
        (n, bench.failed.lock().unwrap().take())
    };
    assert_eq!(tries(Duration::ZERO, 1), (1, None));
    assert_eq!(tries(Duration::from_secs(120), 3), (3, None));
    assert_eq!(tries(Duration::ZERO, 3), (1, Some(disk())));
    let (n, failed) = tries(4 * MOMENT, 1000);
    assert!((1..=4).contains(&n) && failed == Some(disk()), "{n}");
}

type Way = dyn Fn(&mut Work<Bench>, &Bench);

/// Wherever the store is committed, damage that was put right is told once, and is gone after that.
#[test]
fn each_way_to_a_commit_tells_of_damage_once() {
    fn full(work: &mut Work<Bench>) {
        for _ in 0..=MAX_WAITING / 256 / 1024 {
            let again = Again::new(vec![(hash(0), 1); 1024]).unwrap();
            assert!(work.take(Job::Again(again, at(1))));
        }
    }
    let ways: [&Way; 3] = [
        &|work, _| full(work),
        &|work, bench| {
            bench.seconds.fetch_add(20, Ordering::Relaxed);
            assert!(work.tick());
        },
        &|work, _| work.last(Instant::now()),
    ];
    for (n, way) in ways.into_iter().enumerate() {
        let dir = Dir::new(&format!("storing-mends-{n}"));
        let bench = Bench::new();
        let met = |work: &mut Work<Bench>, n| {
            assert!(work.take(Job::Record(Box::new(torrent(n, 0)), MET, at(1))));
        };
        let mut work = bench.work(&dir);
        (0..3).for_each(|n| met(&mut work, n));
        work.last(Instant::now());
        drop(work);
        let mut how = fs::OpenOptions::new();
        let file = how.read(true).write(true).open(dir.0.join("store.redb"));
        crate::records::tests::lose(file.unwrap(), hash(1));
        let mut work = bench.work(&dir);
        met(&mut work, 1);
        way(&mut work, &bench);
        assert_eq!(*bench.said.lock().unwrap(), [Event::StoreMended], "{n}");
        // The next ones find nothing wrong, the last one among them
        met(&mut work, 5);
        way(&mut work, &bench);
        met(&mut work, 6);
        work.last(Instant::now());
        assert_eq!(bench.said.lock().unwrap().len(), 1, "{n}");
        drop(work);
        let there: Vec<_> = held(&dir).iter().map(|t| t.0).collect();
        assert_eq!(there, [0, 1, 2, 5, 6]);
    }
}

/// SPEC 8.2: at the end the store is saved, and then the node cache.
#[test]
fn the_store_is_saved_before_the_node_cache() {
    let dir = Dir::new("storing-order");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    assert!(work.take(Job::Record(Box::new(torrent(1, 0)), MET, at(1))));
    assert!(work.take(Job::Nodes(b"plum".to_vec())));
    let nodes = dir.0.join("nodes.bin");
    // Whoever writes a file asks for the time first: once for the store and once for the cache
    let there = Arc::new(Mutex::new(Vec::new()));
    let (seen, file) = (there.clone(), nodes.clone());
    let look = move || seen.lock().unwrap().push(file.exists());
    *bench.looks.lock().unwrap() = Some(Box::new(look));
    work.last(Instant::now());
    assert_eq!(*there.lock().unwrap(), [false, false]);
    assert!(nodes.exists());
    drop(work);
    assert_eq!(held(&dir).len(), 1);
}

/// It is read by the next start only, so once in five minutes is enough.
#[test]
fn the_node_cache_is_written_now_and_then_and_a_failure_ends_nothing() {
    let dir = Dir::new("storing-nodes");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let there = || fs::read(dir.0.join("nodes.bin")).ok();
    let mut tick = |seconds, nodes: &[u8]| {
        bench.seconds.store(seconds, Ordering::Relaxed);
        assert!(work.take(Job::Nodes(nodes.to_vec())) && work.tick());
        there()
    };
    assert_eq!(tick(1, b"one"), Some(b"one".to_vec()));
    assert_eq!(tick(300, b"two"), Some(b"one".to_vec()));
    assert_eq!(tick(301, b"three"), Some(b"three".to_vec()));
    // Something is in the way
    let way = dir.0.join("nodes.bin.tmp");
    fs::create_dir(&way).unwrap();
    assert_eq!(tick(700, b"four"), Some(b"three".to_vec()));
    assert_eq!(tick(1100, b"five"), Some(b"three".to_vec()));
    fs::remove_dir(&way).unwrap();
    assert_eq!(tick(1500, b"six"), Some(b"six".to_vec()));
    let said = bench.said.lock().unwrap();
    assert!(
        matches!(
            said[..],
            [
                Event::NotSaved(Kept::Nodes, _),
                Event::SavedAgain(Kept::Nodes)
            ]
        ),
        "{said:?}"
    );
    assert_eq!(*bench.failed.lock().unwrap(), None);
}

/// Everything in the folder, by name.
fn files(dir: &Dir) -> Vec<(String, Vec<u8>)> {
    let read = |name: String| (name.clone(), fs::read(dir.0.join(name)).unwrap());
    dir.names().into_iter().map(read).collect()
}

/// SPEC 4.1, 15: nothing is written before the filter ran. The writer asks for what was refused before right after the filter,
/// and right before the store; at that moment the disk is as it was, and nothing waits. A torrent that the filter refuses does
/// not come as far, and is told to whoever marks it.
#[test]
fn nothing_is_written_before_the_filter_ran() {
    let dir = Dir::new("storing-filter");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    // Windows gives the bytes to nobody while the store is open, so there it is the length and the time only
    let store = dir.0.join("store.redb");
    let look = move || {
        let about = fs::metadata(&store).unwrap();
        (
            fs::read(&store).ok(),
            about.len(),
            about.modified().unwrap(),
        )
    };
    let before = look();
    let asks = Arc::new(Mutex::new(Vec::new()));
    let seen = asks.clone();
    *bench.asked.lock().unwrap() = Some(Box::new(move || {
        seen.lock().unwrap().push(look());
    }));
    let word = |n| Record {
        publisher: Some("vel quokkel".into()),
        ..torrent(n, 0)
    };
    let hand = |work: &mut Work<Bench>, record| {
        assert!(work.take(Job::Record(Box::new(record), MET, at(1))));
        let asked = std::mem::take(&mut *asks.lock().unwrap());
        (asked, work.writer.records.waits())
    };
    assert_eq!(hand(&mut work, word(1)), (vec![], false));
    assert_eq!(*bench.refused.lock().unwrap(), [word(1).hashes]);
    assert_eq!(hand(&mut work, torrent(2, 0)), (vec![before], true));
    assert_eq!(hand(&mut work, word(3)), (vec![], true));
    work.last(Instant::now() + Duration::from_secs(60));
    drop(work);
    assert_eq!(held(&dir), [(2, 3, 3, 1)]);
    assert!(files(&dir).iter().all(|(_, bytes)| !has(bytes, b"quokkel")));
    assert!(files(&dir).iter().any(|(_, bytes)| has(bytes, b"plum")));
    // Not a word of it
    assert!(bench.said.lock().unwrap().is_empty());
}

fn has(bytes: &[u8], what: &[u8]) -> bool {
    bytes.windows(what.len()).any(|w| w == what)
}

/// The refusal of a hash can arrive while its record waits: for its turn, or for room in a store whose disk is full. What is in
/// the store stays there, whatever a crawler says later.
#[test]
fn a_refusal_that_comes_while_the_record_waits_still_counts() {
    let dir = Dir::new("storing-later");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let queue = work.queue.clone();
    for n in [1, 2] {
        queue.record(torrent(n, 0), MET, at(1), never);
    }
    bench.known.lock().unwrap().push(hash(1));
    for _ in 0..2 {
        let Ok(Some(job)) = queue.next(LOOK) else {
            panic!("nothing waits");
        };
        assert!(work.take(job));
    }
    // Fills what may wait, and the refusal comes with the commit that makes room
    let once = Sighting {
        times: 1,
        nodes: 0,
        peers: None,
    };
    while work.writer.records.sight(hash(2), once, at(1)).is_ok() {}
    let known = bench.known.clone();
    *bench.looks.lock().unwrap() = Some(Box::new(move || {
        known.lock().unwrap().extend([hash(2), hash(3)]);
    }));
    assert!(work.take(Job::Record(Box::new(torrent(3, 0)), MET, at(1))));
    assert!(work.take(Job::Record(Box::new(torrent(4, 0)), MET, at(1))));
    work.last(Instant::now() + Duration::from_secs(60));
    drop(work);
    let there: Vec<u32> = held(&dir).iter().map(|t| t.0).collect();
    assert_eq!(there, [2, 4]);
    // It was not this filter that refused them
    assert!(bench.refused.lock().unwrap().is_empty());
}

/// SPEC 8.2: 64 MiB of records that are slow to filter would keep Sift from ending, and a system that shuts down does not wait.
/// What is left out is neither stored nor marked, since nobody read it.
#[test]
fn when_the_time_is_over_no_record_is_begun_with() {
    let dir = Dir::new("storing-late");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let word = |n| Record {
        source: Some("quokkel".into()),
        ..torrent(n, 0)
    };
    for n in [1, 3, 5] {
        work.queue.record(torrent(n, 0), MET, at(1), never);
        work.queue.record(word(n + 1), MET, at(1), never);
    }
    let queue = work.queue.clone();
    let mut next = || {
        let Ok(Some(job)) = queue.next(LOOK) else {
            panic!("nothing waits");
        };
        assert!(work.take(job));
        bench.refused.lock().unwrap().len()
    };
    assert_eq!([next(), next()], [0, 1]);
    // However little time is left, it goes on for a second
    queue.close(Duration::ZERO, Instant::now());
    let left = |waiting: &Waiting| waiting.late.unwrap() - waiting.end.unwrap();
    let more = queue.with(|waiting, _| left(&waiting));
    assert!(more >= FILTER && more < 2 * FILTER, "{more:?}");
    assert_eq!([next(), next()], [1, 2]);
    queue.with(|mut waiting, _| waiting.late = Some(Instant::now()));
    assert_eq!([next(), next()], [2, 2]);
    work.last(Instant::now() + Duration::from_secs(60));
    drop(work);
    let there: Vec<u32> = held(&dir).iter().map(|t| t.0).collect();
    assert_eq!(there, [1, 3]);
    // With more time than that it goes on for as long
    let queue = Queue::default();
    queue.close(Duration::from_secs(9), Instant::now());
    assert_eq!(queue.with(|waiting, _| left(&waiting)), Duration::ZERO);
}

/// SPEC 8.2: what was found before the end is safe before the writer begins with what waits, which can take seconds. When
/// Windows shuts down there may be no later commit.
#[test]
fn at_the_end_it_commits_before_it_filters_what_waits() {
    let dir = Dir::new("storing-first");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    assert!(work.take(Job::Record(Box::new(torrent(1, 0)), MET, at(1))));
    let counts = Arc::new(Mutex::new(Vec::new()));
    for hook in [&bench.asked, &bench.rest] {
        let (shelf, seen) = (work.writer.records.shelf(), counts.clone());
        *hook.lock().unwrap() = Some(Box::new(move || {
            let count = shelf.snapshot().unwrap().count().unwrap();
            seen.lock().unwrap().push(count);
        }));
    }
    let queue = work.queue.clone();
    for n in [2, 3] {
        queue.record(torrent(n, 0), MET, at(1), never);
    }
    queue.close(Duration::from_secs(60), Instant::now());
    work.run();
    drop(work);
    // They hold the file open
    *bench.asked.lock().unwrap() = None;
    *bench.rest.lock().unwrap() = None;
    // Once, and not before each. Then all of it, and the marks of what was refused meanwhile
    assert_eq!(*counts.lock().unwrap(), [1, 1, 3]);
    // Those do not wait for the index, which can take what is left of the time and loses nothing
    let source = include_str!("../storing.rs");
    let at = |what| source.find(what).unwrap();
    assert!(at("around.save_the_rest();") < at("index.stop("));
    assert_eq!(held(&dir).len(), 3);
}

/// A disk that fails for a moment does not send the writer on to what waits, with what was found still in memory only. One
/// that fails until the time is up ends the filtering: what waits could not be stored either.
#[test]
fn the_first_commit_at_the_end_is_tried_again_too() {
    for (breaks, limit, asked, stored) in [(2, 60, vec![1], 2), (u32::MAX, 0, vec![], 0)] {
        let dir = Dir::new(&format!("storing-again-{limit}"));
        let bench = Bench::new();
        let mut work = bench.work(&dir);
        assert!(work.take(Job::Record(Box::new(torrent(1, 0)), MET, at(1))));
        work.writer.records.breaks = breaks;
        let counts = Arc::new(Mutex::new(Vec::new()));
        let (shelf, seen) = (work.writer.records.shelf(), counts.clone());
        *bench.asked.lock().unwrap() = Some(Box::new(move || {
            let count = shelf.snapshot().unwrap().count().unwrap();
            seen.lock().unwrap().push(count);
        }));
        let queue = work.queue.clone();
        queue.record(torrent(2, 0), MET, at(1), never);
        queue.close(Duration::from_secs(limit), Instant::now());
        let before = testkit::wiped();
        work.run();
        drop(work);
        *bench.asked.lock().unwrap() = None;
        assert_eq!(*counts.lock().unwrap(), asked);
        assert_eq!(held(&dir).len(), stored);
        let gave_up = stored == 0;
        assert_eq!(testkit::wiped() - before, usize::from(gave_up));
        assert_eq!(bench.failed.lock().unwrap().is_some(), gave_up);
    }
}

/// SPEC 4.1, 8.2: of a record that is not stored no text stays in memory, for whatever reason it is not.
#[test]
fn a_record_that_is_not_stored_is_wiped() {
    let dir = Dir::new("storing-wipes");
    let bench = Bench::new();
    let mut work = bench.work(&dir);
    let queue = work.queue.clone();
    let wiped = |then: &mut dyn FnMut()| {
        let before = testkit::wiped();
        then();
        testkit::wiped() - before
    };
    let job = |record| Job::Record(Box::new(record), MET, at(1));
    let bad = Record {
        source: Some("quokkel".into()),
        ..torrent(1, 0)
    };
    bench.known.lock().unwrap().push(hash(2));
    assert_eq!(wiped(&mut || assert!(work.take(job(bad.clone())))), 1);
    assert_eq!(wiped(&mut || assert!(work.take(job(torrent(2, 0))))), 1);
    assert_eq!(wiped(&mut || assert!(work.take(job(torrent(3, 0))))), 0);
    // Not one that a torrent can have
    let odd = Record {
        piece_length: 0,
        ..torrent(3, 0)
    };
    assert_eq!(wiped(&mut || assert!(work.take(job(odd.clone())))), 1);
    // No room, and Sift ends
    let give = |n| queue.record(torrent(n, 0), MET, at(1), || true);
    assert_eq!(wiped(&mut || (4..7).for_each(give)), 0);
    queue.with(|mut waiting, _| waiting.bytes += BYTES);
    assert_eq!(wiped(&mut || give(7)), 1);
    queue.with(|mut waiting, _| waiting.bytes -= BYTES);
    // Too late: for one that waits, and for one that comes
    queue.close(Duration::ZERO, Instant::now());
    queue.with(|mut waiting, _| waiting.late = Some(Instant::now()));
    assert_eq!(wiped(&mut || give(8)), 1);
    let Ok(Some(late)) = queue.next(LOOK) else {
        panic!("nothing waits");
    };
    let mut late = Some(late);
    assert_eq!(wiped(&mut || assert!(work.take(late.take().unwrap()))), 1);
    // The disk is full until the time is up
    let once = Sighting {
        times: 1,
        nodes: 0,
        peers: None,
    };
    queue.with(|mut waiting, _| waiting.late = None);
    work.writer.records.breaks = u32::MAX;
    while work.writer.records.sight(hash(3), once, at(1)).is_ok() {}
    assert_eq!(wiped(&mut || assert!(!work.take(job(torrent(10, 0))))), 1);
    // The writer has ended, with two that wait
    assert_eq!(wiped(&mut || queue.over()), 2);
    assert_eq!(wiped(&mut || give(9)), 1);
}
