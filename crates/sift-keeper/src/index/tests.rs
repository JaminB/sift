use super::*;
use crate::{
    deny::Now,
    files::tests::{Dir, link, loosen},
    records::Records,
};
use sift_core::{
    record::{Hashes, Record},
    testkit,
};
use sift_store::records::{Id, Sighting};
use sift_wire::id::InfoHash;
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader},
    process::{Command, Output, Stdio},
    time::{Instant, UNIX_EPOCH},
};

const ONCE: Sighting = Sighting {
    times: 1,
    nodes: 1,
    peers: None,
};

/// For a stop that is to come to its end.
const LONG: Duration = Duration::from_secs(60);

fn at(running: u64) -> Now {
    Now {
        wall: UNIX_EPOCH + Duration::from_secs(1_800_000_000 + running),
        running: Duration::from_secs(running),
    }
}

fn hash(n: u32) -> InfoHash {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&n.to_le_bytes());
    InfoHash(out)
}

fn torrent(n: u32) -> Record {
    let mut r = testkit::record(&format!("Wobbegong w{n} Zither.mkv"), n);
    r.hashes = Hashes::V1(hash(n));
    r
}

fn store(dir: &Dir, torrents: std::ops::Range<u32>) -> Records {
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let (mut records, _) = Records::open(&data, None, at(0)).unwrap();
    add(&mut records, torrents);
    records
}

fn add(records: &mut Records, torrents: std::ops::Range<u32>) {
    for n in torrents {
        records.add(&torrent(n), ONCE, at(0).wall).unwrap();
    }
    records.commit(at(0)).unwrap();
}

fn worker(dir: &Dir, records: &Records) -> Worker {
    let mut worker = Worker::new(&dir.0, records.shelf());
    worker.look_back();
    worker
}

fn news(worker: &Worker) -> Vec<Event> {
    std::mem::take(&mut lock(&worker.shared).news)
}

fn state(worker: &Worker) -> State {
    lock(&worker.shared).state
}

fn finds(worker: &Worker, text: &str) -> usize {
    let index = lock(&worker.shared).index.clone().unwrap();
    index.find(text, 1_000).unwrap().len()
}

fn names(dir: &Dir) -> Vec<String> {
    let name = |p: &PathBuf| p.file_name().unwrap().to_str().unwrap().to_owned();
    files(dir).iter().map(name).collect()
}

fn files(dir: &Dir) -> Vec<PathBuf> {
    let all = fs::read_dir(dir.0.join("index")).unwrap();
    let mut all: Vec<_> = all.map(|e| e.unwrap().path()).collect();
    all.sort();
    all
}

fn wait(done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(20));
    }
}

/// Of one kind, such as `term`.
fn of(dir: &Dir, kind: &str) -> PathBuf {
    let mut all = files(dir).into_iter();
    all.find(|p| p.extension().is_some_and(|e| e == kind))
        .unwrap()
}

#[test]
fn an_index_is_made_kept_and_brought_up_to_date() {
    let dir = Dir::new("index-kept");
    let mut records = store(&dir, 0..20);
    let mut first = worker(&dir, &records);
    assert_eq!(state(&first), State::Starting);
    assert_eq!(first.step(), PACE);
    assert_eq!(news(&first), [Event::IndexMade(Why::None)]);
    assert_eq!((state(&first), finds(&first, "zither")), (State::Ready, 20));
    assert!(lock(&first.shared).bytes > 1_000);
    records.indexed(lock(&first.shared).mark.take().unwrap());
    add(&mut records, 20..25);
    first.step();
    assert_eq!(finds(&first, "zither"), 25);
    drop(first);

    records.delete(hash(3));
    records.commit(at(0)).unwrap();
    let mut next = worker(&dir, &records);
    next.step();
    assert_eq!(news(&next), []);
    assert_eq!((finds(&next, "zither"), finds(&next, "w3")), (24, 0));
}

#[test]
fn its_files_are_the_owners_alone_and_no_others_are_there() {
    let dir = Dir::new("index-owner");
    let records = store(&dir, 0..20);
    let mut w = worker(&dir, &records);
    w.step();
    for path in files(&dir) {
        assert!(owner_only::is(&fs::File::open(&path).unwrap()).unwrap());
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(!name.contains("lock") && !name.contains("tmp"), "{name}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.0.join("index")).unwrap().permissions();
        assert_eq!(mode.mode() & 0o777, 0o700);
    }
    drop(w);
    // One that others can open is not gone on with, and what does not belong there goes
    let stray = dir.0.join(format!("index/{}.idx", "0".repeat(32)));
    fs::write(&stray, "x").unwrap();
    let mut w = worker(&dir, &records);
    w.step();
    assert_eq!(news(&w), []);
    assert!(!stray.exists());
    drop(w);
    for open in [of(&dir, "term"), dir.0.join("index/meta.json")] {
        loosen(&open);
        let mut w = worker(&dir, &records);
        assert_eq!(w.step(), Duration::ZERO);
        w.step();
        assert_eq!(news(&w), [Event::IndexMade(Why::Damaged)]);
        assert_eq!(finds(&w, "zither"), 20);
    }
}

/// The list of what Tantivy may remove is a file, and whoever can write it could name any other.
#[test]
fn no_name_leads_out_of_the_folder() {
    use tantivy::directory::Directory as _;
    let dir = Dir::new("index-out");
    let own = dir.0.join("index");
    assert!(disk::make(&own).unwrap());
    let out = dir.0.join("other");
    fs::write(&out, "x").unwrap();
    for folder in [Folder::plain(&own), Folder::mapped(&own).unwrap()] {
        for name in [
            out.as_path(),
            Path::new("../other"),
            Path::new("./../other"),
            Path::new("a/b"),
            Path::new(".."),
            Path::new(""),
        ] {
            assert!(folder.delete(name).is_err(), "{name:?}");
            assert!(folder.atomic_read(name).is_err(), "{name:?}");
            assert!(folder.get_file_handle(name).is_err(), "{name:?}");
            assert!(folder.open_write(name).is_err(), "{name:?}");
            assert!(folder.atomic_write(name, b"y").is_err(), "{name:?}");
            assert!(!folder.exists(name).unwrap(), "{name:?}");
        }
    }
    assert_eq!(fs::read(&out).unwrap(), b"x");
}

/// Which of two fell nobody can tell, and to make both anew does no harm.
#[test]
fn a_fall_is_noted_for_every_index_there_was() {
    let mut there = BTreeSet::new();
    let dirs = ["index-two-a", "index-two-b"].map(Dir::new);
    there.extend(dirs.iter().map(|dir| dir.0.join(FELL)));
    // One whose folder is gone does not keep the others from it
    there.insert(dirs[0].0.join("none").join(FELL));
    note_all(&there);
    for dir in &dirs {
        assert_eq!(fs::read(dir.0.join(FELL)).unwrap(), b"f");
    }
}

#[test]
fn a_damaged_index_is_made_anew_and_after_the_third_time_left_alone() {
    let dir = Dir::new("index-damaged");
    let records = store(&dir, 0..20);
    let mut w = worker(&dir, &records);
    w.step();
    for (n, kind) in ["term", "json", "fast"].into_iter().enumerate() {
        // As if Sift were started again, but for the count
        (w.writer, w.index) = (None, None);
        lock(&w.shared).index = None;
        news(&w);
        let path = of(&dir, kind);
        let mut bytes = fs::read(&path).unwrap();
        bytes.truncate(bytes.len() / 2);
        fs::write(&path, bytes).unwrap();
        let wait = w.step();
        if n < 2 {
            assert_eq!(wait, Duration::ZERO);
            w.step();
            assert_eq!(news(&w), [Event::IndexMade(Why::Damaged)], "{kind}");
            assert_eq!(finds(&w, "zither"), 20);
        }
    }
    assert_eq!((state(&w), news(&w)), (State::Off, vec![Event::IndexOff]));
    assert!(lock(&w.shared).index.is_none());
    // What it could not go on with is not there for the next start either
    assert_eq!(w.step(), PACE);
    assert_eq!(names(&dir), [disk::OURS]);
    assert_eq!(news(&w), []);
    // The next start tries again
    let mut w = worker(&dir, &records);
    w.step();
    w.step();
    assert_eq!(state(&w), State::Ready);
}

#[test]
fn an_index_of_another_store_is_made_anew() {
    let (dir, other) = (Dir::new("index-other"), Dir::new("index-other-2"));
    // The time a store was made tells it from others
    let data = Arc::new(Data::open(&other.0).unwrap());
    let (mut records, _) = Records::open(&data, None, at(1)).unwrap();
    add(&mut records, 0..5);
    worker(&other, &records).step();
    let records = store(&dir, 0..20);
    fs::rename(other.0.join("index"), dir.0.join("index")).unwrap();
    let mut w = worker(&dir, &records);
    assert_eq!(w.step(), Duration::ZERO);
    w.step();
    assert_eq!(news(&w), [Event::IndexMade(Why::Other)]);
    assert_eq!(finds(&w, "zither"), 20);
}

/// A file where the folder should be stands for a disk that takes nothing.
#[test]
fn trouble_with_the_disk_is_said_once_and_tried_again_for_ever() {
    let dir = Dir::new("index-disk");
    let records = store(&dir, 0..5);
    fs::write(dir.0.join("index"), "").unwrap();
    let mut w = worker(&dir, &records);
    for n in 0..10 {
        assert_eq!(w.step(), PACE);
        let said = news(&w);
        assert_eq!(said.len(), usize::from(n == 0));
        assert!(said.iter().all(|e| matches!(e, Event::IndexNotSaved(_))));
    }
    assert_eq!(state(&w), State::Starting);
    fs::remove_file(dir.0.join("index")).unwrap();
    w.step();
    let expected = [Event::IndexMade(Why::None), Event::IndexSavedAgain];
    assert_eq!((news(&w), state(&w)), (expected.to_vec(), State::Ready));
}

/// A folder in the place of a file cannot be read, and that is no proof of damage at first.
#[test]
fn a_file_that_the_disk_does_not_give_is_damaged_in_the_end() {
    let dir = Dir::new("index-unread");
    let records = store(&dir, 0..5);
    worker(&dir, &records).step();
    let path = of(&dir, "term");
    let mut w = worker(&dir, &records);
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    }
    assert_eq!((w.step(), w.step()), (PACE, PACE));
    assert_eq!(w.step(), Duration::ZERO);
    assert_eq!(w.wipe, Some(Why::Damaged));
    #[cfg(windows)]
    {
        // Nor can it be removed while it is held, and that is asked soon again
        assert_eq!(w.step(), SOON);
    }
    #[cfg(windows)]
    drop(held);
    w.step();
    assert_eq!((state(&w), finds(&w, "zither")), (State::Ready, 5));
}

#[test]
fn a_purge_leaves_no_file_with_the_words() {
    let dir = Dir::new("index-purge");
    let mut records = store(&dir, 0..30);
    let mut w = worker(&dir, &records);
    w.step();
    let old = files(&dir);
    records.delete(hash(7));
    records.commit(at(0)).unwrap();
    lock(&w.shared).purge = Some(Purge::Asked);
    // Whoever searches does not hold it up, nor is stopped by it
    let index = lock(&w.shared).index.clone().unwrap();
    index
        .look(|searcher, _| {
            assert_eq!(w.step(), PACE);
            assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
            assert_eq!(searcher.num_docs(), 30);
            let ids = searcher.segment_reader(0).fast_fields().u64("id")?;
            assert_eq!(ids.first(0), Some(0));
            Ok(())
        })
        .unwrap();
    let left = files(&dir);
    let lists = |p: &&PathBuf| p.extension().is_some_and(|e| e != "json");
    assert!(!old.iter().filter(lists).any(|p| left.contains(p)));
    assert_eq!((finds(&w, "w7"), finds(&w, "zither")), (0, 29));
}

/// Such as a backup or a virus scanner. Only on Windows can one keep a file from going.
#[cfg(windows)]
#[test]
fn a_purge_waits_for_a_file_that_another_program_holds() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = Dir::new("index-purge-held");
    let mut records = store(&dir, 0..30);
    let mut w = worker(&dir, &records);
    w.step();
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(of(&dir, "term"));
    records.delete(hash(7));
    records.commit(at(0)).unwrap();
    lock(&w.shared).purge = Some(Purge::Asked);
    for _ in 0..2 {
        assert_eq!(w.step(), SOON);
        assert_eq!(lock(&w.shared).purge, Some(Purge::Begun));
    }
    drop(held.unwrap());
    assert_eq!(w.step(), PACE);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
}

#[test]
fn a_purge_asked_for_during_another_is_not_done_with_it() {
    let dir = Dir::new("index-purge-twice");
    let records = store(&dir, 0..5);
    let w = worker(&dir, &records);
    let mut shared = lock(&w.shared);
    assert!(!shared.begin_purge());
    shared.purge = Some(Purge::Asked);
    assert!(shared.begin_purge());
    shared.purge = Some(Purge::Asked);
    shared.end_purge();
    assert_eq!(shared.purge, Some(Purge::Asked));
    // The next one is for it, also when it has to be tried twice
    assert!(shared.begin_purge() && shared.begin_purge());
    shared.end_purge();
    assert_eq!(shared.purge, Some(Purge::Done));
    assert!(!shared.begin_purge());
}

#[test]
fn one_folder_has_one_indexer() {
    let dir = Dir::new("index-one");
    let records = store(&dir, 0..5);
    let one = records.index().unwrap();
    let second = records.index().map(|_| ()).map_err(|e| e.kind());
    assert_eq!(second, Err(io::ErrorKind::AlreadyExists));
    assert!(one.stop(LONG));
    assert!(records.index().unwrap().stop(LONG));
}

#[test]
fn a_purge_does_not_begin_once_sift_stops() {
    let dir = Dir::new("index-purge-stop");
    let mut records = store(&dir, 0..30);
    let mut w = worker(&dir, &records);
    w.step();
    records.delete(hash(7));
    add(&mut records, 30..40);
    lock(&w.shared).purge = Some(Purge::Asked);
    w.stop.store(true, Ordering::Relaxed);
    w.step();
    assert_eq!(lock(&w.shared).purge, Some(Purge::Begun));
    w.stop.store(false, Ordering::Relaxed);
    w.step();
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
    assert_eq!(finds(&w, "zither"), 39);
    // Also when there is nothing to take over, so nobody was asked on the way
    records.delete(hash(8));
    records.commit(at(0)).unwrap();
    w.step();
    lock(&w.shared).purge = Some(Purge::Asked);
    w.stop.store(true, Ordering::Relaxed);
    w.step();
    assert_eq!(lock(&w.shared).purge, Some(Purge::Begun));
}

#[test]
fn trouble_with_the_store_is_not_told_as_that_of_the_index() {
    let dir = Dir::new("index-store");
    let mut records = store(&dir, 0..5);
    let mut w = worker(&dir, &records);
    w.step();
    news(&w);
    let closed = sift_store::records::Fault::Io(io::ErrorKind::NotConnected);
    assert_eq!(w.after(Fault::Store(closed)), PACE);
    assert_eq!((news(&w), finds(&w, "zither")), (vec![], 5));
    // A store written anew keeps its ids and its mark
    add(&mut records, 5..6);
    records.compact(at(0)).unwrap();
    w.step();
    assert_eq!((news(&w), finds(&w, "zither")), (vec![], 6));
}

#[test]
fn one_made_anew_answers_the_same() {
    let dir = Dir::new("index-asked");
    let mut records = store(&dir, 0..30);
    let mut w = worker(&dir, &records);
    w.step();
    add(&mut records, 30..40);
    records.delete(hash(5));
    records.commit(at(0)).unwrap();
    w.step();
    news(&w);
    let answers = |w: &Worker| {
        let index = lock(&w.shared).index.clone().unwrap();
        let find = |text| {
            let mut found = index.find(text, 100).unwrap();
            found.sort_unstable();
            found
        };
        ["zither", "w5", "w31", "w3", "mkv", "zither mkv"].map(find)
    };
    let (before, old) = (answers(&w), files(&dir));
    // More often than after damage
    for _ in 0..4 {
        lock(&w.shared).asked = true;
        assert_eq!(w.step(), PACE);
        assert_eq!(news(&w), [Event::IndexMade(Why::Asked)]);
        assert_eq!((state(&w), &answers(&w)), (State::Ready, &before));
    }
    let left = files(&dir);
    let lists = |p: &&PathBuf| p.extension().is_some_and(|e| e != "json");
    assert!(!old.iter().filter(lists).any(|p| left.contains(p)));
}

#[test]
fn falls_are_counted_and_forgotten_after_a_good_end() {
    let dir = Dir::new("index-falls");
    let records = store(&dir, 0..5);
    worker(&dir, &records).step();
    let fell = dir.0.join(FELL);
    let end = |w: &mut Worker| {
        let (wake, woken) = mpsc::channel();
        drop(wake);
        w.run(&woken);
    };
    for n in 1..=FALLS {
        note(&fell, b'f').unwrap();
        let mut w = worker(&dir, &records);
        if n < FALLS {
            w.step();
            assert_eq!(news(&w), [Event::IndexMade(Why::Fell)]);
            drop(w);
            // Killed after that: it is not made anew for the same fall twice
            let mut w = worker(&dir, &records);
            w.step();
            assert_eq!((news(&w), state(&w)), (vec![], State::Ready));
        } else {
            assert_eq!((news(&w), state(&w)), (vec![Event::IndexOff], State::Off));
            // Stopped before the files went: the next start does not open them
            w.stop.store(true, Ordering::Relaxed);
            end(&mut w);
            assert!(fell.exists());
            // Killed once they are gone: it is over with that
            let mut w = worker(&dir, &records);
            assert_eq!(state(&w), State::Off);
            w.step();
            assert!(!fell.exists());
        }
    }
    assert!(!fell.exists());
    assert_eq!(names(&dir), [disk::OURS]);
    let mut w = worker(&dir, &records);
    w.step();
    assert_eq!(news(&w), [Event::IndexMade(Why::None)]);
    assert_eq!(state(&w), State::Ready);
}

/// The words of what is deleted would stay in them, and whoever asked would wait for ever.
#[test]
fn a_purge_is_answered_when_there_is_no_index() {
    let dir = Dir::new("index-off-purge");
    let mut records = store(&dir, 0..30);
    worker(&dir, &records).step();
    fs::write(dir.0.join(FELL), b"fwfwf").unwrap();
    let index = records.index().unwrap();
    wait(|| index.state() == State::Off);
    for n in [7, 8] {
        records.delete(hash(n));
        records.commit(at(0)).unwrap();
        index.purge().unwrap();
        wait(|| index.purged() == Some(Purge::Done));
        assert_eq!(names(&dir), [disk::OURS]);
        assert!(!dir.0.join(PURGE).exists());
    }
    assert!(index.stop(LONG));
    // Also where there never was a folder
    let dir = Dir::new("index-off-none");
    let records = store(&dir, 0..5);
    fs::write(dir.0.join(FELL), b"fwfwf").unwrap();
    let mut w = worker(&dir, &records);
    lock(&w.shared).purge = Some(Purge::Asked);
    assert_eq!(w.step(), PACE);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
}

/// Somebody removes the mark while Sift runs. It is said once, and the purge stays asked for.
#[test]
fn a_purge_in_a_folder_that_lost_its_mark_is_not_tried_again_and_again() {
    let dir = Dir::new("index-unmarked");
    let mut records = store(&dir, 0..30);
    let mut w = worker(&dir, &records);
    w.step();
    news(&w);
    fs::remove_file(dir.0.join("index").join(disk::OURS)).unwrap();
    records.delete(hash(7));
    records.commit(at(0)).unwrap();
    // Without a purge nothing is removed, and it goes on
    assert_eq!((w.step(), state(&w)), (PACE, State::Ready));
    lock(&w.shared).purge = Some(Purge::Asked);
    w.step();
    assert_eq!(
        (news(&w), state(&w)),
        (vec![Event::IndexNotOurs], State::Off)
    );
    let left = names(&dir);
    for _ in 0..3 {
        assert_eq!((w.step(), news(&w)), (PACE, vec![]));
    }
    assert_eq!(
        (names(&dir), lock(&w.shared).purge == Some(Purge::Done)),
        (left, false)
    );
}

/// Nobody waits for a disk that stands still. Here the thread waits for a lock, which it gets later in any case, so that a stop
/// without a limit fails this and does not hang.
#[test]
fn a_stop_has_a_limit() {
    let dir = Dir::new("index-limit");
    let records = store(&dir, 0..5);
    let index = records.index().unwrap();
    wait(|| index.state() == State::Ready);
    let shared = index.shared.clone();
    let (has, had) = mpsc::channel();
    let holds = thread::spawn(move || {
        let _held = lock(&shared);
        has.send(()).unwrap();
        thread::sleep(Duration::from_secs(3));
    });
    had.recv().unwrap();
    index.wake.as_ref().unwrap().send(()).unwrap();
    assert!(!index.stop(Duration::from_millis(300)));
    // Until it ends, no other one gets the folder
    let other = records.index().unwrap_err();
    assert_eq!(other.kind(), io::ErrorKind::AlreadyExists);
    holds.join().unwrap();
    wait(|| records.index().is_ok());
}

#[cfg(windows)]
#[test]
fn a_file_that_cannot_go_yet_goes_later_and_the_purge_waits_for_it() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = Dir::new("index-off-held");
    let records = store(&dir, 0..5);
    worker(&dir, &records).step();
    fs::write(dir.0.join(FELL), b"fwfwf").unwrap();
    let mut w = worker(&dir, &records);
    lock(&w.shared).purge = Some(Purge::Asked);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(of(&dir, "term"))
        .unwrap();
    assert_eq!(w.step(), SOON);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Asked));
    drop(held);
    assert_eq!(w.step(), PACE);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
}

/// It can be the owner's, or a link to anything.
#[test]
fn a_folder_that_sift_did_not_make_is_left_alone_and_said() {
    let (dir, out) = (Dir::new("index-theirs"), Dir::new("index-theirs-out"));
    let records = store(&dir, 0..5);
    let own = dir.0.join("index");
    for linked in [false, true] {
        let place = if linked { &out.0 } else { &own };
        if linked {
            link(&own, &out.0);
        } else {
            fs::create_dir(&own).unwrap();
        }
        fs::write(place.join("thesis.txt"), "mine").unwrap();
        let mut w = worker(&dir, &records);
        lock(&w.shared).purge = Some(Purge::Asked);
        w.step();
        assert_eq!(
            (state(&w), news(&w)),
            (State::Off, vec![Event::IndexNotOurs])
        );
        assert_eq!((w.step(), news(&w)), (PACE, vec![]));
        // Nobody knows what is in there
        assert_eq!(lock(&w.shared).purge, Some(Purge::Asked));
        assert_eq!(fs::read_dir(place).unwrap().count(), 1);
        assert_eq!(fs::read(place.join("thesis.txt")).unwrap(), b"mine");
        if !linked {
            fs::remove_dir_all(&own).unwrap();
        }
    }
    fs::remove_dir(&own)
        .or_else(|_| fs::remove_file(&own))
        .unwrap();
    let mut w = worker(&dir, &records);
    w.step();
    assert_eq!(state(&w), State::Ready);
}

/// Of the owner's in a folder that is Sift's. It stays, and stops nothing.
#[test]
fn a_folder_in_the_folder_does_no_harm() {
    let dir = Dir::new("index-sub");
    let mut records = store(&dir, 0..20);
    worker(&dir, &records).step();
    let theirs = [dir.0.join("index/sub"), dir.0.join("index/thesis.txt")];
    fs::create_dir(&theirs[0]).unwrap();
    fs::write(&theirs[1], "mine").unwrap();
    let mut w = worker(&dir, &records);
    w.step();
    assert_eq!((state(&w), news(&w)), (State::Ready, vec![]));
    records.delete(hash(7));
    records.commit(at(0)).unwrap();
    lock(&w.shared).purge = Some(Purge::Asked);
    assert_eq!(w.step(), PACE);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
    lock(&w.shared).asked = true;
    w.step();
    assert_eq!(finds(&w, "zither"), 19);
    assert!(theirs.iter().all(|path| path.exists()));
}

#[test]
fn a_purge_that_was_asked_for_is_done_after_a_new_start() {
    let dir = Dir::new("index-purge-again");
    let mut records = store(&dir, 0..30);
    worker(&dir, &records).step();
    let old = files(&dir);
    records.delete(hash(7));
    records.commit(at(0)).unwrap();
    let asked = Indexer {
        shared: worker(&dir, &records).shared,
        asking: worker(&dir, &records).asking,
        stop: Arc::default(),
        wake: None,
        thread: None,
        ended: mpsc::channel().1,
    };
    asked.purge().unwrap();
    // Killed here
    drop(asked);
    let mut w = worker(&dir, &records);
    assert_eq!(lock(&w.shared).purge, Some(Purge::Asked));
    w.step();
    assert_eq!(lock(&w.shared).purge, Some(Purge::Done));
    let left = files(&dir);
    let term = |p: &&PathBuf| p.extension().is_some_and(|e| e == "term");
    assert!(!old.iter().filter(term).any(|p| left.contains(p)));
    // Once
    assert!(!dir.0.join(PURGE).exists());
    assert_eq!(lock(&worker(&dir, &records).shared).purge, None);
    // One that was asked for while another was under way keeps its note
    note(&dir.0.join(PURGE), b'p').unwrap();
    lock(&w.shared).purge = Some(Purge::Asked);
    w.end_purge();
    assert!(dir.0.join(PURGE).exists());
}

/// The store forgets nothing, if what it is told is lost before it asks.
#[test]
fn what_the_store_can_forget_is_kept_until_it_asks() {
    let dir = Dir::new("index-told");
    let records = store(&dir, 0..5);
    let mut w = worker(&dir, &records);
    w.step();
    let mark = lock(&w.shared).mark;
    assert!(mark.is_some());
    w.step();
    assert_eq!(lock(&w.shared).mark, mark);
}

/// With many torrents the files are read for longer than a system waits that shuts down.
#[test]
fn a_start_that_is_stopped_does_not_read_on() {
    let dir = Dir::new("index-stop");
    let records = store(&dir, 0..5);
    worker(&dir, &records).step();
    let mut w = worker(&dir, &records);
    w.stop.store(true, Ordering::Relaxed);
    assert_eq!(w.step(), PACE);
    assert_eq!((state(&w), news(&w)), (State::Starting, vec![]));
    assert!(lock(&w.shared).index.is_none());
    w.stop.store(false, Ordering::Relaxed);
    w.step();
    assert_eq!((state(&w), news(&w)), (State::Ready, vec![]));
}

/// What a writer deletes first after a restart, with the merge that the last process did not come to the end of.
#[test]
fn what_is_deleted_after_a_restart_is_gone_after_the_purge() {
    for run in 0..3 {
        let dir = Dir::new(&format!("index-restart-{run}"));
        let mut records = store(&dir, 0..20);
        let mut w = worker(&dir, &records);
        let turn = |w: &mut Worker, records: &mut Records| {
            w.step();
            if let Some(mark) = lock(&w.shared).mark.take() {
                records.indexed(mark);
            }
        };
        turn(&mut w, &mut records);
        for from in (20..38).step_by(3) {
            add(&mut records, from..from + 3);
            turn(&mut w, &mut records);
        }
        records.delete(hash(23));
        add(&mut records, 38..41);
        turn(&mut w, &mut records);
        drop(w);
        records.delete(hash(24));
        add(&mut records, 41..42);
        let index = records.index().unwrap();
        index.purge().unwrap();
        wait(|| index.purged() == Some(Purge::Done));
        assert_eq!(index.news(), [], "{run}");
        let open = index.index().unwrap();
        assert_eq!(open.find("w24", 10).unwrap(), []);
        assert_eq!(open.count(), Ok(40));
        assert!(index.stop(LONG));
    }
}

#[test]
fn the_thread_follows_answers_and_ends() {
    let dir = Dir::new("index-thread");
    let mut records = store(&dir, 0..50);
    let index = records.index().unwrap();
    wait(|| index.state() == State::Ready);
    assert_eq!(index.news(), [Event::IndexMade(Why::None)]);
    assert_eq!(index.news(), []);
    assert!(index.told().is_some() && index.told().is_none());
    assert_eq!(index.purged(), None);
    records.delete(hash(1));
    records.commit(at(0)).unwrap();
    // Does not wait for the next round
    index.purge().unwrap();
    wait(|| index.purged() == Some(Purge::Done));
    let open = index.index().unwrap();
    assert_eq!(open.find("zither", 100).unwrap().len(), 49);
    assert_eq!(open.find("w2", 100).unwrap(), [Id(2)]);
    wait(|| index.bytes() > 0);
    index.anew();
    wait(|| index.news() == [Event::IndexMade(Why::Asked)]);
    assert_eq!(format!("{index:?}"), "Indexer");
    assert!(index.stop(LONG));
}

/// Of the folder's own code what no other test comes to.
#[test]
fn the_folder_says_what_it_cannot_do() {
    let dir = Dir::new("index-folder");
    use tantivy::directory::Directory as _;
    for folder in [Folder::plain(&dir.0), Folder::mapped(&dir.0).unwrap()] {
        let name = Path::new("a.idx");
        assert!(folder.get_file_handle(name).is_err());
        assert!(folder.atomic_read(name).is_err());
        assert!(!folder.exists(name).unwrap());
        assert!(folder.delete(name).is_err());
        folder.open_write(name).unwrap();
        assert!(folder.open_write(name).is_err());
        folder.delete(name).unwrap();
        // One that was cut off does not stop the next
        let list = dir.0.join("meta.json");
        fs::write(files::temporary(&list), "half").unwrap();
        folder.atomic_write(Path::new("meta.json"), b"all").unwrap();
        assert_eq!(fs::read(&list).unwrap(), b"all");
        assert!(!files::temporary(&list).exists());
        assert_eq!(format!("{folder:?}"), "index/");
    }
    assert!(Folder::mapped(&dir.0.join("none")).is_err());
}

#[test]
fn each_of_tantivys_threads_has_a_fate_and_no_other() {
    for (name, expected) in [
        ("thrd-tantivy-index0", Some(Fall::Alone)),
        ("thrd-tantivy-index17", Some(Fall::Alone)),
        ("merge_thread_0", Some(Fall::Alone)),
        ("segment_updater", Some(Fall::All)),
        ("docstore-compressor-thread", Some(Fall::All)),
        ("one that is not there yet", Some(Fall::All)),
        ("", Some(Fall::All)),
    ] {
        assert_eq!(fall(Some(name)), expected, "{name}");
    }
    assert_eq!(fall(None), Some(Fall::All));
    for name in OWN {
        assert_eq!(fall(Some(name)), None, "{name}");
    }
}

// Processes of their own: these tests start this program again as one that does as told.

const ROLE: &str = "SIFT_TEST_INDEX_ROLE";
const PLACE: &str = "SIFT_TEST_INDEX_PLACE";

fn child(role: &str, dir: &Dir) -> Command {
    let mut child = Command::new(env::current_exe().unwrap());
    child
        .args(["--exact", "index::tests::as_another_process", "--nocapture"])
        .env(ROLE, role)
        .env(PLACE, &dir.0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    child
}

/// Nothing in the usual run.
#[test]
fn as_another_process() {
    let (Ok(role), Some(place)) = (env::var(ROLE), env::var_os(PLACE)) else {
        return;
    };
    let data = Arc::new(Data::open(Path::new(&place)).unwrap());
    let (mut records, _) = Records::open(&data, None, at(0)).unwrap();
    crate::run::end_on_panic();
    if role == "add" {
        // Adds, deletes and indexes as fast as it can until it is killed
        let mut worker = Worker::new(data.dir(), records.shelf());
        worker.look_back();
        for n in 0..100_000 {
            add(&mut records, n * 20..(n + 1) * 20);
            records.delete(hash(n * 20 + 1));
            records.commit(at(0)).unwrap();
            worker.step();
            if let Some(mark) = lock(&worker.shared).mark.take() {
                records.indexed(mark);
            }
            println!("round {n}");
        }
    }
    let index = records.index().unwrap();
    while index.state() != State::Ready {
        thread::sleep(Duration::from_millis(10));
    }
    // A real panic in a thread that Tantivy makes: its merge policy is asked in one of them, and the others are played
    let panics = || panic!("vorpalgrindle");
    let _ = thread::Builder::new()
        .name(role)
        .spawn(panics)
        .unwrap()
        .join();
    index.purge().unwrap();
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(20) {
        for event in index.news() {
            println!("{event:?}");
            if event == Event::IndexMade(Why::Damaged) {
                return;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn ends(role: &str, dir: &Dir) -> (Output, String) {
    let out = child(role, dir).output().unwrap();
    let said = [out.stdout.clone(), out.stderr.clone()].concat();
    (out, String::from_utf8(said).unwrap())
}

#[test]
fn a_panic_in_a_thread_of_tantivys_is_survived_or_said_and_remembered() {
    for role in ["thrd-tantivy-index3", "merge_thread_0"] {
        let dir = Dir::new(&format!("index-panic-{role}"));
        drop(store(&dir, 0..10));
        let (out, said) = ends(role, &dir);
        assert!(out.status.success(), "{said}");
        assert!(said.contains("IndexMade(Damaged)"), "{said}");
        assert!(!said.contains("vorpalgrindle"));
        assert!(!dir.0.join(FELL).exists());
    }
    let dir = Dir::new("index-panic-all");
    drop(store(&dir, 0..10));
    // The second is one that Sift does not know
    for (n, role) in (1..).zip(["segment_updater", "docstore-compressor-thread"]) {
        let (out, said) = ends(role, &dir);
        assert_eq!(out.status.code(), Some(101), "{said}");
        assert!(said.contains("the folder index/"), "{said}");
        assert!(!said.contains("vorpalgrindle"));
        let notes = fs::read(dir.0.join(FELL)).unwrap();
        assert_eq!(notes.iter().filter(|n| **n == b'f').count(), n);
    }
    let records = store(&dir, 0..0);
    let mut w = worker(&dir, &records);
    w.step();
    assert_eq!(news(&w), [Event::IndexMade(Why::Fell)]);
    assert_eq!(finds(&w, "zither"), 10);
}

/// Killed at any moment, with real files: the index goes on from where it was, and has what the store has.
#[test]
fn a_killed_process_leaves_an_index_that_goes_on() {
    let dir = Dir::new("index-killed");
    drop(store(&dir, 0..1));
    for kill in 0..8_u64 {
        let mut one = child("add", &dir).spawn().unwrap();
        let mut lines = BufReader::new(one.stdout.take().unwrap()).lines();
        let two = lines.by_ref().map(Result::unwrap);
        assert!(two.take_while(|l| !l.contains("round 2")).count() < 100);
        thread::sleep(Duration::from_millis(kill * 23));
        one.kill().unwrap();
        one.wait().unwrap();
        let records = store(&dir, 0..0);
        let mut w = worker(&dir, &records);
        w.step();
        let anew = news(&w);
        assert!(anew.is_empty(), "{kill} {anew:?}");
        let snapshot = records.shelf().snapshot().unwrap();
        let ids = snapshot.ids(Id(0), usize::MAX).unwrap();
        let index = lock(&w.shared).index.clone().unwrap();
        let mut found = index.find("zither", 100_000).unwrap();
        found.sort_unstable();
        assert_eq!(found, ids);
        let names: BTreeMap<_, _> = ids
            .iter()
            .map(|id| (*id, snapshot.record(*id).unwrap().unwrap().name))
            .collect();
        for (id, name) in names.iter().take(20) {
            assert_eq!(index.find(name, 10).unwrap(), [*id]);
        }
    }
}
