use super::*;
use crate::files::tests::{Dir, loosen};

use sift_core::{record::Hashes, testkit};
use std::{
    collections::BTreeMap,
    env,
    fs::File,
    io::{BufRead, BufReader},
    process::{Command, Stdio},
};

const ONCE: Sighting = Sighting {
    times: 1,
    nodes: 1,
    peers: None,
};

fn at(running: u64) -> Now {
    Now {
        wall: UNIX_EPOCH + Duration::from_secs(1_800_000_000 + running),
        running: Duration::from_secs(running),
    }
}

fn data(dir: &Dir) -> Arc<Data> {
    Arc::new(Data::open(&dir.0).unwrap())
}

fn open(dir: &Dir) -> Result<(Records, Vec<Event>), Error> {
    Records::open(&data(dir), None, at(0))
}

fn hash(n: u32) -> InfoHash {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&n.to_le_bytes());
    InfoHash(out)
}

fn torrent(n: u32) -> Record {
    let mut r = testkit::record(&format!("Wobbegong {n} Zither.mkv"), n);
    r.hashes = Hashes::V1(hash(n));
    r
}

fn add(records: &mut Records, n: u32) {
    records.add(&torrent(n), ONCE, at(0).wall).unwrap();
}

fn names(dir: &Path) -> Vec<String> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    all.sort();
    all
}

/// What is there: the times that a torrent was seen and when it was last.
fn held(records: &Records) -> BTreeMap<u32, (u32, u64)> {
    let s = records.shelf().snapshot().unwrap();
    let mut out = BTreeMap::new();
    for id in s.ids(Id(0), usize::MAX).unwrap() {
        let r = s.record(id).unwrap().unwrap();
        let seen = s.seen(id).unwrap().unwrap();
        let n = u32::from_le_bytes(r.hashes.key().0[..4].try_into().unwrap());
        assert_eq!(r, torrent(n));
        out.insert(n, (seen.times, seen.last - 1_800_000_000));
    }
    out
}

#[test]
fn a_store_is_begun_once_and_stays() {
    let dir = Dir::new("a_store_is_begun_once_and_stay-1");
    let (mut records, events) = open(&dir).unwrap();
    assert_eq!(events, [Event::StoreMade]);
    add(&mut records, 1);
    // Not before it is time, and not when nothing waits
    assert_eq!(records.tick(at(9)), Ok(None));
    assert_eq!(records.tick(at(10)).unwrap().unwrap().added, 1);
    assert_eq!(records.tick(at(30)), Ok(None));
    records.sight(hash(1), ONCE, at(30).wall).unwrap();
    records.commit(at(30)).unwrap();
    assert!(records.used().unwrap() > 0);
    drop(records);
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb"]);
    // What a compaction that was cut off left, names and all
    fs::write(dir.0.join("store.redb.new"), b"half").unwrap();
    let (records, events) = open(&dir).unwrap();
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb"]);
    assert_eq!(events, []);
    assert_eq!(held(&records), BTreeMap::from([(1, (2, 30))]));
    assert_eq!(format!("{records:?}"), "Records");
}

#[test]
fn a_store_that_others_can_open_is_refused() {
    let dir = Dir::new("a_store_that_others_can_open_i-1");
    drop(open(&dir).unwrap());
    let file = File::open(dir.0.join(NAME)).unwrap();
    assert!(owner_only::is(&file).unwrap());
    drop(file);
    loosen(&dir.0.join(NAME));
    assert_eq!(open(&dir).err(), Some(Error::Loose(NAME)));
}

#[test]
fn a_store_that_is_none_is_left_as_it_is() {
    for bytes in [&b""[..], b"a text of the owner's", &[0; 100_000]] {
        let dir = Dir::new("a_store_that_is_none_is_left_a-1");
        drop(open(&dir).unwrap());
        // As it is, so that only its content changes
        let write = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(dir.0.join(NAME));
        io::Write::write_all(&mut write.unwrap(), bytes).unwrap();
        assert_eq!(open(&dir).err(), Some(Error::Unreadable(NAME)));
        assert_eq!(fs::read(dir.0.join(NAME)).unwrap(), bytes);
        assert_eq!(names(&dir.0), ["sift.lock", "store.redb"]);
    }
    let dir = Dir::new("a_store_that_is_none_is_left_a-2");
    fs::create_dir(dir.0.join(NAME)).unwrap();
    assert_eq!(open(&dir).err(), Some(Error::Unreadable(NAME)));
}

#[test]
fn a_store_elsewhere_is_held_too() {
    let (dir, other) = (
        Dir::new("a_store_elsewhere_is_held_too-1"),
        Dir::new("a_store_elsewhere_is_held_too-2"),
    );
    let data = data(&dir);
    let at_other = || Records::open(&data, Some(&other.0), at(0));
    let (records, _) = at_other().unwrap();
    assert_eq!(names(&dir.0), ["sift.lock"]);
    assert_eq!(names(&other.0), ["sift.lock", "store.redb"]);
    // Another Sift, with a data directory of its own
    assert_eq!(at_other().err(), Some(Error::Busy));
    drop(records);
    assert!(at_other().is_ok());
    // The data directory by another name is no other place
    let same = dir.0.join(".");
    assert!(Records::open(&data, Some(&same), at(0)).is_ok());
}

/// The file of an older Sift is put in place of the store by a test of `sift_store`; here it is what surrounds it.
#[test]
fn an_older_store_is_written_anew_and_kept_until_the_next_start() {
    let dir = Dir::new("an_older_store_is_written_anew-1");
    let (now, old) = (dir.0.join(NAME), dir.0.join("store.redb.old"));
    put_older(&dir);
    let before = fs::read(&now).unwrap();
    let (mut records, events) = open(&dir).unwrap();
    assert_eq!(events, [Event::StoreUpgraded]);
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb", "store.redb.old"]);
    // Nothing of it was changed but the few bytes in which redb says that it is open
    assert_eq!(fs::read(&old).unwrap().len(), before.len());
    // A torrent that goes has to go from there too
    add(&mut records, 1);
    records.commit(at(1)).unwrap();
    assert!(old.exists());
    records.delete(hash(1));
    records.commit(at(2)).unwrap();
    assert!(!old.exists());
    drop(records);

    put_older(&dir);
    drop(open(&dir).unwrap());
    let (_records, events) = open(&dir).unwrap();
    assert_eq!(events, []);
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb"]);
}

fn put_older(dir: &Dir) {
    let path = dir.0.join(NAME);
    let _ = fs::remove_file(&path);
    let file = files::create_owned(&path, NAME).unwrap();
    sift_store::records::testkit::make_older(Box::new(FileBackend::new(file)));
}

/// Cut off between any two steps of an upgrade, the next start finds a whole store.
#[test]
fn an_upgrade_that_was_cut_off_is_done_again() {
    let dir = Dir::new("an_upgrade_that_was_cut_off_is-1");
    let path = |name: &str| dir.0.join(name);
    // The new file is half written
    put_older(&dir);
    fs::write(path("store.redb.new"), b"half").unwrap();
    assert_eq!(open(&dir).unwrap().1, [Event::StoreUpgraded]);
    // The old one has its new name, and the new one not yet
    put_older(&dir);
    fs::rename(path(NAME), path("store.redb.old")).unwrap();
    fs::write(path("store.redb.new"), b"whole, but who knows").unwrap();
    assert_eq!(open(&dir).unwrap().1, [Event::StoreUpgraded]);
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb", "store.redb.old"]);
}

#[test]
fn compacting_leaves_nothing_of_what_was_deleted() {
    let dir = Dir::new("compacting_leaves_nothing_of_w-1");
    let (mut records, _) = open(&dir).unwrap();
    for n in 0..3_000 {
        add(&mut records, n);
    }
    records.commit(at(1)).unwrap();
    for n in 100..3_000 {
        records.delete(hash(n));
    }
    // A sighting that still waits is not lost
    records.sight(hash(5), ONCE, at(7).wall).unwrap();
    let shelf = records.shelf();
    fs::write(dir.0.join("store.redb.old"), b"of an upgrade").unwrap();
    records.compact(at(8)).unwrap();
    let left = held(&records);
    assert_eq!(left.len(), 100);
    assert_eq!(left[&5], (2, 7));
    // Whoever had the shelf reads on
    assert_eq!(shelf.snapshot().unwrap().count(), Ok(100));
    add(&mut records, 5_000);
    records.commit(at(9)).unwrap();
    drop((records, shelf));
    let bytes = fs::read(dir.0.join(NAME)).unwrap();
    let holds = |n: u32| {
        let name = format!("Wobbegong {n} Zither");
        bytes.windows(name.len()).any(|w| w == name.as_bytes())
    };
    assert!(holds(5) && holds(5_000));
    assert!((100..3_000).step_by(97).all(|n| !holds(n)));
    assert_eq!(names(&dir.0), ["sift.lock", "store.redb"]);
}

#[test]
fn a_file_that_cannot_be_opened_is_tried_again_and_nothing_is_lost() {
    let dir = Dir::new("a_file_that_cannot_be_opened_i-1");
    let (mut records, _) = open(&dir).unwrap();
    add(&mut records, 1);
    records.commit(at(0)).unwrap();
    // The file is gone while it is closed, as on a disk that was taken out
    let (path, away) = (dir.0.join(NAME), dir.0.join("away"));
    records
        .store
        .closed_for(|| fs::rename(&path, &away).unwrap());
    add(&mut records, 2);
    let gone = Err(Error::Io(NAME, io::ErrorKind::NotFound));
    assert_eq!(records.commit(at(1)), gone);
    assert_eq!(records.tick(at(5)), Ok(None));
    assert_eq!(records.tick(at(6)), gone.map(Some));
    assert_eq!(names(&dir.0), ["away", "sift.lock"]);
    fs::rename(&away, &path).unwrap();
    assert_eq!(records.tick(at(11)).unwrap().unwrap().added, 1);
    assert_eq!(held(&records).len(), 2);
}

/// The torrent is out of the store, but not yet out of the copy that an upgrade left.
#[test]
fn a_deletion_is_told_once_the_old_file_is_gone() {
    let dir = Dir::new("a_deletion_is_told_once_the_old-1");
    let (mut records, _) = open(&dir).unwrap();
    add(&mut records, 1);
    records.commit(at(0)).unwrap();
    // Something that cannot be removed as a file
    let old = dir.0.join("store.redb.old");
    fs::create_dir(&old).unwrap();
    // By its id, as when it cannot be read
    records.delete_id(Id(0));
    assert!(records.commit(at(1)).is_err());
    assert!(records.compact(at(2)).is_err());
    fs::remove_dir(&old).unwrap();
    let done = records.tick(at(7)).unwrap().unwrap();
    assert_eq!((done.deleted, done.added), (1, 0));
    assert_eq!(records.commit(at(8)), Ok(Done::default()));
    records.delete(hash(1));
    add(&mut records, 2);
    assert_eq!(records.compact(at(9)).unwrap().0.added, 1);
}

const FOLDER: &str = "SIFT_TEST_STORE";

/// The work of the child: what is committed as number `n`, and what is there then.
fn batch(n: u32, held: &mut BTreeMap<u32, (u32, u64)>, mut records: Option<&mut Records>) {
    let now = at(u64::from(n)).wall;
    for m in 0..20 {
        let one = (n * 7 + m * 13) % 400;
        match (n + m) % 5 {
            0..=1 => {
                if let Some(r) = &mut records {
                    r.add(&torrent(one), ONCE, now).unwrap();
                }
                let seen = held.entry(one).or_default();
                *seen = (seen.0 + 1, n.into());
            }
            2..=3 => {
                if let Some(r) = &mut records {
                    r.sight(hash(one), ONCE, now).unwrap();
                }
                if let Some(seen) = held.get_mut(&one) {
                    *seen = (seen.0 + 1, n.into());
                }
            }
            _ => {
                if let Some(r) = &mut records {
                    r.delete(hash(one));
                }
                held.remove(&one);
            }
        }
    }
}

/// A keeper that is killed while it adds, sights and deletes, at 25 different moments: what it had said was saved is
/// there to the last sighting, and of the next commit all or nothing.
#[test]
fn a_kill_loses_at_most_the_last_commit() {
    let dir = Dir::new("a_kill_loses_at_most_the_last_-1");
    drop(open(&dir).unwrap());
    let mut model = BTreeMap::new();
    let mut done = 0;
    let mut more = 0;
    for round in 0..25_u64 {
        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "records::tests::works_until_it_is_killed",
                "--ignored",
                "--nocapture",
            ])
            .env(FOLDER, &dir.0)
            .env("SIFT_TEST_FROM", (done + 1).to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let said = |lines: &mut dyn Iterator<Item = io::Result<String>>| {
            for line in lines {
                if let Some(n) = line.unwrap().strip_prefix("saved ") {
                    return n.parse::<u32>().ok();
                }
            }
            None
        };
        let mut last = done;
        for _ in 0..=round % 4 {
            last = said(&mut lines).unwrap();
        }
        // Somewhere within the commits that follow
        std::thread::sleep(Duration::from_micros(round * 613 % 9_000));
        child.kill().unwrap();
        child.wait().unwrap();
        while let Some(n) = said(&mut lines) {
            last = n;
        }
        for n in done + 1..=last {
            batch(n, &mut model, None);
        }
        done = last;
        let (records, events) = open(&dir).unwrap();
        assert_eq!(events, []);
        let found = held(&records);
        if found != model {
            done += 1;
            batch(done, &mut model, None);
            assert!(found == model, "round {round}, commit {done}");
            more += 1;
        }
    }
    println!("{done} commits; {more} times the last one was there and had not been told");
}

#[test]
#[ignore = "a child of the test above"]
fn works_until_it_is_killed() {
    let Some(dir) = env::var_os(FOLDER) else {
        return;
    };
    let from: u32 = env::var("SIFT_TEST_FROM").unwrap().parse().unwrap();
    let data = Arc::new(Data::open(Path::new(&dir)).unwrap());
    let (mut records, _) = Records::open(&data, None, at(0)).unwrap();
    // It ends by itself if nobody kills it
    for n in from..from + 20_000 {
        batch(n, &mut BTreeMap::new(), Some(&mut records));
        records.commit(at(0)).unwrap();
        println!("saved {n}");
    }
}

/// The copy that an upgrade left is the only one that is whole then.
#[test]
fn the_old_file_stays_when_the_store_does_not_open() {
    let dir = Dir::new("the_old_file_stays_when_the_st-1");
    drop(open(&dir).unwrap());
    let old = dir.0.join("store.redb.old");
    fs::write(&old, b"the one before").unwrap();
    let good = fs::read(dir.0.join(NAME)).unwrap();
    fs::write(dir.0.join(NAME), b"no store").unwrap();
    assert_eq!(open(&dir).err(), Some(Error::Unreadable(NAME)));
    assert!(old.exists());
    fs::write(dir.0.join(NAME), good).unwrap();
    assert!(open(&dir).is_ok() && !old.exists());
}

#[test]
fn a_compaction_that_went_wrong_says_so() {
    let dir = Dir::new("a_compaction_that_went_wrong_s-1");
    let (mut records, _) = open(&dir).unwrap();
    add(&mut records, 1);
    // Something that cannot be removed as a file
    let old = dir.0.join("store.redb.old");
    fs::create_dir(&old).unwrap();
    assert!(records.compact(at(1)).is_err());
    assert_eq!(held(&records).len(), 1);
    fs::remove_dir(&old).unwrap();
    // The torrent was committed the first time, and is told now
    let (done, left) = records.compact(at(2)).unwrap();
    assert_eq!((done.added, left), (1, Left::default()));
}

/// Another program that holds the whole file, as some that make copies do. redb would wait for it without an end.
#[test]
fn a_file_that_another_holds_is_not_waited_for_without_an_end() {
    let dir = Dir::new("a_file_that_another_holds_is_n-1");
    drop(open(&dir).unwrap());
    let other = File::open(dir.0.join(NAME)).unwrap();
    other.lock().unwrap();
    let began = std::time::Instant::now();
    let found = open(&dir).map(drop);
    // Only Windows keeps others out by such a lock. Elsewhere it is one of another kind, or the same one
    if cfg!(windows) || found.is_err() {
        let busy = Err(Error::Io(NAME, io::ErrorKind::ResourceBusy));
        assert_eq!(found, busy);
    }
    assert!(began.elapsed() < Duration::from_secs(10));
    drop(other);
    assert!(open(&dir).is_ok());
}

/// After the file grew, a look a second writes the zeros, on Windows.
#[test]
fn zeros_are_written_between_commits() {
    let dir = Dir::new("zeros_are_written_between_comm-1");
    let (mut records, _) = open(&dir).unwrap();
    let mut n = 0;
    // Until a commit has made the file longer than what it wrote
    let mut grow = |records: &mut Records| {
        let len = || fs::metadata(dir.0.join(NAME)).unwrap().len();
        let before = len();
        while len() == before {
            (n..n + 200).for_each(|n| add(records, n));
            n += 200;
            records.commit(at(1)).unwrap();
        }
    };
    // The first two times it writes to the far end at once
    (0..3).for_each(|_| grow(&mut records));
    let written = records.write_ahead().unwrap();
    assert!(written > 0 && written < ZEROS, "{written}");
    assert_eq!(records.write_ahead(), Ok(0));
    grow(&mut records);
    // Too soon for a commit
    assert_eq!(records.tick(at(2)), Ok(None));
    assert_eq!(records.write_ahead().unwrap() == 0, cfg!(windows));
    let before = held(&records);
    drop(records);
    let (records, _) = open(&dir).unwrap();
    assert_eq!(held(&records), before);
}

/// No test sees whether bytes reached the disk, so this one looks at the source.
#[test]
fn a_new_file_and_its_name_are_synced() {
    let source = include_str!("../records.rs");
    let body = |of: &str| {
        let from = source.find(of).unwrap();
        &source[from..][..source[from..].find("\n    }\n").unwrap()]
    };
    let write = body("fn write_new<T>(");
    assert!(write.find("fill(Box::new").unwrap() < write.find("f.sync_all()").unwrap());
    let rename = body("fn rename(");
    assert!(rename.find("files::rename(").unwrap() < rename.find("self.sync()").unwrap());
    assert!(body("fn sync(").contains("files::sync_folder(dir)"));
    // Every name that is put in place goes through it
    assert_eq!(source.matches("files::rename(").count(), 1);
}
