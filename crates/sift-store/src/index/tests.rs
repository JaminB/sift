use super::*;
use crate::records::{
    Store,
    crowd::tests::{apply, film, made, truth, turmoil},
    tests::{NOW, ONCE, Ram, Rng, empty, file, open_at, torrent},
};
use sift_core::{
    record::{File, Hashes},
    testkit,
};
use sift_wire::id::InfoHash;
use std::{
    collections::BTreeMap,
    io::Write,
    ops::Range,
    time::{Duration, Instant},
};
use tantivy::directory::{
    AntiCallToken, DirectoryLock, FileHandle, Lock, OwnedBytes, TerminatingWrite, WatchCallback,
    WatchHandle, WritePtr, error::DeleteError,
};

type Files = BTreeMap<PathBuf, Vec<u8>>;

/// A folder in memory. It knows what is durable, so its power can go at any moment, and it can fail or be full.
#[derive(Clone, Default)]
struct Folder(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    now: Files,
    /// What stood there at the last sync, and what was done after it.
    safe: Files,
    since: Vec<(PathBuf, Option<Vec<u8>>)>,
    steps: usize,
    broken: Range<usize>,
    kind: Option<io::ErrorKind>,
    room: Option<usize>,
    /// Files with this in their name make whoever reads them panic.
    panics: Option<&'static str>,
    /// Nothing can be deleted, as on Windows while another program holds a file.
    held: bool,
    /// Where merges wait, and how many files they were about to write.
    halted: Option<Halt>,
    merging: usize,
    /// Every name that was ever written.
    names: BTreeSet<PathBuf>,
}

#[derive(Clone, Copy, PartialEq)]
enum Halt {
    BeforeReading,
    BeforeWriting,
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Folder")
    }
}

impl Folder {
    fn of(files: Files) -> Self {
        let folder = Self::default();
        folder.with(|s| (s.now, s.safe) = (files.clone(), files));
        folder
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn dir(&self) -> Box<dyn Directory> {
        Box::new(self.clone())
    }

    fn files(&self) -> Files {
        self.with(|s| s.now.clone())
    }

    fn step(&self) -> io::Result<()> {
        self.with(|s| {
            s.steps += 1;
            if s.broken.contains(&s.steps) {
                return Err(s.kind.unwrap_or(io::ErrorKind::Other).into());
            }
            Ok(())
        })
    }

    fn put(&self, path: &Path, bytes: Vec<u8>) -> io::Result<()> {
        self.step()?;
        self.with(|s| {
            s.names.insert(path.to_owned());
            let used: usize = s.now.values().map(Vec::len).sum();
            if s.room.is_some_and(|room| used + bytes.len() > room) {
                return Err(io::ErrorKind::StorageFull.into());
            }
            s.now.insert(path.to_owned(), bytes.clone());
            s.since.push((path.to_owned(), Some(bytes)));
            Ok(())
        })
    }

    fn halt(&self, here: Halt) {
        while merges() && self.with(|s| s.halted == Some(here)) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// One way in which the disk can look after a power cut: of what was not synced any part can be there.
    fn after_a_cut(&self, rng: &mut Rng) -> Self {
        let files = self.with(|s| {
            let mut out = s.safe.clone();
            let share = rng.below(5);
            for (path, bytes) in &s.since {
                if rng.below(4) >= share {
                    continue;
                }
                match bytes {
                    None => drop(out.remove(path)),
                    Some(bytes) => drop(out.insert(path.clone(), bytes.clone())),
                }
            }
            out
        });
        Self::of(files)
    }
}

/// Whether this is Tantivy's thread for it.
fn merges() -> bool {
    let thread = std::thread::current();
    thread.name().is_some_and(|n| n.starts_with("merge_thread"))
}

/// What was written is there from `terminate` on, and before that as an empty file.
struct Writing(Folder, PathBuf, Vec<u8>);

impl Write for Writing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.2.extend(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TerminatingWrite for Writing {
    fn terminate_ref(&mut self, _: AntiCallToken) -> io::Result<()> {
        self.0.put(&self.1, std::mem::take(&mut self.2))
    }
}

impl Directory for Folder {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        self.halt(Halt::BeforeReading);
        let panics = self.with(|s| s.panics);
        let name = path.to_str().unwrap();
        assert!(!panics.is_some_and(|part| name.contains(part)), "planted");
        Ok(Arc::new(OwnedBytes::new(self.atomic_read(path)?)))
    }
    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        self.step().map_err(|e| DeleteError::IoError {
            io_error: Arc::new(e),
            filepath: path.to_owned(),
        })?;
        if self.with(|s| s.held) {
            return Err(DeleteError::IoError {
                io_error: Arc::new(io::ErrorKind::PermissionDenied.into()),
                filepath: path.to_owned(),
            });
        }
        self.with(|s| {
            s.since.push((path.to_owned(), None));
            let gone = s.now.remove(path);
            gone.ok_or(DeleteError::FileDoesNotExist(path.to_owned()))
        })?;
        Ok(())
    }
    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        Ok(self.with(|s| s.now.contains_key(path)))
    }
    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        if merges() {
            self.with(|s| s.merging += 1);
        }
        self.halt(Halt::BeforeWriting);
        if self.with(|s| s.now.contains_key(path)) {
            return Err(OpenWriteError::FileAlreadyExists(path.to_owned()));
        }
        let made = self.put(path, Vec::new());
        made.map_err(|e| OpenWriteError::wrap_io_error(e, path.to_owned()))?;
        let writing = Writing(self.clone(), path.to_owned(), Vec::new());
        Ok(io::BufWriter::new(Box::new(writing)))
    }
    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        self.with(|s| s.now.get(path).cloned())
            .ok_or(OpenReadError::FileDoesNotExist(path.to_owned()))
    }
    fn atomic_write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.put(path, bytes.to_vec())
    }
    fn sync_directory(&self) -> io::Result<()> {
        self.step()?;
        self.with(|s| {
            s.safe = s.now.clone();
            s.since.clear();
        });
        Ok(())
    }
    fn acquire_lock(&self, _: &Lock) -> Result<DirectoryLock, LockError> {
        Ok(DirectoryLock::from(Box::new(())))
    }
    fn watch(&self, _: WatchCallback) -> tantivy::Result<WatchHandle> {
        Ok(WatchHandle::empty())
    }
}

fn on(_: Way) -> bool {
    true
}

fn check(dir: Box<dyn Directory>) -> Result<BTreeSet<PathBuf>, Fault> {
    super::check(dir, || true).map(Option::unwrap)
}

fn wait(done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// What the keeper does at a start: goes on with what is there, or begins anew. Says which.
fn bring_up(folder: &mut Folder, shelf: &Shelf) -> (Index, Writer, bool) {
    let try_it = || {
        let needed = check(folder.dir())?;
        folder.with(|s| s.now.retain(|path, _| needed.contains(path)));
        let index = Index::open(folder.dir())?;
        let mut writer = Writer::new(&index)?;
        assert!(writer.follow(shelf, on)?.all);
        Ok::<_, Fault>((index, writer))
    };
    match try_it() {
        Ok((index, writer)) => (index, writer, true),
        Err(e @ (Fault::Damaged | Fault::Behind)) => {
            eprintln!("anew: {e} {:?}", check(folder.dir()).map(|a| a.len()));
            *folder = Folder::default();
            let (index, writer) = begin(folder, shelf);
            (index, writer, false)
        }
        Err(e) => panic!("{e}"),
    }
}

fn begin(folder: &Folder, shelf: &Shelf) -> (Index, Writer) {
    let index = Index::make(folder.dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    assert!(writer.follow(shelf, on).unwrap().all);
    (index, writer)
}

/// All that the index has, by id, with when it was last seen.
fn has(index: &Index) -> Vec<(u64, u64)> {
    let mut all = index
        .look(|searcher, _| {
            let mut all = Vec::new();
            for segment in searcher.segment_readers() {
                let ids = segment.fast_fields().u64("id")?;
                let seen = segment.fast_fields().u64("seen")?;
                let alive = segment.doc_ids_alive();
                all.extend(alive.map(|d| (ids.first(d).unwrap(), seen.first(d).unwrap())));
            }
            Ok(all)
        })
        .unwrap();
    all.sort_unstable();
    all
}

/// The index has the torrents of the store, each once, and finds each by its words.
fn agree(index: &Index, shelf: &Shelf) {
    let snapshot = shelf.snapshot().unwrap();
    let ids = snapshot.ids(Id(0), usize::MAX).unwrap();
    let there = has(index);
    assert_eq!(there.iter().map(|(id, _)| Id(*id)).collect::<Vec<_>>(), ids);
    let copies = index.look(|searcher, _| {
        let all = ids.iter().map(|id| index.moving(searcher, *id));
        all.collect::<tantivy::Result<Vec<_>>>()
    });
    for (id, copy) in ids.iter().zip(copies.unwrap()) {
        let risk = snapshot.risk(*id).unwrap().unwrap();
        let now = Moving::of(&risk, snapshot.seen(*id).unwrap());
        assert!(copy.unwrap().will_do_for(&now), "{id:?} {copy:?} {now:?}");
    }
    for id in ids.iter().step_by(1 + ids.len() / 5) {
        let name = snapshot.record(*id).unwrap().unwrap().name;
        let found = index.find(&name, 10_000);
        assert!(found.as_ref().is_ok_and(|f| f.contains(id)), "{found:?}");
    }
}

fn store_of(torrents: Range<u64>) -> Store {
    let mut store = open_at(&empty());
    torrents.for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    store
}

fn hash(n: u64) -> InfoHash {
    torrent(n).hashes.key()
}

fn named(name: &str, n: u8) -> Record {
    let mut r = testkit::record(name, 1_000 + u32::from(n));
    r.hashes = Hashes::V1(InfoHash([n; 20]));
    r
}

fn with_files(name: &str, n: u8, paths: &[&str]) -> Record {
    let files: Vec<File> = paths.iter().map(|p| file(p.to_string(), 100)).collect();
    let mut r = testkit::torrent(name, files);
    r.hashes = Hashes::V1(InfoHash([n; 20]));
    r
}

fn store_with(records: &[Record]) -> Store {
    let mut store = open_at(&empty());
    for r in records {
        store.add(r, ONCE, NOW).unwrap();
    }
    store.commit().unwrap();
    store
}

fn find(index: &Index, text: &str) -> Vec<u64> {
    let mut ids: Vec<_> = index.find(text, 100).unwrap().iter().map(|i| i.0).collect();
    ids.sort_unstable();
    ids
}

#[test]
fn torrents_are_found_by_the_words_of_name_and_paths() {
    let store = store_with(&[
        named("Glass.Harbor.2021.1080p.mkv", 1),
        with_files(
            "Quill Press",
            2,
            &["Côte d'Azur/harbor.txt", "Côte d'Azur/夜の山.flac"],
        ),
        named("夜山 Orbit.iso", 3),
    ]);
    let (index, _writer) = begin(&Folder::default(), &store.shelf());
    for (text, ids) in [
        ("harbor", &[0, 1][..]),
        ("GLASS harbor", &[0]),
        ("glass quill", &[]),
        ("cote azur", &[1]),
        ("夜", &[1, 2]),
        ("夜の", &[1]),
        ("山", &[1, 2]),
        ("orbit", &[2]),
        ("orb", &[]),
        (" - ", &[]),
    ] {
        assert_eq!(find(&index, text), ids, "{text}");
    }
    assert_eq!(index.find("harbor", 1).unwrap().len(), 1);
    assert_eq!(index.find("harbor", 0).unwrap(), []);
    assert_eq!(index.count().unwrap(), 3);
}

/// Tantivy's own query for it looks at the first 50 words of a segment that begin so, and leaves the rest out in silence.
#[test]
fn a_single_letter_finds_all_words_that_begin_with_it() {
    let pair = |n: u32| format!("\u{4e00}{} ", char::from_u32(0x4e00 + n).unwrap());
    let first: String = (1..=60).map(pair).collect();
    let store = store_with(&[named(&first, 1), named(&pair(61), 2)]);
    let (index, _writer) = begin(&Folder::default(), &store.shelf());
    assert_eq!(find(&index, "\u{4e00}"), [0, 1]);
    assert_eq!(find(&index, "\u{4e3d}"), [1]);
    assert!(find(&index, "\u{4e3e}").is_empty());
}

#[test]
fn the_numbers_of_a_torrent_are_its_own() {
    let mut r = with_files(
        "Glass Harbor 2021 1080p",
        1,
        &["Glass Harbor.mkv", "setup.exe", "site.url"],
    );
    r.private = true;
    let (risk, size) = (risk::risk(&r), r.derived.total);
    assert!(risk.score() > 0);
    let store = store_with(&[r, named("a", 2)]);
    let (index, _writer) = begin(&Folder::default(), &store.shelf());
    let read = |id: u64, name: &str| {
        index
            .look(|searcher, fields| {
                let term = Term::from_field_u64(fields.id, id);
                let query = TermQuery::new(term, IndexRecordOption::Basic);
                let found = searcher.search(&query, &TopDocs::with_limit(2).order_by_score())?;
                let [(_, at)] = found[..] else { panic!() };
                let columns = searcher.segment_reader(at.segment_ord).fast_fields();
                Ok(columns.u64(name)?.first(at.doc_id))
            })
            .unwrap()
    };
    let band = [Band::None, Band::Unusual, Band::Suspicious]
        .iter()
        .position(|b| *b == risk.band());
    for (name, n) in [
        ("id", 0),
        ("size", size),
        ("files", 3),
        ("first", NOW),
        ("seen", NOW),
        ("kind", kind_number(Kind::Other)),
        ("year", 2021),
        ("resolution", 1080),
        ("private", 1),
        ("score", risk.score().into()),
        ("band", band.unwrap() as u64),
        ("code", RUNS_CODE | HAS_SHORTCUT),
    ] {
        if name != "kind" {
            assert_eq!(read(0, name), Some(n), "{name}");
        }
    }
    assert_eq!(read(1, "year"), None);
    assert_eq!(read(1, "resolution"), None);
    assert_eq!((read(1, "code"), read(1, "private")), (Some(0), Some(0)));
    let ending = |end: &str| {
        let count = index.look(|searcher, fields| {
            searcher.doc_freq(&Term::from_field_text(fields.extensions, end))
        });
        count.unwrap()
    };
    assert_eq!((ending("mkv"), ending("zip")), (1, 0));
}

#[test]
fn numbers_for_kinds_and_lines_stay() {
    use Kind as K;
    let kinds = [
        K::Other,
        K::Video,
        K::Audio,
        K::Book,
        K::Software,
        K::Archive,
        K::Image,
    ];
    assert_eq!(kinds.map(kind_number), [0, 1, 2, 3, 4, 5, 6]);
    use Resolution as R;
    let all = [R::P480, R::P576, R::P720, R::P1080, R::P1440, R::P2160];
    assert_eq!(all.map(lines), [480, 576, 720, 1080, 1440, 2160]);
}

#[test]
fn as_many_path_words_as_may_be_and_no_more() {
    let path = |n: usize| (0..n).map(|n| format!("w{n}/")).collect::<String>() + "w0";
    let (fits, over) = (path(MOST_PATH_WORDS), path(MOST_PATH_WORDS + 1));
    let (words, cut) = path_words([fits.as_str(), "w1/w2"].into_iter());
    assert_eq!((words.split(' ').count(), cut), (MOST_PATH_WORDS, false));
    let (words, cut) = path_words([over.as_str()].into_iter());
    assert_eq!((words.split(' ').count(), cut), (MOST_PATH_WORDS, true));
    // By their bytes too, with the spaces between them
    let long = |n: usize| format!("x{n:04}{}/", "z".repeat(58));
    let long: String = (0..MOST_PATH_BYTES / 64 - 2).map(long).collect();
    let full = format!("{long}{}/", "y".repeat(64));
    for (n, bytes) in [(63, MOST_PATH_BYTES), (64, MOST_PATH_BYTES - 64)] {
        let last = "w".repeat(n);
        let (words, cut) = path_words([full.as_str(), &last].into_iter());
        assert_eq!((words.len(), cut), (bytes, n == 64));
    }
    // It says how many torrents that was
    let long: Vec<String> = (0..5_000)
        .map(|n| (0..8).map(|m| format!("v{} ", n * 8 + m)).collect())
        .collect();
    let long: Vec<&str> = long.iter().map(|p| p.trim()).collect();
    let store = store_with(&[with_files("Long", 1, &long), named("Short", 2)]);
    let index = Index::make(Folder::default().dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert_eq!((done.added, done.cut), (2, 1));
    assert_eq!(find(&index, "long v5"), [0]);
    assert!(find(&index, "v39999").is_empty());
}

#[test]
fn hostile_names_do_no_harm() {
    let names = [
        "a".repeat(1_000),
        "\u{202e}gpj.\u{200b}exe \u{0}\n meta.json ../../x".to_owned(),
        "字".repeat(300),
        "\u{301}\u{94d}".repeat(200),
        "\u{fdfa}".repeat(80),
        "x ".repeat(500),
    ];
    let records: Vec<_> = (1..).zip(&names).map(|(n, name)| named(name, n)).collect();
    let mut store = open_at(&empty());
    let taken: Vec<_> = records
        .iter()
        .map(|r| store.add(r, ONCE, NOW).is_ok())
        .collect();
    store.commit().unwrap();
    assert!(taken.contains(&true));
    let folder = Folder::default();
    let (index, _writer) = begin(&folder, &store.shelf());
    assert_eq!(
        index.count().unwrap(),
        taken.iter().filter(|t| **t).count() as u64
    );
    for path in folder.files().keys() {
        let name = path.to_str().unwrap();
        let own = |c: char| c.is_ascii_hexdigit() || c == '.';
        let stem = name.split('.').next().unwrap();
        assert!(stem.chars().all(own) || stem == "meta", "{name}");
    }
}

#[test]
fn it_follows_what_is_added_seen_and_deleted() {
    let mut store = store_of(0..60);
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    agree(&index, &store.shelf());
    let idle = writer.follow(&store.shelf(), |_| panic!()).unwrap();
    assert_eq!((idle.mark, idle.all), (None, true));

    let day = NOW + SEEN_AGAIN;
    store.sight(hash(3), ONCE, day).unwrap();
    store.sight(hash(4), ONCE, day - 1).unwrap();
    store.delete(hash(5));
    store.add(&torrent(60), ONCE, day).unwrap();
    store.commit().unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert_eq!((done.added, done.changed, done.all), (1, 2, true));
    agree(&index, &store.shelf());
    let there = has(&index);
    assert!(there.contains(&(3, day)) && there.contains(&(4, NOW)));
    assert!(!there.iter().any(|(id, _)| *id == 5));

    // A clock that went back a little moves when it was first seen, which nothing would put right later
    store.sight(hash(6), ONCE, NOW - 1).unwrap();
    store.commit().unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert_eq!(done.changed, 1);

    // The store forgets what the index has
    store.indexed(done.mark.unwrap());
    store.commit().unwrap();
    let snapshot = store.shelf().snapshot().unwrap();
    let left = snapshot.changed(&done.mark.unwrap(), None, 9).unwrap();
    assert_eq!(left, Some(vec![]));
    // And telling it is nothing new for the index, or the two would keep each other busy
    assert_eq!(writer.follow(&store.shelf(), on).unwrap().mark, None);
}

/// A search that began goes on with what it saw.
#[test]
fn whoever_searches_does_not_wait_and_sees_one_state() {
    let mut store = store_of(0..30);
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    let other = index.clone();
    index
        .look(|searcher, _| {
            (0..30).for_each(|n| store.delete(hash(n)));
            store.commit().unwrap();
            writer.follow(&store.shelf(), on).unwrap();
            writer.purge(&store.shelf()).unwrap();
            assert_eq!(searcher.num_docs(), 30);
            for segment in searcher.segment_readers() {
                assert!(segment.fast_fields().u64("id")?.first(0).is_some());
            }
            assert_eq!(other.count(), Ok(0));
            Ok(())
        })
        .unwrap();
}

#[test]
fn told_to_stop_it_commits_and_goes_on_from_there() {
    let mut store = store_of(0..100);
    let folder = Folder::default();
    let index = Index::make(folder.dir()).unwrap();
    let mut n = 0;
    let done = Writer::new(&index).unwrap().follow(&store.shelf(), |way| {
        assert_eq!((way.next, way.end), (Id(n), Id(100)));
        n += 1;
        n <= 55
    });
    let done = done.unwrap();
    assert_eq!((done.added, done.all), (55, false));
    assert_eq!(done.mark.unwrap().next(), Id(55));
    drop(index);
    // The rest, and what changed meanwhile on both sides of where it stopped
    store.delete(hash(10));
    store.delete(hash(80));
    store.commit().unwrap();
    store.indexed(done.mark.unwrap());
    store.commit().unwrap();
    let index = Index::open(folder.dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert_eq!((done.added, done.changed), (44, 1));
    agree(&index, &store.shelf());

    // Among the changes too
    (20..60).for_each(|n| store.delete(hash(n)));
    store.commit().unwrap();
    let mut n = 0;
    let stop = |_| {
        n += 1;
        n <= 30
    };
    let done = writer.follow(&store.shelf(), stop).unwrap();
    assert_eq!((done.changed, done.all, done.mark), (30, false, None));
    assert_eq!(index.count().unwrap(), 68);
    assert!(writer.follow(&store.shelf(), on).unwrap().all);
    agree(&index, &store.shelf());
}

/// What the store does while the index follows it comes with this time or the next, and never not at all.
#[test]
fn a_store_that_goes_on_meanwhile_loses_nothing() {
    let mut store = store_of(0..80);
    let folder = Folder::default();
    let index = Index::make(folder.dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    let shelf = store.shelf();
    for round in 0..4 {
        let mut rng = Rng(round);
        let mut added = 80 + round * 100;
        let done = writer.follow(&shelf, |_| {
            match rng.below(6) {
                0 => store.delete(hash(rng.below(added as usize) as u64)),
                1 => {
                    let at = NOW + (1 + round) * SEEN_AGAIN;
                    store
                        .sight(hash(rng.below(added as usize) as u64), ONCE, at)
                        .unwrap();
                }
                2 if added < 180 + round * 100 => {
                    store.add(&torrent(added), ONCE, NOW).unwrap();
                    added += 1;
                }
                _ => return true,
            }
            store.commit().unwrap();
            true
        });
        if let Some(mark) = done.unwrap().mark {
            store.indexed(mark);
        }
        // Never one that the store does not have, but for those deleted since the last commit
        store.commit().unwrap();
        assert!(writer.follow(&shelf, on).unwrap().all);
        agree(&index, &shelf);
    }
}

#[test]
fn killed_at_any_step_it_catches_up_and_never_begins_anew() {
    let mut rng = Rng(7);
    let mut anew = 0;
    for stop in (1..200).step_by(7) {
        let (ram, mut folder) = (empty(), Folder::default());
        let mut store = open_at(&ram);
        (0..50).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
        store.commit().unwrap();
        let (index, writer) = begin(&folder, &store.shelf());
        drop((index, writer));
        (0..20).for_each(|n| store.delete(hash(n)));
        (20..30).for_each(|n| store.sight(hash(n), ONCE, NOW + SEEN_AGAIN).unwrap());
        (50..90).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
        store.commit().unwrap();

        folder.with(|s| (s.steps, s.broken) = (0, stop..usize::MAX));
        let index = Index::open(folder.dir()).unwrap();
        let done = Writer::new(&index).and_then(|mut w| w.follow(&store.shelf(), on));
        if let Ok(Followed {
            mark: Some(mark), ..
        }) = done
        {
            // Half of them die before the store hears of it
            if rng.below(2) == 0 {
                store.indexed(mark);
                store.commit().unwrap();
            }
        }
        drop(index);
        let mut after = folder.after_a_cut(&mut rng);
        let (index, _writer, kept) = bring_up(&mut after, &store.shelf());
        agree(&index, &store.shelf());
        anew += u32::from(!kept);
        // Of a process that ended without the machine everything is there
        folder.with(|s| s.broken = 0..0);
        let (index, _writer, kept) = bring_up(&mut folder, &store.shelf());
        agree(&index, &store.shelf());
        assert!(kept, "{stop}");
    }
    assert_eq!(anew, 0);
}

#[test]
fn a_missing_cut_or_changed_file_is_noticed_and_the_index_made_anew() {
    let mut store = store_of(0..90);
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    store.delete(hash(1));
    store.commit().unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    drop((index, writer));
    let files = folder.files();
    let mut rng = Rng(3);
    let mut noticed = BTreeSet::new();
    let needed = check(folder.dir()).unwrap();
    for (path, bytes) in files.iter().filter(|(p, _)| needed.contains(*p)) {
        let managed = path == Path::new(".managed.json");
        // Behind each file Tantivy says which version of it wrote that, outside its checksum. Nothing follows from it
        let find = |what: &str| {
            let last = |w: &[u8]| w == what.as_bytes();
            bytes.windows(what.len()).rposition(last)
        };
        let version = match (find("\"version\""), find("\"crc\"")) {
            (Some(from), Some(to)) if !is_list(path) => from..to,
            _ => 0..0,
        };
        for way in 0..9 {
            let mut bad = files.clone();
            let bytes = bytes.clone();
            let mut harmless = managed && way == 0;
            match way {
                0 => drop(bad.remove(path)),
                1 => drop(bad.insert(path.clone(), Vec::new())),
                2 => drop(bad.insert(path.clone(), bytes[..bytes.len() / 2].to_vec())),
                3 => drop(bad.insert(path.clone(), bytes[..bytes.len() - 1].to_vec())),
                4 => drop(bad.insert(path.clone(), vec![0; bytes.len()])),
                _ => {
                    let mut bytes = bytes;
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                    bad.insert(path.clone(), bytes);
                    harmless = version.contains(&at);
                }
            }
            let mut bad = Folder::of(bad);
            let (index, _writer, kept) = bring_up(&mut bad, &store.shelf());
            agree(&index, &store.shelf());
            if !kept {
                noticed.insert(path.extension().unwrap().to_owned());
            }
            // Without the list of what is there, nothing is missing but what it would have removed
            assert!(!kept || harmless, "{} {way}", path.display());
        }
    }
    for end in [
        "idx",
        "pos",
        "term",
        "fast",
        "fieldnorm",
        "store",
        "del",
        "json",
    ] {
        assert!(noticed.iter().any(|n| n == end), "{end}");
    }
}

/// Tantivy removes what this list names and the last commit does not need.
#[test]
fn a_list_that_names_files_elsewhere_is_damage() {
    let store = store_of(0..5);
    let folder = Folder::default();
    drop(begin(&folder, &store.shelf()));
    let list = Path::new(".managed.json");
    let sealed = Sealed::new(folder.dir());
    let whole = sealed.atomic_read(list).unwrap();
    for name in ["../store.redb", "/store.redb", "a/b", ".."] {
        let mut names: BTreeSet<PathBuf> = check(folder.dir()).unwrap();
        names.insert(name.into());
        let names: Vec<_> = names
            .iter()
            .map(|n| format!("{:?}", n.to_str().unwrap()))
            .collect();
        sealed
            .atomic_write(list, format!("[{}]", names.join(",")).as_bytes())
            .unwrap();
        assert_eq!(check(folder.dir()), Err(Fault::Damaged), "{name}");
        sealed.atomic_write(list, &whole).unwrap();
        assert!(check(folder.dir()).is_ok());
    }
}

#[test]
fn a_panic_of_tantivy_is_damage() {
    let store = store_of(0..5);
    let folder = Folder::default();
    drop(begin(&folder, &store.shelf()));
    folder.with(|s| s.panics = Some(".term"));
    let quiet = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| ()));
    let (checked, opened) = (check(folder.dir()), Index::open(folder.dir()).err());
    std::panic::set_hook(quiet);
    assert_eq!(
        (checked.err(), opened),
        (Some(Fault::Damaged), Some(Fault::Damaged))
    );
    folder.with(|s| s.panics = None);
    let index = Index::open(folder.dir()).unwrap();
    let searched = index.look(|_, _| -> tantivy::Result<()> { panic!("planted") });
    assert_eq!(searched, Err(Fault::Damaged));
}

#[test]
fn a_full_disk_is_said_and_harms_nothing() {
    let mut store = store_of(0..60);
    let folder = Folder::default();
    let (index, writer) = begin(&folder, &store.shelf());
    let before = has(&index);
    drop(writer);
    (60..200).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.delete(hash(0));
    store.commit().unwrap();
    let used: usize = folder.files().values().map(Vec::len).sum();
    for room in (0..20_000).step_by(2_500) {
        folder.with(|s| s.room = Some(used + room));
        let mut writer = Writer::new(&index).unwrap();
        let fault = Fault::Io(io::ErrorKind::StorageFull);
        assert_eq!(writer.follow(&store.shelf(), on), Err(fault), "{room}");
        // Of no use any more, and says so
        let gone = Fault::Io(io::ErrorKind::NotConnected);
        assert_eq!(writer.follow(&store.shelf(), on), Err(gone));
        if room == 0 {
            assert_eq!(has(&index), before);
        }
    }
    folder.with(|s| s.room = None);
    check(folder.dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    agree(&index, &store.shelf());
}

/// Its files have the names that the next one takes.
#[test]
fn a_writer_goes_on_after_one_that_was_cut_off_at_any_step() {
    let mut cut = 0;
    for step in 0..1_000 {
        let mut store = store_of(0..60);
        let folder = Folder::default();
        let (index, writer) = begin(&folder, &store.shelf());
        (1..9).for_each(|n| store.delete(hash(n)));
        store.add(&torrent(60), ONCE, NOW).unwrap();
        store.commit().unwrap();
        // Twice, since only a new one begins to count again where the last commit was
        let fail = |mut writer: Writer| {
            folder.with(|s| {
                let from = s.steps + step;
                (s.broken, s.kind) = (from..usize::MAX, Some(io::ErrorKind::Other));
            });
            let done = writer.follow(&store.shelf(), on);
            drop(writer);
            folder.with(|s| s.broken = 0..0);
            // The disk, which is no reason to make the index anew
            assert!(matches!(done, Ok(_) | Err(Fault::Io(_))), "{step} {done:?}");
            done.is_err()
        };
        if !fail(writer) {
            break;
        }
        cut += 1;
        fail(Writer::new(&index).unwrap());
        let mut writer = Writer::new(&index).unwrap();
        let again = writer.follow(&store.shelf(), on);
        assert!(again.is_ok_and(|done| done.all), "{step}");
        agree(&index, &store.shelf());
    }
    assert!(cut > 10, "{cut}");
}

#[test]
fn an_index_of_another_time_or_store_is_made_anew() {
    let ram = empty();
    let mut store = open_at(&ram);
    (0..40).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    let (old_store, old_index) = (ram.bytes(), folder.files());
    let made_anew = |files: &Files, store: &Store| {
        let mut folder = Folder::of(files.clone());
        let (index, _writer, kept) = bring_up(&mut folder, &store.shelf());
        agree(&index, &store.shelf());
        !kept
    };
    // The same store, and one that went on: no need
    assert!(!made_anew(&old_index, &store));
    store.delete(hash(3));
    store.add(&torrent(40), ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert!(!made_anew(&old_index, &store));

    // Told, the store forgets that 3 went. An index from before can then not be helped
    let done = writer.follow(&store.shelf(), on).unwrap();
    store.indexed(done.mark.unwrap());
    store.commit().unwrap();
    assert!(!made_anew(&folder.files(), &store));
    assert!(made_anew(&old_index, &store));

    // An older store than the index, and another one
    assert!(made_anew(&folder.files(), &open_at(&Ram::of(old_store))));
    drop((index, writer));
    let other = Ram::default();
    records::make(other.disk(), 78).unwrap();
    let mut other = open_at(&other);
    other.add(&torrent(5), ONCE, NOW).unwrap();
    other.commit().unwrap();
    assert!(made_anew(&folder.files(), &other));
}

/// Written anew, a store still knows what it no longer can tell.
#[test]
fn a_store_written_anew_knows_which_index_is_too_old() {
    let ram = empty();
    let mut store = open_at(&ram);
    (0..40).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    let old = folder.files();
    store.delete(hash(3));
    store.commit().unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    store.indexed(done.mark.unwrap());
    store.commit().unwrap();
    drop((store, index, writer));

    let new = Ram::default();
    records::renew(ram.disk(), new.disk()).unwrap();
    let store = open_at(&new);
    for (files, kept) in [(folder.files(), true), (old, false)] {
        let mut folder = Folder::of(files);
        let (index, _writer, was) = bring_up(&mut folder, &store.shelf());
        assert_eq!(was, kept);
        agree(&index, &store.shelf());
    }
}

/// That number has no seal. When it is wrong the index is made anew once, and not after every change.
#[test]
fn a_wrong_number_of_forgotten_changes_does_not_last() {
    let ram = empty();
    let mut store = open_at(&ram);
    (0..20).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    let mut folder = Folder::default();
    drop(begin(&folder, &store.shelf()));
    drop(store);
    records::tests::forget(&ram, u64::MAX);

    let mut store = open_at(&ram);
    let mut anew = 0;
    for n in 0..5 {
        store.delete(hash(n));
        store.commit().unwrap();
        let (index, _writer, kept) = bring_up(&mut folder, &store.shelf());
        anew += u32::from(!kept);
        agree(&index, &store.shelf());
        store.indexed(store.shelf().snapshot().unwrap().mark().unwrap());
        store.commit().unwrap();
    }
    assert_eq!(anew, 1);
}

#[test]
fn a_label_is_read_only_as_it_is_written_now() {
    let mark = store_of(0..3).shelf().snapshot().unwrap().mark().unwrap();
    let good = label(&mark);
    assert_eq!(read_label(&good), Some(mark));
    let parts: Vec<_> = good.split(' ').collect();
    for n in 0..3 {
        let mut other = parts.clone();
        let next = (other[n].parse::<u32>().unwrap() + 1).to_string();
        other[n] = &next;
        assert_eq!(read_label(&other.join(" ")), None);
    }
    for bad in [
        "",
        " ",
        "x",
        &good[1..],
        &good[..good.len() - 1],
        &good.to_uppercase(),
    ] {
        assert!(read_label(bad).is_none() || bad == good, "{bad}");
    }
    assert_eq!(read_label(&(good.clone() + " ")), None);
}

#[test]
fn another_schema_is_no_index_of_this_sift() {
    let mut b = Schema::builder();
    b.add_u64_field("id", FAST);
    let folder = Folder::default();
    tantivy::Index::create(Sealed::new(folder.dir()), b.build(), settings()).unwrap();
    assert_eq!(Index::open(folder.dir()).err(), Some(Fault::Behind));
    // Nor is one that works with a thread more
    let folder = Folder::default();
    let more = IndexSettings::default();
    tantivy::Index::create(Sealed::new(folder.dir()), schema().0, more).unwrap();
    assert_eq!(Index::open(folder.dir()).err(), Some(Fault::Behind));
    assert_eq!(
        Index::open(Folder::default().dir()).err(),
        Some(Fault::Damaged)
    );
}

/// Every word in every file that is there.
fn words_in(folder: &Folder) -> BTreeSet<String> {
    let files = folder.files().into_iter();
    let files = files.filter(|(path, _)| path.extension().is_some_and(|end| end == "term"));
    files
        .flat_map(|(_, bytes)| super::testkit::words(bytes))
        .collect()
}

/// The same in the bytes themselves, for a word of letters that are not common: each stands there after the one that
/// follows it, with a byte between them. But for the first and the last, which can share their place with other words.
fn in_bytes(folder: &Folder, word: &str) -> bool {
    let mut back: Vec<u8> = word.bytes().rev().skip(1).collect();
    back.pop();
    let files = folder.files();
    files.values().any(|bytes| {
        let last = bytes.len().saturating_sub(2 * back.len());
        (0..last).any(|at| {
            back.iter()
                .enumerate()
                .all(|(n, b)| bytes[at + 2 * n] == *b)
        })
    })
}

#[test]
fn after_a_purge_the_words_of_a_deleted_torrent_are_in_no_file() {
    const NAME: &str = "vorpalgrindle";
    const PATH: &str = "фжщцэюъ";
    let mut store = store_with(&[
        with_files(NAME, 201, &[&format!("{PATH}/one.txt"), "two.txt"]),
        named("Glass Harbor", 202),
    ]);
    (0..30).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    // More than one file has something of it
    store
        .sight(InfoHash([201; 20]), ONCE, NOW + SEEN_AGAIN)
        .unwrap();
    store.commit().unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    assert!(
        [NAME, PATH]
            .iter()
            .all(|word| words_in(&folder).contains(*word))
    );
    assert!(in_bytes(&folder, PATH));

    store.delete(InfoHash([201; 20]));
    store.commit().unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    assert_eq!((find(&index, NAME), find(&index, PATH)), (vec![], vec![]));
    // Not found any more, and still there to read
    assert!(
        [NAME, PATH]
            .iter()
            .all(|word| words_in(&folder).contains(*word))
    );
    assert!(in_bytes(&folder, PATH));

    purge(&mut writer, &store);
    let words = words_in(&folder);
    assert!(![NAME, PATH].iter().any(|word| words.contains(*word)));
    assert!(!in_bytes(&folder, PATH));
    assert!(words.contains("glass"));
    agree(&index, &store.shelf());
    // It goes on after that
    store.add(&torrent(77), ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert_eq!(writer.follow(&store.shelf(), on).unwrap().added, 1);
    agree(&index, &store.shelf());
    // Also when nothing is left
    (0..100).for_each(|n| store.delete(hash(n)));
    store.delete(InfoHash([202; 20]));
    store.commit().unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    purge(&mut writer, &store);
    assert!(words_in(&folder).is_empty());
}

/// On Windows another program can hold an old file. The purge says that it is not done, and later that it is.
/// Tantivy asks for that lock before it looks which files can go, and before it opens those of a commit.
#[test]
fn no_file_goes_while_somebody_opens_the_last_commit() {
    let store = store_of(0..20);
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    let opens = index.dir.acquire_lock(&tantivy::directory::META_LOCK);
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| tell.send(writer.swept()).unwrap());
        let soon = std::time::Duration::from_millis(50);
        assert!(told.recv_timeout(soon).is_err());
        drop(opens);
        assert_eq!(told.recv().unwrap(), Ok(true));
    });
}

#[test]
fn there_is_one_writer_and_nothing_of_the_last_one_goes_on() {
    let store = store_of(0..20);
    let folder = Folder::default();
    let (index, writer) = begin(&folder, &store.shelf());
    let second = Writer::new(&index).map(|_| ());
    assert_eq!(second, Err(Fault::Io(io::ErrorKind::Other)));
    let own = writer.gate.clone();
    own.sync_directory().unwrap();
    assert!(own.atomic_write(Path::new("late"), b"").is_ok());
    drop(writer);
    assert!(own.atomic_write(Path::new("later"), b"").is_err());
    assert!(!folder.files().contains_key(Path::new("later")));
    Writer::new(&index).unwrap();
}

#[test]
fn a_purge_says_when_an_old_file_is_still_there() {
    const NAME: &str = "vorpalgrindle";
    let mut store = store_with(&[named(NAME, 201), named("Glass", 202)]);
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    folder.with(|s| s.held = true);
    store.delete(InfoHash([201; 20]));
    store.commit().unwrap();
    writer.follow(&store.shelf(), on).unwrap();
    assert_eq!(writer.purge(&store.shelf()), Ok(false));
    assert!(words_in(&folder).contains(NAME));
    assert_eq!(writer.swept(), Ok(false));
    // It is found no more all the same
    assert!(find(&index, NAME).is_empty());
    folder.with(|s| s.held = false);
    assert_eq!(writer.swept(), Ok(true));
    assert!(!words_in(&folder).contains(NAME));
}

#[test]
fn a_torrent_that_cannot_be_read_is_left_out() {
    let ram = empty();
    let mut store = open_at(&ram);
    (0..12).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    store.close();
    records::testkit::spoil(ram.disk(), Id(4));
    let store = open_at(&ram);
    let index = Index::make(Folder::default().dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert_eq!((done.added, done.unreadable, done.all), (11, 1, true));
    assert!(!has(&index).iter().any(|(id, _)| *id == 4));
}

/// The same for one that the index has already, once the store names it. It is not searched for what nobody can show.
#[test]
fn a_torrent_that_cannot_be_read_any_more_goes() {
    let ram = empty();
    let mut store = open_at(&ram);
    (0..12).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    store.close();
    records::testkit::spoil(ram.disk(), Id(4));
    let mut store = open_at(&ram);
    for changed in [1, 0] {
        store.sight(hash(4), ONCE, NOW).unwrap();
        store.commit().unwrap();
        let done = writer.follow(&store.shelf(), on).unwrap();
        assert_eq!((done.changed, done.unreadable), (changed, 1));
        assert!(!has(&index).iter().any(|(id, _)| *id == 4));
        assert_eq!(index.count(), Ok(11));
    }
}

#[test]
fn a_store_that_is_closed_is_not_the_fault_of_the_index() {
    let store = store_of(0..3);
    let shelf = store.shelf();
    let index = Index::make(Folder::default().dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    store.close();
    let said = writer.follow(&shelf, on);
    assert!(matches!(said, Err(Fault::Store(_))), "{said:?}");
}

#[test]
fn text_waits_for_room() {
    let room: Arc<Room> = Arc::default();
    drop([room.take(WAITING / 2), room.take(WAITING / 2)]);
    // One byte more has to wait
    let half = room.take(WAITING / 2);
    std::thread::scope(|s| {
        let (tell, told) = std::sync::mpsc::channel();
        let other = room.clone();
        s.spawn(move || {
            drop(other.take(WAITING / 2 + 1));
            tell.send(()).unwrap();
        });
        let soon = std::time::Duration::from_millis(50);
        assert!(told.recv_timeout(soon).is_err());
        drop(half);
        told.recv().unwrap();
    });
    let large = room.take(WAITING * 3);
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let other = room.clone();
        s.spawn(move || {
            let taken = [other.take(WAITING), other.take(0)];
            tell.send(()).unwrap();
            drop(taken);
        });
        let soon = std::time::Duration::from_millis(50);
        assert!(told.recv_timeout(soon).is_err());
        drop(large);
        told.recv().unwrap();
    });
    assert_eq!(*room.used.lock().unwrap(), 0);
}

#[test]
fn no_fault_says_more_than_its_kind() {
    let secret = "vorpalgrindle";
    let io = || Arc::new(io::Error::new(io::ErrorKind::PermissionDenied, secret));
    let denied = Fault::Io(io::ErrorKind::PermissionDenied);
    let path = || PathBuf::from(secret);
    for (e, fault) in [
        (TantivyError::IoError(io()), denied),
        (
            TantivyError::LockFailure(LockError::IoError(io()), None),
            denied,
        ),
        (
            TantivyError::OpenWriteError(OpenWriteError::IoError {
                io_error: io(),
                filepath: path(),
            }),
            denied,
        ),
        (
            TantivyError::OpenReadError(OpenReadError::IoError {
                io_error: io(),
                filepath: path(),
            }),
            denied,
        ),
        (
            TantivyError::OpenReadError(OpenReadError::FileDoesNotExist(path())),
            Fault::Damaged,
        ),
        (TantivyError::SchemaError(secret.into()), Fault::Damaged),
        (
            TantivyError::SystemError(secret.into()),
            Fault::Io(io::ErrorKind::Other),
        ),
        (
            TantivyError::LockFailure(LockError::LockBusy, Some(secret.into())),
            Fault::Io(io::ErrorKind::Other),
        ),
    ] {
        assert_eq!(Fault::from(e), fault);
        assert!(!format!("{fault} {fault:?}").contains(secret));
    }
    assert_eq!(Fault::Behind.to_string(), "of another state of the store");
    assert_eq!(
        Fault::from(records::Fault::Newer).to_string(),
        "the store: written by a newer Sift"
    );
    let store = store_of(0..1);
    let (index, writer) = begin(&Folder::default(), &store.shelf());
    assert_eq!(format!("{index:?} {writer:?}"), "Index Writer");
}

// The signals across torrents (SPEC 5.3): those of a torrent change by others that come and go, and the store tells of it at
// once or in a round.

/// The score and the band of each torrent in the index.
fn copies(index: &Index) -> BTreeMap<u64, (u64, u64)> {
    let all = index.look(|searcher, _| {
        let mut all = BTreeMap::new();
        for segment in searcher.segment_readers() {
            let column = |name| segment.fast_fields().u64(name);
            let (id, score, band) = (column("id")?, column("score")?, column("band")?);
            for doc in segment.doc_ids_alive() {
                let of = |c: &tantivy::fastfield::Column<u64>| c.first(doc).unwrap();
                assert_eq!(all.insert(of(&id), (of(&score), of(&band))), None);
            }
        }
        Ok(all)
    });
    all.unwrap()
}

/// The same from the torrents of the store, without its rows.
fn right(store: &Store) -> BTreeMap<u64, (u64, u64)> {
    let numbers = |risk| {
        let m = Moving::of(risk, None);
        (m.score, m.band)
    };
    let all = truth(store);
    all.iter().map(|(id, risk)| (*id, numbers(risk))).collect()
}

/// As in the keeper: the store commits, the index follows, and the store forgets what that has.
fn turn(store: &mut Store, writer: &mut Writer) -> Followed {
    store.commit().unwrap();
    let done = writer.follow(&store.shelf(), on).unwrap();
    assert!(done.all);
    if let Some(mark) = done.mark {
        store.indexed(mark);
    }
    done
}

/// A purge, until no old file is left. A thread of Tantivy's that merged says that it is done a moment before it lets go of
/// its list of files. If the purge comes in between, they stay for the next look, and it says `false` (issue 139).
fn purge(writer: &mut Writer, store: &Store) {
    let mut gone = writer.purge(&store.shelf()).unwrap();
    let begun = std::time::Instant::now();
    while !gone {
        assert!(begun.elapsed().as_secs() < 30, "an old file stays");
        std::thread::sleep(std::time::Duration::from_millis(1));
        gone = writer.swept().unwrap();
    }
}

/// Until the store has no more to tell. How many turns that took, and how many torrents were indexed anew.
fn settle(store: &mut Store, writer: &mut Writer) -> (u64, u64) {
    let (mut turns, mut changed) = (0, 0);
    // What an index says it has waits for a commit as well
    loop {
        let done = turn(store, writer);
        changed += done.changed;
        turns += 1;
        if !store.waits() && !done.later {
            return (turns, changed);
        }
        assert!(turns < 1_000);
    }
}

fn told(store: &Store, mark: &Mark) -> usize {
    let snapshot = store.shelf().snapshot().unwrap();
    snapshot
        .changed(mark, None, usize::MAX)
        .unwrap()
        .unwrap()
        .len()
}

/// Copies of a program are stored first. Four films with it are no campaign, with the fifth all copies have another mark,
/// and without it they have the first one again.
#[test]
fn a_campaign_reaches_the_torrents_that_were_there_first_and_leaves_them_again() {
    // Few of them are told of with the commit, many in a round of several
    for (copies_of_it, in_a_round) in [(9, false), (100, true)] {
        let mut store = open_at(&empty());
        for n in 0..copies_of_it {
            let r = made(n, "Quill 2.1", Some(77), 0);
            store.add(&r, ONCE, NOW).unwrap();
        }
        // Others with programs of their own, whose marks stay
        (0..50).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
        let fake = |n: u32| (made(1_000 + n, &film(n as usize), Some(77), 0), true);
        (0..4).for_each(|n| apply(&mut store, &fake(n)));
        store.commit().unwrap();
        let (index, mut writer) = begin(&Folder::default(), &store.shelf());
        settle(&mut store, &mut writer);
        let before = copies(&index);
        assert_eq!(before, right(&store));

        apply(&mut store, &fake(4));
        store.commit().unwrap();
        assert_eq!(store.waits(), in_a_round);
        let (turns, changed) = settle(&mut store, &mut writer);
        assert_eq!(turns > 4, in_a_round, "{turns}");
        let marked = copies(&index);
        assert_eq!(marked, right(&store));
        for id in 0..u64::from(copies_of_it) {
            assert!(marked[&id].0 > before[&id].0, "{id}");
        }
        // Those copies and the four, and nobody whose marks stayed
        assert_eq!(changed, u64::from(copies_of_it) + 4);
        for id in (0..before.len() as u64).skip(copies_of_it as usize) {
            let fake = before[&id].0 > 0;
            assert_eq!(marked[&id] != before[&id], fake, "{id}");
        }

        store.delete(fake(4).0.hashes.key());
        store.delete(hash(3));
        settle(&mut store, &mut writer);
        let after = copies(&index);
        assert_eq!(after, right(&store));
        assert_eq!(after.len(), before.len() - 1);
        assert!(after.iter().all(|(id, copy)| before[id] == *copy));
        agree(&index, &store.shelf());
    }
}

/// A torrent that goes while a round is on, before the round has come to it or after, is gone from the index with the next
/// commit, and from its files with the purge, which does not wait for the round.
#[test]
fn what_is_deleted_during_a_round_goes_at_once() {
    let mut store = open_at(&empty());
    for n in 0..150 {
        let name = match n {
            1 => "vorpalgrindle",
            140 => "quazzlemire",
            _ => "Quill 2.1",
        };
        let r = made(n, name, Some(77), 0);
        store.add(&r, ONCE, NOW).unwrap();
    }
    for n in 0..5 {
        let r = made(1_000 + n, &film(n as usize), Some(77), 0);
        store.add(&r, ONCE, NOW).unwrap();
    }
    let folder = Folder::default();
    let index = Index::make(folder.dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    turn(&mut store, &mut writer);
    turn(&mut store, &mut writer);
    assert!(words_in(&folder).contains("quazzlemire"));
    for n in [1, 140] {
        store.delete(made(n, "", None, 0).hashes.key());
    }
    turn(&mut store, &mut writer);
    let there = copies(&index);
    assert!(!there.contains_key(&1) && !there.contains_key(&140));
    assert_eq!(index.count(), Ok(153));
    assert_eq!(writer.purge(&store.shelf()), Ok(true));
    let words = words_in(&folder);
    assert!(!words.contains("vorpalgrindle") && !words.contains("quazzlemire"));
    // The round was not over
    store.commit().unwrap();
    assert!(store.waits());
    settle(&mut store, &mut writer);
    assert_eq!(copies(&index), right(&store));
}

/// A gang keeps the rounds going for ever. Where a round comes by and no mark is another, nothing is written, and the list
/// of the store stays short.
#[test]
fn a_round_that_changes_nothing_writes_no_torrent() {
    let mut store = open_at(&empty());
    for n in 0..60 {
        let r = made(n, "Quill 2.1", Some(77), 0);
        store.add(&r, ONCE, NOW).unwrap();
    }
    (0..40).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    let five = |there| (made(1_004, &film(4), Some(77), 0), there);
    (0..4).for_each(|n| {
        apply(
            &mut store,
            &(made(1_000 + n, &film(n as usize), Some(77), 0), true),
        )
    });
    store.commit().unwrap();
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    settle(&mut store, &mut writer);
    // It comes and goes in one commit: a verdict that is as it was, and a round all the same
    let mut told_of = 0;
    for _ in 0..30 {
        let was = files(&index.index).unwrap();
        apply(&mut store, &five(true));
        apply(&mut store, &five(false));
        let mark = store.shelf().snapshot().unwrap().mark().unwrap();
        store.commit().unwrap();
        let told = told(&store, &mark);
        assert!(told > 0 && told <= 24 + 20, "{told}");
        told_of += told;
        assert_eq!(turn(&mut store, &mut writer).changed, 0);
        assert_eq!(files(&index.index).unwrap(), was);
    }
    assert!(told_of > 200, "{told_of}");
    settle(&mut store, &mut writer);
    assert_eq!(copies(&index), right(&store));
}

fn anew(store: &mut Store, torrents: Range<u64>, days: u64) {
    for n in torrents {
        let at = NOW + days * SEEN_AGAIN;
        store.sight(hash(n), ONCE, at).unwrap();
    }
    store.commit().unwrap();
}

/// How many have the time of that day.
fn of_day(index: &Index, days: u64) -> usize {
    let at = NOW + days * SEEN_AGAIN;
    has(index).iter().filter(|(_, seen)| *seen == at).count()
}

/// Whoever has torrents written anew for ever does not keep the index from what is new and what was deleted.
#[test]
fn what_is_written_anew_at_once_is_held_to_a_number_of_bytes() {
    let mut store = store_of(0..300);
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    anew(&mut store, 0..300, 1);
    let first = turn(&mut store, &mut writer);
    assert!(first.later && first.all && first.changed < 150, "{first:?}");
    assert_eq!(of_day(&index, 1), first.changed as usize);
    // One that it has come past, one that is still to come, a new one, and all are seen another time
    store.delete(hash(0));
    store.delete(hash(299));
    store.add(&torrent(300), ONCE, NOW).unwrap();
    anew(&mut store, 1..299, 2);
    let second = turn(&mut store, &mut writer);
    assert!(second.later && second.all, "{second:?}");
    assert_eq!((second.added, index.count()), (1, Ok(299)));
    let ids: Vec<_> = has(&index).iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, (1..299).chain([300]).collect::<Vec<_>>());
    assert_eq!(writer.purge(&store.shelf()), Ok(true));
    // It went on where it was, and did not begin with the same ones again
    let once = of_day(&index, 1);
    assert_eq!(once, first.changed as usize - 1);
    let mut turns = 2;
    while turn(&mut store, &mut writer).later {
        turns += 1;
        assert!(turns < 40);
    }
    assert!(turns > 4, "{turns}");
    agree(&index, &store.shelf());
    assert_eq!(of_day(&index, 2), 298);
    settle(&mut store, &mut writer);
    assert_eq!(writer.follow(&store.shelf(), on).unwrap().mark, None);

    // A new writer knows nothing of where the last one was, and what that did is not done again
    anew(&mut store, 1..299, 3);
    let first = turn(&mut store, &mut writer);
    drop(writer);
    let mut writer = Writer::new(&index).unwrap();
    let (_, changed) = settle(&mut store, &mut writer);
    assert_eq!(first.changed + changed, 298);
    agree(&index, &store.shelf());
}

/// Told to stop in the middle of that it goes on all the same.
#[test]
fn a_stop_between_what_is_written_anew_loses_nothing() {
    let mut store = store_of(0..200);
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    anew(&mut store, 0..200, 1);
    assert!(turn(&mut store, &mut writer).later);
    (0..200).step_by(9).for_each(|n| store.delete(hash(n)));
    store.commit().unwrap();
    for stop in [3, 210] {
        let mut n = 0;
        let go_on = |_| {
            n += 1;
            n < stop
        };
        let done = writer.follow(&store.shelf(), go_on).unwrap();
        assert_eq!((done.all, done.mark), (false, None), "{stop}");
    }
    settle(&mut store, &mut writer);
    agree(&index, &store.shelf());
}

/// Those that are read and found right cost time too.
#[test]
fn torrents_that_are_only_read_count_as_well() {
    let paths: Vec<String> = (0..40)
        .map(|n| format!("w{n}/{}", "z".repeat(200)))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let all: Vec<_> = (1..60).map(|n| with_files("Long", n, &paths)).collect();
    let mut store = store_with(&all);
    let (_index, mut writer) = begin(&Folder::default(), &store.shelf());
    for r in &all {
        store.sight(r.hashes.key(), ONCE, NOW).unwrap();
    }
    let done = turn(&mut store, &mut writer);
    assert_eq!((done.changed, done.later, done.all), (0, true, true));
    let (_, changed) = settle(&mut store, &mut writer);
    assert_eq!(changed, 0);
}

/// Seven files, of which one lost a torrent in the last commit, and with that commit begins a merge of all, which is cut
/// off. The merge begins again with the next writer, whose first work is to delete another torrent of that file.
#[test]
fn what_a_new_writer_deletes_first_is_not_lost_in_a_merge() {
    let turn = |store: &mut Store, writer: &mut Writer, torrents: Range<u64>| {
        torrents.for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
        turn(store, writer);
    };
    for _ in 0..30 {
        let mut store = store_of(0..20);
        let folder = Folder::default();
        let (index, mut writer) = begin(&folder, &store.shelf());
        for from in (20..38).step_by(3) {
            turn(&mut store, &mut writer, from..from + 3);
        }
        store.delete(hash(23));
        folder.with(|s| s.halted = Some(Halt::BeforeReading));
        turn(&mut store, &mut writer, 38..41);
        drop((index, writer));
        folder.with(|s| s.halted = None);

        store.delete(hash(24));
        store.add(&torrent(41), ONCE, NOW).unwrap();
        store.commit().unwrap();
        check(folder.dir()).unwrap();
        let index = Index::open(folder.dir()).unwrap();
        let mut writer = Writer::new(&index).unwrap();
        turn(&mut store, &mut writer, 42..43);
        purge(&mut writer, &store);
        agree(&index, &store.shelf());
        assert!(!has(&index).iter().any(|(id, _)| *id == 24));
    }
}

/// Whatever Tantivy does with what it was told to delete.
#[test]
fn a_purge_does_not_say_that_it_is_done_when_the_index_has_what_it_should_not() {
    let mut store = store_of(0..30);
    let plant = |writer: &mut Writer, store: &Store, n: u64, id: Id| {
        let snapshot = store.shelf().snapshot().unwrap();
        let record = torrent(n);
        let planted = Torrent {
            risk: snapshot.risk_of(&record).unwrap(),
            seen: None,
            record,
        };
        let mark = writer.mark.unwrap();
        writer.add(id, &planted, &mut Followed::default()).unwrap();
        writer.commit(mark).unwrap();
    };
    // One that the store deleted, one that is there twice, and one that never was
    store.delete(hash(5));
    store.commit().unwrap();
    for (n, id) in [(5, Id(5)), (6, Id(6)), (7, Id(30)), (7, Id(u64::MAX - 1))] {
        let (_index, mut writer) = begin(&Folder::default(), &store.shelf());
        assert_eq!(writer.purge(&store.shelf()), Ok(true));
        plant(&mut writer, &store, n, id);
        assert_eq!(writer.purge(&store.shelf()), Err(Fault::Damaged), "{id:?}");
        let gone = Fault::Io(io::ErrorKind::NotConnected);
        assert_eq!(writer.follow(&store.shelf(), on), Err(gone));
    }
    // What goes from the store after the last look at it is nothing wrong, however much it is
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    (10..30).for_each(|n| store.delete(hash(n)));
    store.add(&torrent(30), ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert_eq!(writer.purge(&store.shelf()), Ok(true));
    assert_eq!(index.count(), Ok(29));
    // Also after a follow that had more to write than fits into one, which leaves the mark where it was
    let mut store = store_of(0..200);
    let (_index, mut writer) = begin(&Folder::default(), &store.shelf());
    anew(&mut store, 0..200, 1);
    store.delete(hash(5));
    assert!(turn(&mut store, &mut writer).later);
    store.delete(hash(8));
    store.commit().unwrap();
    purge(&mut writer, &store);
    plant(&mut writer, &store, 5, Id(5));
    assert_eq!(writer.purge(&store.shelf()), Err(Fault::Damaged));
    // And an index that has nothing yet
    let index = Index::make(Folder::default().dir()).unwrap();
    let mut writer = Writer::new(&index).unwrap();
    assert_eq!(writer.purge(&store.shelf()), Ok(true));
}

/// A merge that began before has read the words that are to go, and would write them into a file that nobody asks for.
#[test]
fn a_purge_waits_for_the_merge_that_is_under_way() {
    const NAME: &str = "vorpalgrindle";
    let mut store = store_with(&[named(NAME, 201)]);
    let folder = Folder::default();
    let (index, mut writer) = begin(&folder, &store.shelf());
    folder.with(|s| s.halted = Some(Halt::BeforeWriting));
    for n in 0..7 {
        store.add(&torrent(n), ONCE, NOW).unwrap();
        turn(&mut store, &mut writer);
    }
    wait(|| folder.with(|s| s.merging > 0));
    store.delete(InfoHash([201; 20]));
    turn(&mut store, &mut writer);
    let shelf = store.shelf();
    std::thread::scope(|s| {
        let purge = s.spawn(|| writer.purge(&shelf));
        std::thread::sleep(Duration::from_millis(200));
        let waits = !purge.is_finished();
        folder.with(|s| s.halted = None);
        assert!(waits);
        assert_eq!(purge.join().unwrap(), Ok(true));
    });
    assert!(!words_in(&folder).contains(NAME));
    agree(&index, &store.shelf());
}

/// Or they would go on with the files that were to go, and those could not be given back to the disk.
#[test]
fn who_searches_after_a_purge_has_the_new_files() {
    let mut store = store_of(0..20);
    let (index, mut writer) = begin(&Folder::default(), &store.shelf());
    store.delete(hash(3));
    turn(&mut store, &mut writer);
    let dead = || {
        let count = |s: &Searcher| {
            s.segment_readers()
                .iter()
                .map(|s| s.num_deleted_docs())
                .sum::<u32>()
        };
        index.look(|searcher, _| Ok(count(searcher))).unwrap()
    };
    assert_eq!(dead(), 1);
    assert_eq!(writer.purge(&store.shelf()), Ok(true));
    assert_eq!(dead(), 0);
}

/// The files that the list before had go right after it. With a power cut in between, the old list could come back alone.
#[test]
fn no_file_goes_before_the_new_list_is_on_the_disk() {
    let mut went = 0;
    for step in 1..1_000 {
        let mut store = store_of(0..20);
        let folder = Folder::default();
        let (index, mut writer) = begin(&folder, &store.shelf());
        store.delete(hash(1));
        turn(&mut store, &mut writer);
        store.delete(hash(2));
        store.commit().unwrap();
        folder.with(|s| (s.steps, s.broken) = (0, step..usize::MAX));
        let done = writer.follow(&store.shelf(), on);
        drop((index, writer));
        // Of all that was not synced only what went is on the disk
        let cut = folder.with(|s| {
            let mut files = s.safe.clone();
            let gone = s.since.iter().filter(|(_, bytes)| bytes.is_none());
            gone.for_each(|(path, _)| went += usize::from(files.remove(path).is_some()));
            Folder::of(files)
        });
        assert!(check(cut.dir()).is_ok(), "{step}");
        if done.is_ok() && folder.with(|s| s.steps < step) {
            break;
        }
    }
    assert!(went > 0);
}

#[test]
fn a_check_hears_a_stop() {
    let store = store_of(0..20);
    let folder = Folder::default();
    drop(begin(&folder, &store.shelf()));
    let mut asked = 0;
    let stop = super::check(folder.dir(), || {
        asked += 1;
        asked < 3
    });
    assert_eq!((stop, asked), (Ok(None), 3));
}

#[test]
fn a_file_of_an_index_is_known_by_its_name() {
    let id = "0123456789abcdef0123456789abcdef";
    for end in ENDS.iter().copied().chain(["0.del", "4711.del"]) {
        assert!(is_own(Path::new(&format!("{id}.{end}"))), "{end}");
    }
    assert!(LISTS.iter().all(|list| is_own(Path::new(list))));
    for name in [
        "thesis.txt",
        "",
        id,
        "sift",
        "stray.idx",
        "META.JSON",
        &format!("{id}.txt"),
        &format!("{id}."),
        &format!("{id}.del"),
        &format!("{id}..del"),
        &format!("{id}.1x.del"),
        &format!("{id}.idx.bak"),
        &format!("{id}0.idx"),
        &format!("{}.idx", id.to_uppercase()),
        &format!("a/{id}.idx"),
        &format!("{}g.idx", &id[1..]),
    ] {
        assert!(!is_own(Path::new(name)), "{name}");
    }
}

/// Work by chance on few titles and programs. The index looks now and then, is told to stop in the middle, dies and comes
/// back from its files, while the store goes on, forgets and is written anew.
#[test]
fn after_any_work_the_index_says_what_the_store_does() {
    let (mut changed, mut stopped, mut compared, mut small) = (0, 0, 0, 0);
    for seed in 1..9 {
        let mut ram = empty();
        let mut store = open_at(&ram);
        let mut folder = Folder::default();
        let (mut index, mut writer) = begin(&folder, &store.shelf());
        let mut rng = Rng(seed + 90);
        let mut next = 5_000;
        for step in turmoil(seed, 400) {
            apply(&mut store, &step);
            if rng.below(4) == 0 {
                store.commit().unwrap();
            }
            // Merges take their time, so that some are under way at any moment
            let halted = (rng.below(3) > 0).then_some(Halt::BeforeReading);
            folder.with(|s| s.halted = halted);
            match rng.below(61) {
                0..5 => {
                    let mut left = rng.below(60);
                    let shelf = store.shelf();
                    let done = writer.follow(&shelf, |_| {
                        // The store does not wait for the index
                        if rng.below(20) == 0 {
                            store.commit().unwrap();
                        }
                        left = left.saturating_sub(1);
                        left > 0
                    });
                    let done = done.unwrap();
                    changed += done.changed;
                    stopped += u32::from(!done.all);
                    if let Some(mark) = done.mark {
                        store.indexed(mark);
                    }
                }
                5 => {
                    drop((index, writer));
                    let was;
                    (index, writer, was) = bring_up(&mut folder, &store.shelf());
                    assert!(was);
                }
                6 => {
                    store.commit().unwrap();
                    drop(store);
                    let new = Ram::default();
                    records::renew(ram.disk(), new.disk()).unwrap();
                    ram = new;
                    store = open_at(&ram);
                    // The one before read another file
                    writer.follow(&store.shelf(), on).unwrap();
                }
                7 => {
                    folder.with(|s| s.halted = None);
                    purge(&mut writer, &store);
                }
                // Many small files, and a stop with a merge under way. The next writer begins with one that is deleted
                60.. => {
                    small += 1;
                    folder.with(|s| s.halted = Some(Halt::BeforeReading));
                    for n in 0..9 {
                        for n in next..next + 3 {
                            store.add(&torrent(n), ONCE, NOW).unwrap();
                        }
                        next += 3;
                        if n == 8 {
                            store.delete(hash(next - 5));
                        }
                        turn(&mut store, &mut writer);
                    }
                    drop((index, writer));
                    folder.with(|s| s.halted = None);
                    store.delete(hash(next - 6));
                    // Its file has the merge begin again before the deletion is committed
                    store.add(&torrent(next), ONCE, NOW).unwrap();
                    next += 1;
                    store.commit().unwrap();
                    let was;
                    (index, writer, was) = bring_up(&mut folder, &store.shelf());
                    assert!(was);
                    let there = index.count().unwrap();
                    purge(&mut writer, &store);
                    assert_eq!(index.count(), Ok(there));
                }
                8 => {
                    settle(&mut store, &mut writer);
                    let copies = copies(&index);
                    assert_eq!(copies, right(&store));
                    compared += copies.values().filter(|copy| copy.0 > 0).count();
                }
                _ => {}
            }
        }
        folder.with(|s| s.halted = None);
        settle(&mut store, &mut writer);
        assert_eq!(copies(&index), right(&store));
        agree(&index, &store.shelf());
        // The keeper goes by the names when it removes what is left
        assert!(folder.with(|s| s.names.iter().all(|name| is_own(name))));
    }
    assert!(
        changed > 200 && stopped > 20 && compared > 500 && small > 20,
        "{changed} {stopped} {compared} {small}"
    );
}

/// A sighting that says nothing new does not hide that a mark is another one.
#[test]
fn any_number_that_moved_has_a_torrent_indexed_again() {
    let old = Moving {
        first: NOW,
        last: NOW,
        score: 3,
        band: 1,
    };
    let later = |last| Moving { last, ..old };
    for same in [
        old,
        later(NOW + SEEN_AGAIN - 1),
        later(NOW + 1 - SEEN_AGAIN),
    ] {
        assert!(old.will_do_for(&same), "{same:?}");
    }
    #[rustfmt::skip]
    let others = [
        later(NOW + SEEN_AGAIN), later(NOW - SEEN_AGAIN), Moving { first: NOW - 1, ..old },
        Moving { score: 4, ..old }, Moving { band: 2, ..old },
    ];
    for other in others {
        assert!(!old.will_do_for(&other), "{other:?}");
    }
}
