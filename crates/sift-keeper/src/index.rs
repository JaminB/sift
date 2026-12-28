//! `index/` on the disk and the thread that keeps it up with the store (SPEC 8.6). What is in it is decided in
//! `sift_store::index`.
//!
//! **Nothing about the index stops Sift.** All that it has is in the store. When a file of it is missing or damaged, when it
//! is of another store or another version of Sift, it is thrown away and made anew, and meanwhile a search finds what is
//! there already. When the disk is full it stays behind, and is tried again for as long as Sift runs.
//!
//! **It does not try for ever what goes wrong each time.** An index that was made anew twice in one run and is damaged again
//! is given up until the next start: its files go, there is no search then, and the crawl goes on. The same after the third
//! time that Tantivy ended the whole process (below).
//!
//! **A folder that Sift did not make is left as it is** (`disk.rs`), and then there is no search either.
//!
//! **Panics.** Those in this thread are caught where Tantivy is called. Tantivy has three threads of its own. Two hand their
//! work back as failed, so the hook lets them ([`fell`]), and the index is made anew. In the third a panic ends the process,
//! whatever a hook does. Then the hook notes it in `index.fell` first, and the next start makes the index anew. The same for
//! any thread that is not known to be Sift's ([`OWN`]): it can be one that a new version of Tantivy brings.

mod disk;

use crate::{
    files::{self, Data},
    log::Event,
};
use disk::Folder;
use sift_store::{
    index::{self, Fault, Followed, Writer},
    records::{Mark, Shelf},
};
use sift_sys::owner_only;
use std::{
    collections::BTreeSet,
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::Duration,
};

/// From one commit to the next. Each writes and syncs about ten files.
const PACE: Duration = Duration::from_secs(30);
/// Between two tries to remove a file that another program holds, which only Windows lets it.
const SOON: Duration = Duration::from_secs(1);
/// How often one run makes an index anew that was damaged or that another program changes.
const ANEW: u32 = 2;
/// How often a file may be refused by the disk before the index counts as damaged.
const UNREAD: u32 = 3;
/// How often Tantivy may end the process before Sift goes on without a search.
const FALLS: usize = 3;
const FELL: &str = "index.fell";
/// How long an end waits for it at least.
pub(crate) const LAST: Duration = Duration::from_secs(1);
/// There from the moment a purge is asked for until it is done, so that a new start goes on with it.
const PURGE: &str = "index.purge";

/// Why an index is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// There was none.
    None,
    Damaged,
    /// Of another store, another state of this one or another version of Sift.
    Other,
    /// Sift ended in it the last time.
    Fell,
    /// The owner said so.
    Asked,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Why::None => "there was none",
            Why::Damaged => "the old one was damaged",
            Why::Other => "the old one does not go with store.redb or with this version",
            Why::Fell => "Sift ended while it worked with the old one",
            Why::Asked => "you asked for it",
        })
    }
}

/// How the index is, for the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Its files are being read.
    Starting,
    /// It takes over torrents: it has come to this id of so many. What it has is found already.
    Behind {
        next: u64,
        end: u64,
    },
    Ready,
    /// Until the next start. There is no search, and the files of the index go, but for those in a folder that is not Sift's.
    Off,
}

/// How far a purge is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purge {
    Asked,
    /// Under way. Who asks now is not served by it, and it is [`Asked`](Self::Asked) again.
    Begun,
    /// The words of what was deleted are in no file of the index, or there is no index.
    Done,
}

struct Shared {
    index: Option<index::Index>,
    state: State,
    news: Vec<Event>,
    /// For the store.
    mark: Option<Mark>,
    purge: Option<Purge>,
    /// The owner wants a new one.
    asked: bool,
    bytes: u64,
}

impl Shared {
    /// Whether a purge is to be done, which what the store has from here on is not part of.
    fn begin_purge(&mut self) -> bool {
        let wanted = matches!(self.purge, Some(Purge::Asked | Purge::Begun));
        if wanted {
            self.purge = Some(Purge::Begun);
        }
        wanted
    }

    /// Only the one that was begun is done.
    fn end_purge(&mut self) {
        if self.purge == Some(Purge::Begun) {
            self.purge = Some(Purge::Done);
        }
    }
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The folder, for one indexer at a time.
struct Held(Arc<Data>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.end_index();
    }
}

/// The index with its thread. Everything here answers at once: it never waits for the thread.
///
/// The thread that writes the store begins it (`storing.rs`), and each time it looks after the store it hands
/// [`told`](Self::told) to [`Records::indexed`](crate::records::Records::indexed) and [`news`](Self::news) to the log.
pub struct Indexer {
    shared: Arc<Mutex<Shared>>,
    asking: Arc<Mutex<PathBuf>>,
    stop: Arc<AtomicBool>,
    wake: Option<Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
    /// Its other end goes when the thread is done.
    ended: Receiver<()>,
}

impl fmt::Debug for Indexer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Indexer")
    }
}

impl Indexer {
    /// `place` is the folder of the store, which stays held for as long as the thread runs. An error when there is one for
    /// it already: two would write the same files.
    pub fn start(place: Arc<Data>, shelf: Shelf) -> io::Result<Self> {
        if !place.begin_index() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let place = Held(place);
        let worker = Worker::new(place.0.dir(), shelf);
        let (shared, stop) = (worker.shared.clone(), worker.stop.clone());
        let asking = worker.asking.clone();
        let (wake, woken) = mpsc::channel();
        let (over, ended) = mpsc::channel::<()>();
        lock(&AT).insert(worker.fell.clone());
        let thread = thread::Builder::new().name("index".into()).spawn(move || {
            // The last to go: then the folder is let go of, and the store
            let _over = over;
            let _place = place;
            let mut worker = worker;
            worker.run(&woken);
        })?;
        Ok(Self {
            shared,
            asking,
            stop,
            wake: Some(wake),
            thread: Some(thread),
            ended,
        })
    }

    /// To search in (#47). `None` until the files were read, and while there is none.
    pub fn index(&self) -> Option<index::Index> {
        lock(&self.shared).index.clone()
    }

    pub fn state(&self) -> State {
        lock(&self.shared).state
    }

    /// Bytes of its files, for `store.max_gb`.
    pub fn bytes(&self) -> u64 {
        lock(&self.shared).bytes
    }

    /// What the store can forget, once.
    pub fn told(&self) -> Option<Mark> {
        lock(&self.shared).mark.take()
    }

    pub fn news(&self) -> Vec<Event> {
        std::mem::take(&mut lock(&self.shared).news)
    }

    /// Rids the files of the words of everything that the store has deleted by now (#38). It takes over what is new, then
    /// writes the files anew that have something of a deleted torrent.
    ///
    /// It is noted on the disk first, so this waits for the disk, and a Sift that is started again goes on with it by
    /// itself. After an error it is done all the same, but not after a new start.
    pub fn purge(&self) -> io::Result<()> {
        let at = lock(&self.asking);
        let noted = note(&at, b'p');
        lock(&self.shared).purge = Some(Purge::Asked);
        self.wake();
        noted
    }

    /// Makes a new index, for `sift reindex`. Until it is done a search does not find all. Not once it is [`State::Off`].
    pub fn anew(&self) {
        lock(&self.shared).asked = true;
        self.wake();
    }

    fn wake(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.send(());
        }
    }

    /// `None` when none was asked for.
    pub fn purged(&self) -> Option<Purge> {
        lock(&self.shared).purge
    }

    /// Has it commit what it took over and end, and waits for that no longer than `limit`. `false` when it was not done by
    /// then: one sync can take half a minute, and nothing can call it off. The thread is then left behind, for a process that ends now.
    /// That is as if it were killed there: the next start goes on from the last commit. The thread holds the folder of the
    /// store until then, so nobody else in this process gets at the files meanwhile.
    pub fn stop(mut self, limit: Duration) -> bool {
        self.end(limit)
    }

    fn end(&mut self, limit: Duration) -> bool {
        self.stop.store(true, Ordering::Relaxed);
        self.wake = None;
        let Some(thread) = self.thread.take() else {
            return true;
        };
        if self.ended.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
            return false;
        }
        let _ = thread.join();
        true
    }
}

/// For the ways out on which nobody stops it.
impl Drop for Indexer {
    fn drop(&mut self) {
        self.end(LAST);
    }
}

struct Worker {
    dir: PathBuf,
    fell: PathBuf,
    /// The path of the note that a purge is asked for. Held while it is written or removed, so that neither undoes the other.
    asking: Arc<Mutex<PathBuf>>,
    shelf: Shelf,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    index: Option<index::Index>,
    writer: Option<Writer>,
    /// The files are to go first, for this reason.
    wipe: Option<Why>,
    /// How often it was made anew in this run after something was wrong with it.
    anew: u32,
    /// How often in a row the disk would not give a file at the start.
    unread: u32,
    /// The last step went wrong, which was said.
    failing: bool,
    /// It is [`State::Off`], and nothing of it is left.
    gone: bool,
    /// Torrents of which not all words were taken, and how many were said last.
    cut: u64,
    cut_said: u64,
}

impl Worker {
    fn new(place: &Path, shelf: Shelf) -> Self {
        Self {
            dir: place.join("index"),
            fell: place.join(FELL),
            asking: Arc::new(Mutex::new(place.join(PURGE))),
            shelf,
            shared: Arc::new(Mutex::new(Shared {
                index: None,
                state: State::Starting,
                news: Vec::new(),
                mark: None,
                purge: None,
                asked: false,
                bytes: 0,
            })),
            stop: Arc::default(),
            index: None,
            writer: None,
            wipe: None,
            anew: 0,
            unread: 0,
            failing: false,
            gone: false,
            cut: 0,
            cut_said: 0,
        }
    }

    fn run(&mut self, woken: &Receiver<()>) {
        self.look_back();
        while !self.stop.load(Ordering::Relaxed) {
            let wait = self.step();
            if woken.recv_timeout(wait) == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
        // It waits for a thread of Tantivy's, so it comes before the note goes
        self.writer = None;
        // An index that is given up but still there has it for the next start
        if lock(&self.shared).state != State::Off || self.gone {
            let _ = files::remove(&self.fell);
        }
    }

    /// What the last runs left: a purge that was not done, and in `index.fell` an `f` for each fall, and a `w` when the files
    /// went after it.
    fn look_back(&mut self) {
        if files::there(&lock(&self.asking)) {
            lock(&self.shared).purge = Some(Purge::Asked);
        }
        let notes = std::fs::read(&self.fell).unwrap_or_default();
        if notes.iter().filter(|n| **n == b'f').count() >= FALLS {
            self.off(Event::IndexOff);
        } else if notes.last() == Some(&b'f') {
            self.wipe = Some(Why::Fell);
        }
    }

    fn say(&self, event: Event) {
        lock(&self.shared).news.push(event);
    }

    fn off(&mut self, why: Event) {
        (self.index, self.writer) = (None, None);
        let mut shared = lock(&self.shared);
        (shared.index, shared.state) = (None, State::Off);
        shared.news.push(why);
    }

    /// Once it is [`State::Off`]: removes its files, or the next start would open the same ones, and the words of what is
    /// deleted would stay in them. Then a purge has nothing to do.
    ///
    /// In a folder that is not Sift's nothing is removed, and a purge stays asked for: nobody can say what is in there.
    fn give_up(&mut self) -> Duration {
        if !self.gone {
            match disk::keep_only(&self.dir, |_| false) {
                Ok(false) => return PACE,
                Err(e) if e.kind() != io::ErrorKind::NotFound => return SOON,
                _ => self.gone = true,
            }
            let _ = files::remove(&self.fell);
        }
        lock(&self.shared).begin_purge();
        self.end_purge();
        PACE
    }

    fn end_purge(&self) {
        let at = lock(&self.asking);
        let mut shared = lock(&self.shared);
        shared.end_purge();
        let done = shared.purge == Some(Purge::Done);
        drop(shared);
        if done {
            // If it stays, the next start does one that is not needed
            let _ = files::remove(&at);
        }
    }

    /// Does all that there is to do and says how long to wait for the next time.
    fn step(&mut self) -> Duration {
        let wait = if lock(&self.shared).state == State::Off {
            self.give_up()
        } else {
            self.go_on()
        };
        let bytes = disk::bytes(&self.dir).unwrap_or(0);
        lock(&self.shared).bytes = bytes;
        wait
    }

    fn go_on(&mut self) -> Duration {
        if std::mem::take(&mut lock(&self.shared).asked) {
            self.begin_anew(Why::Asked);
        }
        let mut done = self.work();
        if THREAD_FELL.swap(false, Ordering::Relaxed) {
            done = Err(Fault::Damaged);
        }
        match done {
            Ok(wait) => {
                if self.index.is_some() && std::mem::take(&mut self.failing) {
                    self.say(Event::IndexSavedAgain);
                }
                wait
            }
            Err(fault) => self.after(fault),
        }
    }

    fn after(&mut self, fault: Fault) -> Duration {
        self.writer = None;
        let why = match fault {
            // The store says itself what is wrong with it
            Fault::Store(_) => return PACE,
            Fault::Io(kind) => {
                if !std::mem::replace(&mut self.failing, true) {
                    self.say(Event::IndexNotSaved(kind));
                }
                return if self.wipe.is_some() { SOON } else { PACE };
            }
            Fault::Behind => Why::Other,
            Fault::Damaged => Why::Damaged,
        };
        if self.anew >= ANEW {
            self.off(Event::IndexOff);
            return Duration::ZERO;
        }
        self.anew += 1;
        self.begin_anew(why);
        Duration::ZERO
    }

    fn begin_anew(&mut self, why: Why) {
        self.wipe = Some(why);
        (self.index, self.writer) = (None, None);
        let mut shared = lock(&self.shared);
        (shared.index, shared.state) = (None, State::Starting);
    }

    fn work(&mut self) -> Result<Duration, Fault> {
        if self.index.is_none() {
            let Some(index) = self.bring_up()? else {
                return Ok(PACE);
            };
            lock(&self.shared).index = Some(index.clone());
            self.index = Some(index);
        }
        let index = self.index.as_ref().expect("made above");
        let writer = match &mut self.writer {
            Some(writer) => writer,
            none => none.insert(Writer::new(index)?),
        };
        // Before the look at the store, so it has all that was deleted when the purge was asked for
        let purge = lock(&self.shared).begin_purge();
        let done = writer.follow(&self.shelf, |way| {
            let (next, end) = (way.next.0, way.end.0);
            lock(&self.shared).state = State::Behind { next, end };
            !self.stop.load(Ordering::Relaxed)
        })?;
        let Followed { mark, all, cut, .. } = done;
        {
            let mut shared = lock(&self.shared);
            shared.mark = mark.or(shared.mark);
            if all {
                shared.state = State::Ready;
            }
        }
        self.cut += cut;
        // Whoever sends many of them does not fill the log
        if self.cut >= 2 * self.cut_said.max(1) || cut > 0 && self.cut_said == 0 {
            self.cut_said = self.cut;
            lock(&self.shared).news.push(Event::IndexCut(self.cut));
        }
        // The callback was not asked when there was nothing to take over
        if !(purge && all) || self.stop.load(Ordering::Relaxed) {
            return Ok(PACE);
        }
        writer.purge(&self.shelf)?;
        // Nothing of Tantivy's runs now. What is still there it could not remove, or does not know of
        let needed = index.files()?;
        match disk::keep_only(&self.dir, |name| needed.contains(name)) {
            Ok(true) => {}
            // Its mark went while Sift runs. The purge cannot be done here, and trying again would not help
            Ok(false) => {
                self.off(Event::IndexNotOurs);
                return Ok(PACE);
            }
            Err(_) => return Ok(SOON),
        }
        self.end_purge();
        Ok(PACE)
    }

    /// Opens what is there, once every byte of it was read, or begins anew. `None` when it was told to stop, and when the
    /// folder is not Sift's, which is the end of it.
    fn bring_up(&mut self) -> Result<Option<index::Index>, Fault> {
        let io = |e: io::Error| Fault::Io(e.kind());
        if !disk::make(&self.dir).map_err(io)? {
            self.off(Event::IndexNotOurs);
            return Ok(None);
        }
        if let Some(why) = self.wipe {
            disk::keep_only(&self.dir, |_| false).map_err(io)?;
            if why == Why::Fell {
                note(&self.fell, b'w').map_err(io)?;
            }
        }
        let anew = self.wipe.take();
        if files::there(&self.dir.join("meta.json")) {
            let go_on = || !self.stop.load(Ordering::Relaxed);
            let needed = match index::check(Box::new(Folder::plain(&self.dir)), go_on) {
                Err(Fault::Io(_)) if self.unread + 1 >= UNREAD => Err(Fault::Damaged),
                checked => checked,
            };
            self.unread = if needed.is_ok() { 0 } else { self.unread + 1 };
            let Some(needed) = needed? else {
                return Ok(None);
            };
            disk::keep_only(&self.dir, |name| needed.contains(name)).map_err(io)?;
            return index::Index::open(self.mapped().map_err(io)?).map(Some);
        }
        // Cut off before there was a list
        disk::keep_only(&self.dir, |_| false).map_err(io)?;
        let index = index::Index::make(self.mapped().map_err(io)?)?;
        self.say(Event::IndexMade(anew.unwrap_or(Why::None)));
        Ok(Some(index))
    }

    fn mapped(&self) -> io::Result<Box<Folder>> {
        Folder::mapped(&self.dir).map(Box::new)
    }
}

/// Where the hook notes a fall: for each index that this process had. It is one, but in tests. Which of several fell nobody
/// can tell, and one that did not is only made anew.
static AT: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
/// A thread of Tantivy's panicked that hands that back as a failure. A merge that failed so is not told to anybody else.
static THREAD_FELL: AtomicBool = AtomicBool::new(false);

/// What a panic in one of Tantivy's threads means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fall {
    /// The thread goes on or ends by itself, and the index is made anew.
    Alone,
    /// The process ends. The next start makes the index anew.
    All,
}

/// The names of Sift's own threads in this process. A scan of the sources looks that each has one of these.
const OWN: [&str; 10] = [
    "main",
    "signals",
    "index",
    "storing",
    "saving",
    "watching",
    "telling",
    "to crawler",
    "from crawler",
    "ending",
];

/// The names in the first line are Tantivy's. A test panics in one of each kind.
fn fall(thread: Option<&str>) -> Option<Fall> {
    match thread {
        Some(name)
            if name.starts_with("thrd-tantivy-index") || name.starts_with("merge_thread_") =>
        {
            Some(Fall::Alone)
        }
        Some(name) if OWN.contains(&name) => None,
        // `segment_updater`, and whatever else may come. Taken for one of Sift's, it would end the next run too, and the next
        _ => Some(Fall::All),
    }
}

/// For the panic hook, in the thread that panicked. `None` when that is one of Sift's, or there was no index yet.
pub(crate) fn fell() -> Option<Fall> {
    let at = lock(&AT);
    if at.is_empty() {
        return None;
    }
    let fall = fall(thread::current().name())?;
    match fall {
        Fall::Alone => THREAD_FELL.store(true, Ordering::Relaxed),
        // The next start would else open the same files
        Fall::All => note_all(&at),
    }
    Some(fall)
}

fn note_all(at: &BTreeSet<PathBuf>) {
    for at in at {
        let _ = note(at, b'f');
    }
}

fn note(at: &Path, what: u8) -> io::Result<()> {
    let open = || OpenOptions::new().append(true).open(at);
    let (mut file, new) = match open() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (owner_only::create(at)?, true),
        file => (file?, false),
    };
    file.write_all(&[what])?;
    file.sync_all()?;
    match at.parent() {
        Some(dir) if new => files::sync_folder(dir),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
