//! The thread that writes what the crawler found (SPEC 8.6, 8.7): the record store and the node cache.
//!
//! ```text
//! reader of the pipe  --[queue]-->  this thread  -->  store.redb, then nodes.bin
//!                                                       store.redb  -->  thread of the index  -->  index/
//! ```
//!
//! A commit can take seconds and a full disk a minute. Meanwhile the pipe is read on, or refusals, the word that the way out is
//! lost and the crawler's last message would wait behind a torrent. So there is a queue. It ends at [`BYTES`], and then the
//! crawler waits: nothing that passed the filter is thrown away while Sift runs. The one exception is a Sift that ends: it
//! waits for no room, and what is left out is met again.
//!
//! No line in the log says what came of a torrent. Of what the store counts only this is told: that it had to put damage right.

use crate::records::{Done, Not, Sighting};
use crate::{
    deny::Now,
    files::{self, Data, Kept},
    index::{self, Indexer},
    log::Event,
    records::Records,
    saving::{AGAIN, Failing, Turn},
};
use sift_core::{
    pipe::{Again, Met},
    record::Record,
};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime},
};

/// What may wait here. One record can be near a tenth of it, and at 5 torrents a second it is room for minutes.
/// The node cache is not counted.
const BYTES: usize = 64 << 20;
/// What a message takes beside its text, so that small ones have an end too.
const EACH: usize = 1 << 10;
/// How often the store is looked at when nothing comes.
const LOOK: Duration = Duration::from_secs(1);
/// Between two writes of the node cache, which can be 25 MiB.
const NODES: Duration = Duration::from_secs(5 * 60);
/// How often one who waits for room looks whether Sift is to end.
const MOMENT: Duration = Duration::from_millis(100);

enum Job {
    Record(Box<Record>, Met, SystemTime),
    Again(Again, SystemTime),
    Nodes(Vec<u8>),
}

#[derive(Default)]
struct Waiting {
    jobs: VecDeque<(Job, usize)>,
    bytes: usize,
    /// Nothing more comes. What waits is to be written by then.
    end: Option<Instant>,
    /// There is a writer, or will be in a moment.
    begun: bool,
    /// The writer takes nothing more, because the disk did not for too long or because it is done.
    over: bool,
}

/// The queue to the writer.
#[derive(Clone, Default)]
pub struct Queue(Arc<(Mutex<Waiting>, Condvar)>);

impl Queue {
    pub fn record(&self, record: Record, met: Met, now: SystemTime, ending: impl Fn() -> bool) {
        let bytes = weight(&record);
        self.push(Job::Record(Box::new(record), met, now), bytes, ending);
    }

    pub fn again(&self, again: Again, now: SystemTime, ending: impl Fn() -> bool) {
        self.push(Job::Again(again, now), 32 << 10, ending);
    }

    /// The whole of the node cache, already looked at. It takes the place of one that still waits, so there is one at most, and
    /// it needs no room: the last one says how long each node is to be let alone, and nobody can find that out again.
    pub fn nodes(&self, bytes: Vec<u8>) {
        self.with(|mut waiting, changed| {
            if waiting.over || waiting.end.is_some() {
                return;
            }
            waiting
                .jobs
                .retain(|(job, _)| !matches!(job, Job::Nodes(_)));
            waiting.jobs.push_back((Job::Nodes(bytes), 0));
            changed.notify_all();
        });
    }

    /// Waits for room, but not when Sift is `ending`.
    fn push(&self, job: Job, bytes: usize, ending: impl Fn() -> bool) {
        let bytes = bytes + EACH;
        self.with(|waiting, changed| {
            let mut waiting = waiting;
            while !waiting.over && waiting.bytes > 0 && waiting.bytes + bytes > BYTES {
                if ending() {
                    return;
                }
                let waited = changed.wait_timeout(waiting, MOMENT);
                waiting = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
            if waiting.over || waiting.end.is_some() {
                return;
            }
            waiting.bytes += bytes;
            waiting.jobs.push_back((job, bytes));
            changed.notify_all();
        });
    }

    fn with<T>(&self, then: impl FnOnce(std::sync::MutexGuard<'_, Waiting>, &Condvar) -> T) -> T {
        let (waiting, changed) = &*self.0;
        // A panic ends the whole keeper, so what is in here is never half done
        then(
            waiting.lock().unwrap_or_else(PoisonError::into_inner),
            changed,
        )
    }

    /// Nothing more comes. The writer writes what waits, and tries no longer than `limit` what fails.
    pub fn close(&self, limit: Duration) {
        self.with(|mut waiting, changed| {
            waiting.end.get_or_insert(Instant::now() + limit);
            changed.notify_all();
        });
    }

    /// For whoever starts the writer, before it runs.
    pub fn begin(&self) {
        self.with(|mut waiting, _| waiting.begun = true);
    }

    /// Waits until the writer is done if there is one, and no longer than `limit`.
    pub fn wait(&self, limit: Duration) {
        self.with(|waiting, changed| {
            let busy = |waiting: &mut Waiting| waiting.begun && !waiting.over;
            let _ = changed.wait_timeout_while(waiting, limit, busy);
        });
    }

    /// The next one, `None` when nothing came for `limit`. `Err` when nothing more will.
    fn next(&self, limit: Duration) -> Result<Option<Job>, Instant> {
        self.with(|waiting, changed| {
            let waited = changed.wait_timeout_while(waiting, limit, |waiting| {
                waiting.jobs.is_empty() && waiting.end.is_none()
            });
            let mut waiting = waited.unwrap_or_else(PoisonError::into_inner).0;
            let Some((job, bytes)) = waiting.jobs.pop_front() else {
                return waiting.end.map_or(Ok(None), Err);
            };
            waiting.bytes -= bytes;
            changed.notify_all();
            Ok(Some(job))
        })
    }

    fn over(&self) {
        self.with(|mut waiting, changed| {
            *waiting = Waiting {
                over: true,
                ..Waiting::default()
            };
            changed.notify_all();
        });
    }

    /// Whether more may come.
    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.with(|waiting, _| !waiting.over && waiting.end.is_none())
    }

    /// When Sift ends, if it does already.
    fn end(&self) -> Option<Instant> {
        self.with(|waiting, _| waiting.end)
    }

    /// Waits before the next try, or until Sift is to end.
    fn pause(&self, limit: Duration) {
        self.with(|waiting, changed| {
            let _ = changed.wait_timeout_while(waiting, limit, |waiting| waiting.end.is_none());
        });
    }
}

/// What a record takes in memory, but for what the allocator adds.
fn weight(record: &Record) -> usize {
    let paths: usize = record.files.iter().map(|f| f.path.len()).sum();
    let others = [&record.source, &record.publisher, &record.publisher_url];
    let texts = others.into_iter().flatten().chain(&record.other_keys);
    let texts: usize = texts.map(String::len).sum();
    let endings = &record.derived.extensions;
    let lists = size_of_val(&*record.files)
        + size_of_val(&*record.other_keys)
        + size_of_val(&*record.identities)
        + size_of_val(&**endings);
    let endings: usize = endings.iter().map(|e| e.name.len()).sum();
    size_of::<Record>() + record.name.len() + paths + texts + endings + lists
}

/// What the writer needs of the rest of the keeper.
pub trait Around {
    fn now(&self) -> Now;
    fn log(&self, event: Event);
    /// The store could not be saved for too long, or not at the end: Sift ends with that.
    fn failed(&self, why: files::Error);
}

/// Has the files, and is alone with them.
pub struct Writer<A> {
    pub records: Records,
    pub data: Arc<Data>,
    pub around: A,
}

struct Work<A> {
    writer: Writer<A>,
    queue: Queue,
    failing: Failing,
    /// The newest node cache, until it is written.
    nodes: Option<Vec<u8>>,
    /// Running time of the last write of it.
    wrote: Option<Duration>,
    nodes_fail: bool,
    /// It follows the store by itself. Without one nothing is found, and the crawl goes on.
    index: Option<Indexer>,
}

impl<A: Around> Writer<A> {
    /// Until the queue is closed and empty, or the disk took nothing for a minute.
    pub fn run(self, queue: &Queue) {
        let index = self.records.index();
        let index = index.map_err(|e| self.around.log(Event::IndexNotSaved(e.kind())));
        let mut work = Work {
            index: index.ok(),
            writer: self,
            queue: queue.clone(),
            failing: Failing::default(),
            nodes: None,
            wrote: None,
            nodes_fail: false,
        };
        // Whoever waits for this one is let go also when it panics
        let _over = Over(queue);
        work.run();
    }
}

struct Over<'a>(&'a Queue);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.over();
    }
}

impl<A: Around> Work<A> {
    fn run(&mut self) {
        loop {
            let done = match self.queue.next(LOOK) {
                Ok(Some(job)) => self.take(job),
                Ok(None) => true,
                Err(end) => {
                    self.last(end);
                    return;
                }
            };
            if !(done && self.tick()) {
                return;
            }
        }
    }

    /// Whether to go on.
    fn take(&mut self, job: Job) -> bool {
        match job {
            Job::Record(record, met, at) => {
                let sighting = Sighting {
                    times: met.nodes,
                    nodes: met.nodes,
                    peers: Some(met.peers),
                };
                self.put(|records| records.add(&record, sighting, at))
            }
            Job::Again(again, at) => again.iter().all(|(hash, times)| {
                let sighting = Sighting {
                    times,
                    nodes: 0,
                    peers: None,
                };
                self.put(|records| records.sight(hash, sighting, at))
            }),
            Job::Nodes(bytes) => {
                self.nodes = Some(bytes);
                true
            }
        }
    }

    /// Gives it again until there is room. False when there was none for too long.
    fn put(&mut self, mut give: impl FnMut(&mut Records) -> Result<(), Not>) -> bool {
        while give(&mut self.writer.records) == Err(Not::Full) {
            let now = self.writer.around.now();
            // It is given again right away also if there is still no room: then this waits
            let e = match self.writer.records.commit(now) {
                Ok(done) => {
                    self.committed(done, now);
                    continue;
                }
                Err(e) => e,
            };
            if !self.after(Err(e.clone()), now) {
                return false;
            }
            match self.queue.end() {
                None => self.queue.pause(AGAIN),
                Some(end) if Instant::now() + MOMENT < end => std::thread::sleep(MOMENT),
                Some(_) => {
                    self.writer.around.failed(e);
                    return false;
                }
            }
        }
        // `Not::Sound` is a record that no crawler of ours makes. It is not worth a line: the crawler is not trusted, and could
        // write as many as it likes
        true
    }

    fn tick(&mut self) -> bool {
        self.hear_the_index();
        let now = self.writer.around.now();
        let go_on = match self.writer.records.tick(now) {
            Ok(None) => true,
            Ok(Some(done)) => self.committed(done, now),
            Err(e) => self.after(Err(e), now),
        };
        let due = |wrote| now.running.saturating_sub(wrote) >= NODES;
        if self.nodes.is_some() && self.wrote.is_none_or(due) {
            self.save_nodes(now);
        }
        go_on
    }

    /// What it has, the store need not tell it again.
    fn hear_the_index(&mut self) {
        let Some(index) = &self.index else { return };
        if let Some(mark) = index.told() {
            self.writer.records.indexed(mark);
        }
        let news = index.news().into_iter();
        news.for_each(|event| self.writer.around.log(event));
    }

    /// After each commit that went well, wherever it was done.
    fn committed(&mut self, done: Done, now: Now) -> bool {
        if done.mended > 0 {
            self.writer.around.log(Event::StoreMended);
        }
        self.after(Ok(()), now)
    }

    /// After each try to save the store. False when it has gone wrong for too long (SPEC 4.9).
    fn after(&mut self, done: Result<(), files::Error>, now: Now) -> bool {
        let around = &self.writer.around;
        match (self.failing.after(done.is_ok(), now.running), done) {
            (Some(Turn::Over), _) => around.log(Event::StoreSavedAgain),
            (Some(Turn::Began), Err(e)) => around.log(Event::StoreNotSaved(e.kind())),
            (Some(Turn::TooLong), Err(e)) => {
                around.failed(e);
                return false;
            }
            _ => {}
        }
        true
    }

    /// The last commit, and what was found last. The store first: the node cache can be written again by the next run. The
    /// index loses nothing when it is not waited for to its end.
    fn last(&mut self, end: Instant) {
        self.hear_the_index();
        self.commit_by(end, |records, now| records.commit(now));
        if self.nodes.is_some() {
            self.save_nodes(self.writer.around.now());
        }
        self.hear_the_index();
        if let Some(index) = self.index.take() {
            index.stop(
                end.saturating_duration_since(Instant::now())
                    .max(index::LAST),
            );
        }
    }

    /// Tries until then, and at least once. Sift does not end as if all were well when it is in vain.
    fn commit_by(
        &mut self,
        end: Instant,
        mut commit: impl FnMut(&mut Records, Now) -> Result<Done, files::Error>,
    ) {
        loop {
            let now = self.writer.around.now();
            let e = match commit(&mut self.writer.records, now) {
                Ok(done) => {
                    self.committed(done, now);
                    break;
                }
                Err(e) => e,
            };
            self.after(Err(e.clone()), now);
            if Instant::now() + MOMENT > end {
                self.writer.around.failed(e);
                break;
            }
            std::thread::sleep(MOMENT);
        }
    }

    /// One that cannot be written costs the next start some minutes, and is no reason to end.
    fn save_nodes(&mut self, now: Now) {
        let Some(bytes) = self.nodes.take() else {
            return;
        };
        self.wrote = Some(now.running);
        let Writer { data, around, .. } = &self.writer;
        match data.save(Kept::Nodes, |f| f.write_all(&bytes)) {
            Ok(()) if self.nodes_fail => {
                self.nodes_fail = false;
                around.log(Event::SavedAgain(Kept::Nodes));
            }
            Err(e) if !self.nodes_fail => {
                self.nodes_fail = true;
                around.log(Event::NotSaved(Kept::Nodes, e.kind()));
            }
            _ => {}
        }
    }
}

impl files::Error {
    /// For the log, which takes no text.
    pub(crate) fn kind(&self) -> io::ErrorKind {
        match self {
            files::Error::Io(_, kind) => *kind,
            files::Error::Held(_) => io::ErrorKind::ResourceBusy,
            _ => io::ErrorKind::Other,
        }
    }
}

#[cfg(test)]
mod tests;
