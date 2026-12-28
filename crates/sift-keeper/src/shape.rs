//! What the crawler tells of its counts (SPEC 10.2, 10.4), until it is in `shape.redb`.
//!
//! ```text
//! reader of the pipe  --[numbers, added up]-->  this thread  -->  shape.redb, about once an hour
//! ```
//!
//! **Nothing waits for it.** Whoever reads the pipe only adds to numbers in memory, of which there are never more than
//! [`HOURS`] hours and [`DAYS`] days. The file has a thread of its own, so a slow disk holds up neither the crawl nor the store, and
//! one that cannot be written costs the history of the plates and nothing else: it is said once in the log, and tried again.
//!
//! **The crawler is not believed.** Each number has the bound of what a crawler can come to ([`Hour::count`]), and the day of a
//! snapshot has to be one of the last two by the keeper's own clock.
//!
//! What the file holds, and what it must not, is in [`sift_store::shape`].

use crate::{
    deny::Now,
    files::{self, Data, Error},
    log::Event,
    records::disk::{Disk, SOON},
    storing::Around,
};
use sift_core::{
    pipe::Counter,
    shape::{Figures, Kinds, Snapshot},
};
use sift_store::shape::{self, Hour};
use sift_sys::owner_only;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NAME: &str = "shape.redb";
/// How often it is looked whether there is something to write.
const LOOK: Duration = Duration::from_secs(60);
/// Between two writes at least, and after one that went wrong.
const APART: Duration = Duration::from_secs(10 * 60);
/// How long the end waits for the last write at most.
pub const LAST: Duration = Duration::from_secs(1);
/// Hours and days that wait at most. When the file cannot be written for longer, the oldest are lost.
const HOURS: usize = 48;
const DAYS: usize = 2;
/// The start of 2026 as an hour. A clock that says less was never set.
const CLOCK_IS_SET: u32 = 1_767_225_600 / 3600;

/// What is not in the file yet.
#[derive(Debug, Default)]
struct Waiting {
    hours: BTreeMap<u32, Hour>,
    days: Vec<Snapshot>,
}

impl Waiting {
    fn hour(&mut self, at: u32, with: impl FnOnce(&mut Hour)) {
        if at < CLOCK_IS_SET {
            return;
        }
        with(self.hours.entry(at).or_default());
        while self.hours.len() > HOURS {
            self.hours.pop_first();
        }
    }

    fn day(&mut self, new: Snapshot) {
        match self.days.iter_mut().find(|d| d.day == new.day) {
            Some(day) => day.join(&new),
            None => self.days.push(new),
        }
        self.days.sort_by_key(|d| d.day);
        while self.days.len() > DAYS {
            self.days.remove(0);
        }
    }

    /// Takes out what can be written: all days, and the hours before `now`. An hour that goes on would lose with each write what
    /// rounding takes away.
    fn take(&mut self, now: Option<u32>) -> Self {
        let on = now.map_or(BTreeMap::new(), |now| self.hours.split_off(&now));
        Self {
            hours: std::mem::replace(&mut self.hours, on),
            days: std::mem::take(&mut self.days),
        }
    }

    /// Puts back what could not be written. What came meanwhile is the later part.
    fn put_back(&mut self, old: Self) {
        for (at, mut hour) in old.hours {
            self.hour(at, |new| {
                hour.join(new);
                *new = hour;
            });
        }
        old.days.into_iter().for_each(|day| self.day(day));
    }

    fn is_empty(&self) -> bool {
        self.hours.is_empty() && self.days.is_empty()
    }
}

#[derive(Debug, Default)]
struct Inside {
    waiting: Waiting,
    /// What the panel said last. All of it is only here, for as long as Sift runs.
    figures: Option<Figures>,
    /// Nothing more comes.
    closed: bool,
    /// There is a thread that writes, or will be in a moment.
    begun: bool,
    over: bool,
}

/// The numbers, and the way to the thread that writes them.
#[derive(Clone, Default)]
pub struct Shapes(Arc<(Mutex<Inside>, Condvar)>);

/// Lets the thread end, also when there was no crawler, and gives it [`LAST`] for that.
pub struct Shut(Shapes);

impl Drop for Shut {
    fn drop(&mut self) {
        self.0.close();
        self.0.wait(LAST);
    }
}

impl Shapes {
    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn count(&self, counter: Counter, more: u32, now: SystemTime) {
        let waiting = &mut self.inside().waiting;
        waiting.hour(hour(now), |hour| hour.count(counter, more));
    }

    pub fn figures(&self, figures: Figures, now: SystemTime) {
        let mut inside = self.inside();
        inside.figures = Some(figures);
        let coverage = Some(figures.into());
        inside
            .waiting
            .hour(hour(now), |hour| hour.coverage = coverage);
    }

    pub fn kinds(&self, kinds: Kinds, now: SystemTime) {
        let waiting = &mut self.inside().waiting;
        waiting.hour(hour(now), |hour| hour.kinds = Some(kinds));
    }

    /// Of today or of yesterday, which may have ended a moment ago.
    pub fn snapshot(&self, snapshot: Snapshot, now: SystemTime) {
        let (hour, day) = (hour(now), hour(now) / 24);
        // By subtraction from the keeper's own: any day may stand in what the crawler sends
        if hour >= CLOCK_IS_SET && day.checked_sub(snapshot.day).is_some_and(|ago| ago <= 1) {
            self.inside().waiting.day(snapshot);
        }
    }

    /// What the panel said last, for `/v1/stats` (SPEC 9.2). As it is: SPEC 8.5 says why nothing exact may stand beside it.
    pub fn latest(&self) -> Option<Figures> {
        self.inside().figures
    }

    /// Starts the thread. Nobody joins it: a disk that hangs would hold up the end of Sift for as long as it likes. A write that the
    /// end of the process cuts off is as good as never begun.
    pub fn start(&self, data: Arc<Data>, around: impl Around + Send + 'static) -> Shut {
        self.inside().begun = true;
        let shapes = self.clone();
        thread::spawn(move || {
            let _over = Over(&shapes);
            // Given back before it is said that this is over: the lock on the directory hangs on it
            let data = data;
            shapes.run(&data, &around);
        });
        Shut(self.clone())
    }

    pub fn close(&self) {
        self.inside().closed = true;
        self.0.1.notify_all();
    }

    /// Waits until the last write is done if there is anybody to do it, and no longer than `limit`.
    pub fn wait(&self, limit: Duration) {
        let busy = |inside: &mut Inside| inside.begun && !inside.over;
        let _ = self.0.1.wait_timeout_while(self.inside(), limit, busy);
    }

    /// Writes until it is closed, and then once more.
    fn run(&self, data: &Data, around: &impl Around) {
        let mut file = File::new(data);
        let mut wrote: Option<Duration> = None;
        loop {
            let open = |inside: &mut Inside| !inside.closed;
            let waited = self.0.1.wait_timeout_while(self.inside(), LOOK, open);
            let mut inside = waited.unwrap_or_else(PoisonError::into_inner).0;
            let last = inside.closed;
            drop(inside);
            let now = around.now();
            let due = wrote.is_none_or(|at| now.running.saturating_sub(at) >= APART);
            if !due && !last {
                continue;
            }
            inside = self.inside();
            let taken = inside.waiting.take((!last).then(|| hour(now.wall)));
            drop(inside);
            if !taken.is_empty() {
                wrote = Some(now.running);
                let done = file.write(&taken, now, around);
                if !done {
                    self.inside().waiting.put_back(taken);
                }
            }
            if last {
                return;
            }
        }
    }
}

struct Over<'a>(&'a Shapes);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.inside().over = true;
        self.0.0.1.notify_all();
    }
}

/// `shape.redb` in the data directory. Open only while something is written.
struct File<'a> {
    data: &'a Data,
    path: PathBuf,
    failing: bool,
    /// It was set aside once in this run. A disk that damages the next one too would be filled with them.
    set_aside: bool,
}

impl<'a> File<'a> {
    fn new(data: &'a Data) -> Self {
        Self {
            data,
            path: data.dir().join(NAME),
            failing: false,
            set_aside: false,
        }
    }

    /// Whether it is done. What goes wrong is said once.
    fn write(&mut self, what: &Waiting, now: Now, around: &impl Around) -> bool {
        let mut done = self.add(what);
        if matches!(done, Err(Error::Unreadable(_))) && !self.set_aside {
            let aside = self.data.unused(NAME, now.wall);
            done = files::rename(&self.path, &aside, NAME).and_then(|()| {
                self.set_aside = true;
                around.log(Event::ShapeSetAside);
                self.add(what)
            });
        }
        match &done {
            Ok(()) if self.failing => around.log(Event::ShapeSavedAgain),
            Err(e) if !self.failing => around.log(Event::ShapeNotSaved(e.kind())),
            _ => {}
        }
        self.failing = done.is_err();
        done.is_ok()
    }

    fn add(&self, what: &Waiting) -> Result<(), Error> {
        if !files::there(&self.path) {
            self.make()?;
        }
        shape::add(Box::new(self.open()?), &what.days, &what.hours).map_err(error)
    }

    /// Under another name first: one that is cut off is no file of ours.
    fn make(&self) -> Result<(), Error> {
        let new = files::temporary(&self.path);
        files::remove(&new).map_err(files::io(NAME))?;
        let file = files::create_owned(&new, NAME)?;
        let disk = Disk::open(file, SOON).map_err(files::io(NAME))?;
        shape::make(Box::new(disk)).map_err(error)?;
        files::rename(&new, &self.path, NAME)?;
        files::sync_folder(self.data.dir()).map_err(files::io(NAME))
    }

    fn open(&self) -> Result<Disk, Error> {
        // Asked first, since opening a named pipe would wait for ever
        let what = fs::metadata(&self.path).map_err(files::io(NAME))?;
        if !what.is_file() {
            return Err(Error::Unreadable(NAME));
        }
        let mut open = OpenOptions::new();
        let file = open.read(true).write(true).open(&self.path);
        let file = file.map_err(files::io(NAME))?;
        files::owners_alone(owner_only::is(&file), NAME)?;
        Disk::open(file, SOON).map_err(files::io(NAME))
    }
}

fn error(fault: sift_store::shape::Fault) -> Error {
    use sift_store::shape::Fault;
    match fault {
        Fault::InUse => Error::Held(NAME),
        Fault::Io(kind) => Error::Io(NAME, kind),
        Fault::Newer => Error::Newer(NAME),
        Fault::Damaged | Fault::Older => Error::Unreadable(NAME),
    }
}

/// Since 1970, in UTC.
fn hour(now: SystemTime) -> u32 {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    u32::try_from(secs / 3600).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
