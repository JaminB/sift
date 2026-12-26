//! `deny.bin` and `install.key` on the disk (SPEC 4.4, 4.9). What is in the file is decided in `sift_store::deny`.
//!
//! Every error of [`install_key`] and [`Deny::open`] means that the crawler does not start. The files are left as they are.

use crate::{
    files::{Data, Error, Kept, Loaded},
    log::Event,
};
use sift_core::mark::{InstallKey, Mark};
use sift_store::deny::{Bad, Clock, Entry, Pieces, Quota, SLOTS, Set, Slots, many_a_day};
use std::{
    fmt,
    fs::File,
    io::{self, Write},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How long marks wait to be written together. Each write costs the disk a few pages and a sync, however few marks there
/// are. A crash loses the marks of this time, and those torrents are fetched, and refused, once more.
const TOGETHER: Duration = Duration::from_secs(10);
/// How long after a failed try the next one comes. Each may write the whole file.
const AGAIN: Duration = Duration::from_secs(5);

/// The time of day, which may be wrong, and the time since the keeper started, which only goes on.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub wall: SystemTime,
    pub running: Duration,
}

/// Reads the key, or makes it of `fresh`: 32 bytes from the system's random numbers, used at the first start only.
///
/// With a list there and no key this is an error (`KeyGone`). A new key would make every mark meaningless, and what was
/// refused would be fetched again.
pub fn install_key(data: &Data, now: SystemTime, fresh: [u8; 32]) -> Result<Key, Error> {
    let parse = |bytes: &[u8]| bytes.try_into().ok().map(InstallKey::new);
    match data.load(Kept::InstallKey, now, parse)? {
        Loaded::Fine(key) => Ok(Key { key, made: false }),
        Loaded::Missing | Loaded::SetAside => {
            data.save(Kept::InstallKey, |f| f.write_all(&fresh))?;
            let key = InstallKey::new(fresh);
            Ok(Key { key, made: true })
        }
    }
}

/// What [`install_key`] found or made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub key: InstallKey,
    /// This is a first start, so no list is missing.
    pub made: bool,
}

/// The do-not-fetch set and its file. The keeper alone has one.
pub struct Deny {
    data: Arc<Data>,
    key: InstallKey,
    set: Set,
    /// Where the next marks go. Without it the file has to be written anew, and may hold less than `set` until it is.
    slots: Option<Slots>,
    /// In `set` and not yet in the file. Empty while there are no `slots`, so marks that wait for a disk that does not work
    /// take no memory but that of the set, which has an end.
    pending: Vec<Entry>,
    clock: Clock,
    /// Running time of the last commit, and whether it went wrong.
    tried: Duration,
    failed: bool,
    hour: Quota,
    day: Quota,
    /// Marks of the keeper's own went past what this generation was made for, and the log was told.
    crowded: bool,
}

impl fmt::Debug for Deny {
    /// Without a number: how many marks wait says how many torrents were just refused.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Deny")
    }
}

impl Deny {
    /// Reads the list, or begins one when there is none. A list that is there and cannot be read or written is an error and
    /// never an empty list. The events are for the log and for whoever started Sift: marks are gone, but it can go on.
    ///
    /// `an_hour` limits what [`refused`](Deny::refused) takes; `sift_store::deny::marks_an_hour` says how many.
    pub fn open(
        data: Arc<Data>,
        key: Key,
        an_hour: u32,
        now: Now,
    ) -> Result<(Deny, Vec<Event>), Error> {
        let Key { key, made } = key;
        let mut bad = None;
        let loaded = data.load(Kept::Deny, now.wall, |bytes| {
            Set::read(bytes, &key).map_err(|why| bad = Some(why)).ok()
        });
        let mut events = Vec::new();
        let (set, slots) = match loaded {
            Ok(Loaded::Fine(found)) => {
                // Better known now than at the first refusal
                let file = data.reopen(Kept::Deny)?;
                // A keeper that was killed may have left marks that the disk does not have yet, and the next count will say
                // that they are safe
                file.sync_data()
                    .map_err(|e| Error::Io(Kept::Deny.name(), e.kind()))?;
                events.extend(found.torn.then_some(Event::DenyCutOff));
                events.extend(found.lost.then_some(Event::DenyLost));
                (found.set, events.is_empty().then_some(found.slots))
            }
            Ok(Loaded::Missing | Loaded::SetAside) => {
                events.extend((!made).then_some(Event::DenyMissing));
                (Set::new(secs(now.wall)), None)
            }
            Err(Error::Unreadable(name)) if bad == Some(Bad::OtherKey) => {
                return Err(Error::OtherKey(name));
            }
            Err(e) => return Err(e),
        };
        let mut deny = Deny {
            data,
            key,
            set,
            slots,
            pending: Vec::new(),
            clock: Clock::default(),
            tried: now.running,
            failed: false,
            hour: Quota::new(an_hour, 3600),
            day: Quota::new(many_a_day(an_hour), 86_400),
            crowded: false,
        };
        deny.commit(now)?;
        Ok((deny, events))
    }

    /// Adds a mark the crawler sent, unless it sent more than its budget can bring or the set is full. The crawler may be in
    /// other hands, and each mark bars a torrent. One that is not taken is fetched, and refused, again: at once after the
    /// next start, or once a week while the crawler finds the set full.
    ///
    /// Gives what to write into the log. It says nothing about how many.
    #[must_use]
    pub fn refused(&mut self, mark: &Mark, running: Duration) -> Option<Event> {
        let running = running.as_secs();
        if self.holds(mark) {
            return None;
        }
        if let Some(event) = not_taken(self.set.full(), &mut self.hour, running) {
            return self.hour.tell(running).then_some(event);
        }
        self.insert(mark);
        let many = !self.day.take(running) && self.day.tell(running);
        many.then_some(Event::DenyMany)
    }

    /// Adds a mark of the keeper's own, from a report, an operator's list or a new rule set. Always: the crawler's filter
    /// might let that torrent pass. Held from now on, durable after the next [`commit`](Deny::commit).
    ///
    /// Gives what to write into the log when the set gets more than it was made for: once a generation and run.
    #[must_use]
    pub fn add(&mut self, mark: &Mark) -> Option<Event> {
        let full = self.set.full();
        if !self.insert(mark) || !full || self.crowded {
            return None;
        }
        self.crowded = true;
        Some(Event::DenyCrowded)
    }

    fn insert(&mut self, mark: &Mark) -> bool {
        let entry = mark.into();
        let new = self.set.insert(entry);
        if new && self.slots.is_some() {
            self.pending.push(entry);
            if self.pending.len() > SLOTS {
                self.write_anew();
            }
        }
        new
    }

    pub fn holds(&self, mark: &Mark) -> bool {
        self.set.holds(mark.into())
    }

    /// To be called every second or so: a [`commit`](Deny::commit) when the last one is 10 s old, or 5 s if it went wrong.
    /// `false` if it is not time yet.
    pub fn tick(&mut self, now: Now) -> Result<bool, Error> {
        let wait = match (self.failed, &self.slots) {
            (true, _) => AGAIN,
            (false, Some(_)) => TOGETHER,
            (false, None) => Duration::ZERO,
        };
        if now.running.saturating_sub(self.tried) < wait {
            return Ok(false);
        }
        self.commit(now).map(|()| true)
    }

    /// Makes what was added durable, and begins a new generation when it is time. For the end of a run, and after a report.
    ///
    /// After an error the marks are still held here and the next call tries again, but a restart would forget them, so
    /// the caller has to stop the crawl when it goes on. On a full disk marks still go into the slots.
    pub fn commit(&mut self, now: Now) -> Result<(), Error> {
        (self.tried, self.failed) = (now.running, true);
        let wall = secs(now.wall);
        let aged = self.clock.steady(wall, now.running.as_secs()) && self.set.age(wall);
        self.crowded &= !aged;
        // What went wrong with the slots will show again, or is over, when the file is written anew
        if aged || !self.append().unwrap_or(false) {
            self.write_anew();
        }
        if self.slots.is_none() {
            let mut slots = None;
            self.data.save(Kept::Deny, |f| {
                slots = Some(self.set.write(&self.key, f)?);
                Ok(())
            })?;
            self.slots = slots;
        }
        self.failed = false;
        Ok(())
    }

    /// The bytes the crawler's `View` is built from, since the crawler opens no file (SPEC 3).
    pub fn pieces(&self) -> Pieces<'_> {
        self.set.pieces(&self.key)
    }

    fn write_anew(&mut self) {
        self.slots = None;
        self.pending.clear();
    }

    /// `false` when the file has to be written anew, since it is not the one that was written last. An error means the
    /// same, and that there is no room for all of them is one.
    fn append(&mut self) -> Result<bool, Error> {
        let Some(slots) = &mut self.slots else {
            return Ok(false);
        };
        if self.pending.is_empty() {
            return Ok(true);
        }
        let failed = |e: io::Error| Error::Io(Kept::Deny.name(), e.kind());
        let mut file = self.data.reopen(Kept::Deny)?;
        if !slots.belong_to(&mut file).map_err(failed)? {
            return Ok(false);
        }
        // The length stays the same, so the data is all there is to make durable
        slots
            .append(&self.key, &self.pending, &mut file, File::sync_data)
            .map_err(failed)?;
        self.pending.clear();
        Ok(true)
    }
}

/// Why the crawler's next mark is not taken, if it is not.
fn not_taken(full: bool, hour: &mut Quota, running: u64) -> Option<Event> {
    if full {
        Some(Event::DenyFull)
    } else if !hour.take(running) {
        Some(Event::DenyTooFast)
    } else {
        None
    }
}

fn secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests;
