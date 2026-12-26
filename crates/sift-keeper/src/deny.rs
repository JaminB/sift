//! `deny.bin` and `install.key` on the disk (SPEC 4.4, 4.9). What is in the file is decided in `sift_store::deny`.
//!
//! Every error of [`install_key`] and [`Deny::open`] means that the crawler does not start. The files are left as they are.

use crate::files::{Data, Error, Kept, Loaded};
use sift_core::mark::{InstallKey, Mark};
use sift_store::deny::{Bad, Entry, SLOTS, Set, Slots};
use std::{
    fs::File,
    io::{self, Write},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Reads the key, or makes it of `fresh`: 32 bytes from the system's random numbers, used at the first start only.
///
/// With a list there and no key this is an error (`KeyGone`). A new key would make every mark meaningless, and what was
/// refused would be fetched again.
pub fn install_key(data: &Data, now: SystemTime, fresh: [u8; 32]) -> Result<InstallKey, Error> {
    let parse = |bytes: &[u8]| bytes.try_into().ok().map(InstallKey::new);
    match data.load(Kept::InstallKey, now, parse)? {
        Loaded::Fine(key) => Ok(key),
        Loaded::Missing | Loaded::SetAside => {
            data.save(Kept::InstallKey, |f| f.write_all(&fresh))?;
            Ok(InstallKey::new(fresh))
        }
    }
}

/// The do-not-fetch set and its file. The keeper alone has one.
#[derive(Debug)]
pub struct Deny {
    data: Arc<Data>,
    key: InstallKey,
    set: Set,
    /// Where the next marks go. Without it the file has to be written anew, and may hold less than `set` until it is.
    slots: Option<Slots>,
    /// In `set` and not yet in the file. Empty while there are no `slots`.
    pending: Vec<Entry>,
}

impl Deny {
    /// Reads the list, or begins one when there is none. A list that is there and cannot be read is never an empty one.
    pub fn open(data: Arc<Data>, key: InstallKey, now: SystemTime) -> Result<Deny, Error> {
        let mut bad = None;
        let loaded = data.load(Kept::Deny, now, |bytes| {
            Set::read(bytes, &key).map_err(|why| bad = Some(why)).ok()
        });
        let (set, slots) = match loaded {
            Ok(Loaded::Fine(found)) => (found.set, (!found.torn).then_some(found.slots)),
            Ok(Loaded::Missing | Loaded::SetAside) => (Set::new(secs(now)), None),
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
        };
        // Whether the file can be written is better known before the first refusal
        deny.commit(now)?;
        Ok(deny)
    }

    /// Adds a mark: held from now on, durable after the next [`commit`](Deny::commit).
    pub fn add(&mut self, mark: &Mark) {
        let entry = mark.into();
        if self.set.insert(entry) && self.slots.is_some() {
            self.pending.push(entry);
            if self.pending.len() > SLOTS {
                self.write_anew();
            }
        }
    }

    pub fn holds(&self, mark: &Mark) -> bool {
        self.set.holds(mark.into())
    }

    /// Makes what was added durable, and begins a new generation when it is time. To be called every second or so.
    ///
    /// After an error the marks are still held here and the next call tries again, but a restart would forget them, so
    /// the caller has to stop the crawl until it works. On a full disk marks still go into the slots.
    pub fn commit(&mut self, now: SystemTime) -> Result<(), Error> {
        // What went wrong with the slots will show again, or is over, when the file is written anew
        if self.set.age(secs(now)) || !self.append().unwrap_or(false) {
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
        Ok(())
    }

    /// The bytes the crawler's `View` is built from. A copy, since the crawler opens no file (SPEC 3).
    pub fn copy_to(&self, out: &mut impl Write) -> io::Result<()> {
        self.set.write(&self.key, out).map(drop)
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

fn secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests;
