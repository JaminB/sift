//! Stage F (SPEC 8.2, 4.1): reads an info dict, shows all of it to the filter, and hands the keeper either a record or two
//! keyed marks. Nothing of a dict goes anywhere before that, and there is no other way from the workers to the keeper.
//!
//! After a stop it reads on for a moment only: the keeper does not wait for long, and the node cache comes behind the dicts.
//!
//! One dict at a time. One of the longest takes up to 75 MB while it is read (SPEC 4.1), so it is a thread of its own beside
//! the one that sends and receives, and there is one of it.

use crate::{
    budget::Held,
    counts::Kinds,
    dicts::{Fetched, First, first},
    past::End,
    pipe::{NotSent, Outbox, Stopping},
};
use sift_core::{
    identity::{self, Lies},
    info::Unfiltered,
    mark::{InstallKey, Mark},
    pipe::Met,
    record::Record,
};
use sift_filter::sieve::Sieve;
use sift_wire::peer::Verified;
use std::{
    convert::Infallible,
    future::{Future, pending},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{Instant, sleep_until},
};

/// After a stop no dict is begun later than this. 64 MiB of those that are slowest to read would take 10 to 38 s (SPEC 8.2).
const BEGIN: Duration = Duration::from_secs(1);
/// And the one that is being read is not waited for any longer than this. The keeper gives the crawler 10 s in all, and 3 s
/// when Windows shuts down.
const READ: Duration = Duration::from_secs(2);

/// Where a dict is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    /// On a thread of its own, so that packets are taken in meanwhile.
    Aside,
    /// Right here: for a run in the simulator, which has to repeat exactly.
    Here,
    /// Here, and each takes so long by the clock of the simulator.
    #[cfg(test)]
    Slow(Duration),
}

/// What the filter reads with, and what it leaves of a torrent it refuses.
pub struct Judge {
    pub sieve: Sieve,
    pub key: InstallKey,
    /// The longest info dict.
    pub most: usize,
    pub kinds: Kinds,
}

/// What came of a dict. The marks are there for both ends: a record can still be too long for the pipe.
struct Judged {
    /// Only if the filter passed it.
    record: Option<Record>,
    lies: Option<Lies>,
    kept: End,
    marks: [Mark; 2],
}

impl Judge {
    /// A dict that cannot be read, or is over a limit, is refused like one that the filter refuses. Which of them it was
    /// nobody is told.
    /// Its room is only borrowed, so nobody else gets that before the dict was read.
    fn judge(&mut self, dict: &Verified, _room: &Held) -> Judged {
        let read = Unfiltered::parse(dict, self.most).ok();
        let passed = read.and_then(|dict| self.sieve.filter(dict).ok());
        let kept = passed.map(|cleared| {
            let record = cleared.record();
            (identity::lies(&cleared, &record), record)
        });
        let (lies, record) = kept.unzip();
        Judged {
            record,
            lies: lies.flatten(),
            kept: End::kept(dict),
            marks: Mark::both(&self.key, dict),
        }
    }
}

/// Takes dicts until no worker can bring another. While the keeper is slow it waits, and the workers behind it.
///
/// What is not read in time after a stop is given up: wiped, and neither stored nor refused, since nobody knows what it is.
/// It is met again.
pub async fn run(
    judge: Judge,
    mut dicts: mpsc::Receiver<Fetched>,
    out: Outbox,
    place: Where,
    stopping: Stopping,
) {
    read_until(judge, &mut dicts, &out, place, stopping).await;
    while let Some(fetched) = dicts.recv().await {
        fetched.claim.end(End::GivenUp);
    }
}

/// When it was asked to stop. Whoever waits for something else looks for that too, or the time would begin too late.
struct Since {
    stopping: Stopping,
    at: Option<Instant>,
}

impl Since {
    async fn stopped(&mut self) -> Instant {
        if let Some(at) = self.at {
            return at;
        }
        self.stopping.wait().await;
        *self.at.insert(Instant::now())
    }

    /// Over so long after a stop. May be dropped at any time.
    async fn after(&mut self, long: Duration) {
        let at = self.stopped().await;
        sleep_until(at + long).await;
    }

    /// Does this to the end, and notes a stop meanwhile.
    async fn during<T>(&mut self, work: impl Future<Output = T>) -> T {
        let stop = async {
            self.stopped().await;
            pending::<Infallible>().await
        };
        match first(work, stop).await {
            First::One(done) => done,
            First::Two(never) => match never {},
        }
    }
}

async fn read_until(
    mut judge: Judge,
    dicts: &mut mpsc::Receiver<Fetched>,
    out: &Outbox,
    place: Where,
    stopping: Stopping,
) {
    let mut since = Since { stopping, at: None };
    let kinds = judge.kinds.clone();
    loop {
        let First::Two(Some(fetched)) = first(since.after(BEGIN), dicts.recv()).await else {
            return;
        };
        let Fetched {
            dict,
            seen,
            sampled,
            claim,
            room,
        } = fetched;
        let read = move || {
            let judged = judge.judge(&dict, &room);
            // The dict is wiped before others get its room
            drop(dict);
            drop(room);
            (judge, judged)
        };
        let reading = async {
            match place {
                Where::Here => read(),
                // A panic ends the process, unless it was in the filter, which then refuses (SPEC 4.9)
                Where::Aside => spawn_blocking(read).await.expect("the reader is there"),
                #[cfg(test)]
                Where::Slow(long) => {
                    tokio::time::sleep(long).await;
                    read()
                }
            }
        };
        let judged;
        (judge, judged) = match first(reading, since.after(READ)).await {
            First::One(read) => read,
            // The thread cannot be halted. It has nobody to tell, and ends with the process
            First::Two(()) => return claim.end(End::GivenUp),
        };
        let met = Met {
            nodes: sampled.into(),
            peers: seen,
        };
        let lies = judged.lies;
        let end = since.during(hand_over(judged, met, out)).await;
        if matches!(end, End::Kept(_)) {
            kinds.count(lies);
        }
        claim.end(end);
    }
}

/// The torrent is decided once the keeper is certain to hear of it.
async fn hand_over(judged: Judged, met: Met, out: &Outbox) -> End {
    let Judged {
        record,
        kept,
        marks,
        ..
    } = judged;
    if let Some(record) = record {
        match out.record(record, met).await {
            Ok(()) => return kept,
            Err(NotSent::Gone) => return End::GivenUp,
            Err(NotSent::TooLong) => {}
        }
    }
    match out.refused(marks).await {
        Ok(()) => End::Refused(marks),
        Err(_) => End::GivenUp,
    }
}

#[cfg(test)]
mod tests;
