//! Stage F (SPEC 8.2, 4.1): reads an info dict, shows all of it to the filter, and hands the keeper either a record or two
//! keyed marks. Nothing of a dict goes anywhere before that, and there is no other way from the workers to the keeper.
//!
//! One dict at a time. One of the longest takes up to 75 MB while it is read (SPEC 4.1), so it is a thread of its own beside
//! the one that sends and receives, and there is one of it.

use crate::{
    dicts::Fetched,
    past::End,
    pipe::{NotSent, Outbox},
};
use sift_core::{
    info::Unfiltered,
    mark::{InstallKey, Mark},
    pipe::Met,
    record::Record,
};
use sift_filter::sieve::Sieve;
use sift_wire::peer::Verified;
use tokio::{sync::mpsc, task::spawn_blocking};

/// Where a dict is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    /// On a thread of its own, so that packets are taken in meanwhile.
    Aside,
    /// Right here: for a run in the simulator, which has to repeat exactly.
    Here,
}

/// What the filter reads with, and what it leaves of a torrent it refuses.
pub struct Judge {
    pub sieve: Sieve,
    pub key: InstallKey,
    /// The longest info dict.
    pub most: usize,
}

/// What came of a dict. The marks are there for both ends: a record can still be too long for the pipe.
struct Judged {
    /// Only if the filter passed it.
    record: Option<Record>,
    kept: End,
    marks: [Mark; 2],
}

impl Judge {
    /// A dict that cannot be read, or is over a limit, is refused like one that the filter refuses. Which of them it was
    /// nobody is told.
    fn judge(&mut self, dict: &Verified) -> Judged {
        let read = Unfiltered::parse(dict, self.most).ok();
        let passed = read.and_then(|dict| self.sieve.filter(dict).ok());
        Judged {
            record: passed.map(|cleared| cleared.record()),
            kept: End::kept(dict),
            marks: Mark::both(&self.key, dict),
        }
    }
}

/// Takes dicts until no worker can bring another. While the keeper is slow it waits, and the workers behind it.
pub async fn run(mut judge: Judge, mut dicts: mpsc::Receiver<Fetched>, out: Outbox, place: Where) {
    while let Some(fetched) = dicts.recv().await {
        let Fetched {
            dict,
            seen,
            sampled,
            claim,
            room,
        } = fetched;
        let read = move || {
            let judged = judge.judge(&dict);
            // The dict is wiped before others get its room
            drop(dict);
            drop(room);
            (judge, judged)
        };
        let judged;
        (judge, judged) = match place {
            Where::Here => read(),
            // A panic ends the process, unless it was in the filter, which then refuses (SPEC 4.9)
            Where::Aside => spawn_blocking(read).await.expect("the reader is there"),
        };
        let met = Met {
            nodes: sampled.into(),
            peers: seen,
        };
        claim.end(hand_over(judged, met, &out).await);
    }
}

/// The torrent is decided once the keeper is certain to hear of it.
async fn hand_over(judged: Judged, met: Met, out: &Outbox) -> End {
    let Judged {
        record,
        kept,
        marks,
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
