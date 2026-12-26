//! `sift run`: the files, then the crawler, until one of them ends.

use crate::{
    config::{self, Config, Egress},
    crawler::{Crawler, Limits, Sink, Stopper},
    deny::{Deny, Key, Now},
    files::{self, Data, Kept, Loaded},
    log::{Event, Log},
    places::Places,
};
use sift_core::{
    mark::{InstallKey, Mark},
    pipe::{self, Counter, Part, Settings, Start},
    record::Record,
};
use sift_store::deny::marks_an_hour;
use sift_wire::wiped::Wiped;
use std::{
    error::Error,
    io,
    path::Path,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

/// How often what waits to be saved is looked at.
const LOOK: Duration = Duration::from_secs(1);

/// Runs until the crawler has ended. `program` with `argument` is the crawler.
pub fn run(
    places: &Places,
    crawler: Crawler,
    program: &Path,
    argument: &str,
) -> Result<(), Box<dyn Error>> {
    let config = config::load(&places.config)?;
    let data = Arc::new(Data::open(&places.data)?);
    let desk = Desk::new(Log::open(&data)?, crawler.stopper());
    desk.write(Event::Started);
    if config.egress == Egress::Unset {
        desk.write(Event::NoWayOut);
    }
    let (start, deny, missing) = start(&config, &data, desk.now())?;
    missing.into_iter().for_each(|event| desk.write(event));
    desk.with(|inside| inside.deny = deny);
    let (done, wait) = mpsc::channel::<()>();
    let ended = thread::scope(|scope| {
        let looking = desk.clone();
        scope.spawn(move || {
            looking.save_until(&wait, LOOK);
        });
        // Dropped at the end, also by a panic, so that the other thread ends
        let _done = done;
        crawler.run(program, argument, start, desk.clone(), Limits::default())
    });
    desk.write(match ended {
        Ok(Err(fault)) => Event::CrawlerEnded(fault),
        _ => Event::Stopped,
    });
    if let Some(failed) = desk.with(|inside| inside.failed.take()).flatten() {
        return Err(failed.into());
    }
    Ok(ended??)
}

/// What the crawler is handed, the do-not-fetch set to go on with, and what the log has to say about it. The rule set, the
/// node cache and the stored-hash filter come with the issues that make them; until there is a rule set nothing may be
/// fetched (SPEC 4.9).
///
/// The key is made by the issue that starts the crawl. Without one there is no set either, and nothing may be fetched.
fn start(
    config: &Config,
    data: &Arc<Data>,
    now: Now,
) -> Result<(Start, Option<Deny>, Vec<Event>), files::Error> {
    let key = |bytes: &[u8]| bytes.try_into().ok().map(InstallKey::new);
    let install_key = match data.load(Kept::InstallKey, now.wall, key)? {
        Loaded::Fine(key) => Some(key),
        Loaded::Missing | Loaded::SetAside => None,
    };
    let tunnel = match &config.egress {
        Egress::WireGuard { config } => Some(files::load_tunnel(config)?),
        _ => None,
    };
    let (mut deny, mut events) = (None, Vec::new());
    if let Some(key) = install_key.clone() {
        let an_hour = marks_an_hour(config.budget.queries, config.budget.connections);
        let key = Key { key, made: false };
        let (set, missing) = Deny::open(data.clone(), key, an_hour, now)?;
        (deny, events) = (Some(set), missing);
    }
    let mut start = Start::new(Settings {
        install_key,
        tunnel,
        budget: config.budget,
    });
    if let Some(deny) = &deny {
        let pieces = deny.pieces();
        let mut bytes = Wiped::with_capacity(pieces.bytes());
        pieces.iter().for_each(|piece| bytes.push(piece));
        start.set(Part::Denied, bytes);
    }
    Ok((start, deny, events))
}

/// Where the crawler's messages end: the log, which outlives the crawler, and the do-not-fetch set. There is no store yet.
#[derive(Clone)]
struct Desk(Arc<Mutex<Inside>>);

struct Inside {
    log: Log,
    deny: Option<Deny>,
    began: Instant,
    stopper: Stopper,
    /// Why refusals could not be saved.
    failed: Option<files::Error>,
}

impl Desk {
    fn new(log: Log, stopper: Stopper) -> Self {
        Self(Arc::new(Mutex::new(Inside {
            log,
            deny: None,
            began: Instant::now(),
            stopper,
            failed: None,
        })))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inside) -> T) -> Option<T> {
        self.0.lock().ok().map(|mut inside| f(&mut inside))
    }

    fn write(&self, event: Event) {
        self.with(|inside| inside.log.write(event, SystemTime::now()));
    }

    fn now(&self) -> Now {
        Now {
            wall: SystemTime::now(),
            running: self
                .with(|inside| inside.began.elapsed())
                .unwrap_or_default(),
        }
    }

    /// Saves what waits, until the other end of `over` is gone.
    fn save_until(&self, over: &Receiver<()>, every: Duration) {
        while over.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
            self.save(Deny::tick);
        }
    }

    /// What is refused has to be remembered. If it cannot be, the crawler stops, and Sift with it (SPEC 4.9).
    fn save(&self, how: impl FnOnce(&mut Deny, Now) -> Result<(), files::Error>) {
        let now = self.now();
        self.with(|inside| {
            let Some(Err(e)) = inside.deny.as_mut().map(|deny| how(deny, now)) else {
                return;
            };
            if inside.failed.is_none() {
                let kind = match e {
                    files::Error::Io(_, kind) => kind,
                    _ => io::ErrorKind::Other,
                };
                inside
                    .log
                    .write(Event::NotSaved(Kept::Deny, kind), now.wall);
                inside.failed = Some(e);
                inside.stopper.stop();
            }
        });
    }
}

impl Sink for Desk {
    fn record(&mut self, _: Record) {}
    fn refused(&mut self, mark: Mark) {
        let now = self.now();
        self.with(|inside| {
            let deny = inside.deny.as_mut();
            if let Some(event) = deny.and_then(|deny| deny.refused(&mark, now.running)) {
                inside.log.write(event, now.wall);
            }
        });
    }
    fn count(&mut self, _: Counter, _: u32) {}
    fn event(&mut self, event: pipe::Event) {
        self.write(Event::Crawler(event));
    }
    fn events_lost(&mut self, number: u64) {
        self.write(Event::CrawlerCutShort(number));
    }
    fn finish(&mut self) {
        self.save(Deny::commit);
    }
}

#[cfg(test)]
mod tests;
