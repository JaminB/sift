//! `sift run`: the files, then the crawler, until one of them ends.

use crate::{
    config::{self, Config, Egress},
    crawler::{Crawler, Limits, Sink, Stopper},
    files::{self, Data, Kept, Loaded},
    log::{Event, Log},
    places::Places,
};
use sift_core::{
    mark::{InstallKey, Mark},
    pipe::{self, Counter, Settings, Start},
    record::Record,
};
use sift_sys::sandbox;
use std::{
    error::Error,
    io::{self, Write},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

/// Runs until the crawler has ended. `program` with `argument` is the crawler.
pub fn run(
    places: &Places,
    crawler: Crawler,
    program: &Path,
    argument: &str,
) -> Result<(), Box<dyn Error>> {
    let config = config::load(&places.config)?;
    let data = Data::open(&places.data)?;
    let log = Shared::new(Log::open(&data)?, crawler.stopper());
    log.write(Event::Started);
    if config.egress == Egress::Unset {
        log.write(Event::NoWayOut);
    }
    let start = start(&config, &data)?;
    let ended = crawler.run(program, argument, start, log.clone(), Limits::default());
    log.write(match ended {
        Ok(Err(fault)) => Event::CrawlerEnded(fault),
        _ => Event::Stopped,
    });
    ended??;
    if log.not_offline.load(Ordering::Relaxed) {
        return Err(Event::NotOffline.to_string().into());
    }
    Ok(())
}

/// What the crawler is handed. The rule set, the node cache and the two sets come with the issues that make them; until
/// there is a rule set nothing may be fetched (SPEC 4.9).
fn start(config: &Config, data: &Data) -> Result<Start, files::Error> {
    let key = |bytes: &[u8]| bytes.try_into().ok().map(InstallKey::new);
    let install_key = match data.load(Kept::InstallKey, SystemTime::now(), key)? {
        Loaded::Fine(key) => Some(key),
        Loaded::Missing | Loaded::SetAside => None,
    };
    let tunnel = match &config.egress {
        Egress::WireGuard { config } => Some(files::load_tunnel(config)?),
        _ => None,
    };
    Ok(Start::new(Settings {
        install_key,
        tunnel,
        budget: config.budget,
    }))
}

/// The log, which outlives the crawler. There is no store yet, so it is also all that the crawler's messages reach.
#[derive(Clone)]
struct Shared {
    log: Arc<Mutex<Log>>,
    stopper: Stopper,
    not_offline: Arc<AtomicBool>,
}

impl Shared {
    fn new(log: Log, stopper: Stopper) -> Self {
        Self {
            log: Arc::new(Mutex::new(log)),
            stopper,
            not_offline: Arc::default(),
        }
    }

    fn write(&self, event: Event) {
        if let Ok(mut log) = self.log.lock() {
            log.write(event, SystemTime::now());
        }
    }
}

/// To whoever started Sift. A keeper whose output was closed goes on all the same.
fn say(words: impl std::fmt::Display) {
    let _ = writeln!(io::stdout(), "{words}");
}

impl Sink for Shared {
    /// Not earlier: what the keeper gives up here, a crawler started afterwards would not have either.
    fn ready(&mut self) {
        self.write(Event::Sandboxed);
        if sandbox::no_connections().is_err() {
            self.write(Event::NotOffline);
            self.not_offline.store(true, Ordering::Relaxed);
            self.stopper.stop();
            return;
        }
        say(sandbox::WORDS);
    }
    fn record(&mut self, _: Record) {}
    fn refused(&mut self, _: Mark) {}
    fn count(&mut self, _: Counter, _: u32) {}
    fn event(&mut self, event: pipe::Event) {
        let line = Event::Crawler(event);
        self.write(line);
        if event == pipe::Event::NoLandlock {
            say(line);
        }
    }
    fn events_lost(&mut self, number: u64) {
        self.write(Event::CrawlerCutShort(number));
    }
    fn finish(&mut self) {}
}

#[cfg(test)]
mod tests;
