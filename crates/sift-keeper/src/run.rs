//! `sift run`: the files, then the crawler, until one of them ends.

use crate::{
    config::{self, Config, Egress},
    crawler::{Crawler, Limits, Sink},
    files::{self, Data, Kept, Loaded},
    log::{Event, Log},
    places::Places,
};
use sift_core::{
    mark::{InstallKey, Mark},
    pipe::{self, Counter, Hidden, Settings, Start},
    record::Record,
};
use std::{
    error::Error,
    path::Path,
    sync::{Arc, Mutex},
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
    let log = Shared::new(Log::open(&data)?);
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
    Ok(ended??)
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
        Egress::WireGuard { config } => Some(Hidden(files::load_tunnel(config)?.to_vec())),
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
struct Shared(Arc<Mutex<Log>>);

impl Shared {
    fn new(log: Log) -> Self {
        Self(Arc::new(Mutex::new(log)))
    }

    fn write(&self, event: Event) {
        if let Ok(mut log) = self.0.lock() {
            log.write(event, SystemTime::now());
        }
    }
}

impl Sink for Shared {
    fn record(&mut self, _: Record) {}
    fn refused(&mut self, _: Mark) {}
    fn count(&mut self, _: Counter, _: u32) {}
    fn event(&mut self, event: pipe::Event) {
        self.write(Event::Crawler(event));
    }
    fn events_lost(&mut self, number: u64) {
        self.write(Event::CrawlerCutShort(number));
    }
    fn finish(&mut self) {}
}

#[cfg(test)]
mod tests;
