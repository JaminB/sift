//! `sift run`: the files, then the crawler, until one of them ends.

use crate::{
    config::{self, Config, Egress},
    crawler::{Crawler, Limits, Sink, Stopper},
    deny::{Deny, Key, Now},
    files::{self, Data, Kept, Loaded},
    index::{self, Fall},
    log::{Event, Log},
    look::Looker,
    places::Places,
    rules::{self, Keys},
    saving::{Failing, Turn},
    sign::{Memory, Sign},
};
use sift_core::{
    caught,
    mark::{InstallKey, Mark},
    pipe::{self, Counter, Fetched, Part, ProxyWay, Settings, Start, Unchecked, Wanted},
    record::Record,
};
use sift_store::deny::marks_an_hour;
use sift_sys::sandbox;
use sift_wire::{
    egress::{LOOKED, YES_LASTS},
    wiped::Wiped,
};
use std::{
    error::Error,
    io::{self, Write},
    panic,
    path::Path,
    process,
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

/// How often what waits to be saved is looked at.
const LOOK: Duration = Duration::from_secs(1);
/// How long the end waits for what is still to be told of the way out.
const LAST_WORDS: Duration = Duration::from_secs(1);
/// Between two tries of the last commit.
const PAUSE: Duration = Duration::from_millis(250);

/// Lets a panic end this process, in whatever thread it is, unless it was in the filter (SPEC 4.9) or in a thread of the
/// search index that ends alone. For the start of `main`.
///
/// The message is not shown, since it can quote a stored name or a key. The place in the source is.
pub fn end_on_panic() {
    panic::set_hook(Box::new(|info| {
        if caught::excused() {
            return;
        }
        let index = index::fell();
        if index == Some(Fall::Alone) {
            return;
        }
        let at = info
            .location()
            .map(|at| format!(" at {}:{}", at.file(), at.line()));
        let at = at.unwrap_or_default();
        let _ = writeln!(io::stderr(), "sift: ended by a mistake in the program{at}");
        if index == Some(Fall::All) {
            let _ = writeln!(
                io::stderr(),
                "sift: it was in the search index, the folder index/. The next start makes a new one; no torrent is lost"
            );
        }
        process::exit(101);
    }));
}

const NO_THREAD: &str = "the system gives no more threads";

/// Each thread has a name, or a panic in it is taken for one of the search index's.
fn named(name: &str) -> thread::Builder {
    thread::Builder::new().name(name.to_owned())
}

/// Runs until the crawler has ended. `program` with `argument` is the crawler. Without a rule set there is none.
pub fn run(
    places: &Places,
    crawler: Crawler,
    program: &Path,
    argument: &str,
) -> Result<(), Box<dyn Error>> {
    with_keys(places, crawler, program, argument, &Keys::built_in())
}

pub(crate) fn with_keys(
    places: &Places,
    crawler: Crawler,
    program: &Path,
    argument: &str,
    keys: &Keys,
) -> Result<(), Box<dyn Error>> {
    let config = config::load(&places.config)?;
    let data = Arc::new(Data::open(&places.data)?);
    let desk = Desk::new(Log::open(&data)?, crawler.stopper());
    desk.write(Event::Started);
    if config.egress == Egress::Unset {
        desk.write(Event::NoWayOut);
    }
    let (rules, events) = rules::load(&data, keys, SystemTime::now())?;
    events.into_iter().for_each(|event| desk.write(event));
    let rules = rules?;
    let (mut start, deny, missing) = start(&config, &data, desk.now())?;
    rules.hand_to(&mut start);
    missing.into_iter().for_each(|event| desk.write(event));
    desk.with(|inside| inside.deny = deny);
    let (done, wait) = mpsc::channel::<()>();
    let (looked, no_more) = mpsc::channel::<()>();
    let (stopper, mut looker) = (crawler.stopper(), Looker::open());
    let ended = thread::scope(|scope| {
        let looking = desk.clone();
        named("saving")
            .spawn_scoped(scope, move || {
                looking.save_until(&wait, LOOK);
            })
            .expect(NO_THREAD);
        let (looking, mut memory) = (desk.clone(), Memory::new(data.clone()));
        let egress = &config.egress;
        named("watching")
            .spawn_scoped(scope, move || {
                let sign = || Sign::of(egress, || looker.look());
                let may_leave = |until| stopper.may_leave(until);
                looking.watch_the_way(&no_more, LOOKED, &mut memory, may_leave, sign);
            })
            .expect(NO_THREAD);
        // Dropped at the end, also by a panic, so that these threads end
        let _done = (done, looked);
        let ended = crawler.run(program, argument, start, desk.clone(), Limits::default());
        // Before the wait for these threads: when Windows shuts down, little of its 5 s is left. So what they still have to
        // say of the way out can come behind it
        desk.write(match ended {
            Ok(Err(fault)) => Event::CrawlerEnded(fault),
            _ => Event::Stopped,
        });
        ended
    });
    if let Some(failed) = desk.with(|inside| inside.failed.take()).flatten() {
        return Err(failed.into());
    }
    ended??;
    if desk.with(|inside| inside.not_offline) == Some(true) {
        return Err(Event::NotOffline.to_string().into());
    }
    Ok(())
}

/// What the crawler is handed, the do-not-fetch set to go on with, and what the log has to say about it. The rule set
/// comes from [`rules::load`]; the node cache and the stored-hash filter with the issues that make them.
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
    let proxy = match &config.egress {
        Egress::Socks5 { proxy, login } => Some(ProxyWay {
            at: *proxy,
            login: login.as_deref().map(files::load_login).transpose()?,
        }),
        _ => None,
    };
    let (direct, dns) = match config.egress {
        Egress::Direct { understood, dns } => (Some(understood), dns),
        _ => (None, None),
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
        direct,
        proxy,
        dns,
        forbid: config.forbid.clone(),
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
    /// How long refusals could not be saved.
    failing: Failing,
    /// Why Sift ends: refusals could not be saved for too long.
    failed: Option<files::Error>,
    /// The system would not take the right to open connections from this process, so Sift ends.
    not_offline: bool,
}

impl Desk {
    fn new(log: Log, stopper: Stopper) -> Self {
        Self(Arc::new(Mutex::new(Inside {
            log,
            deny: None,
            began: Instant::now(),
            stopper,
            failing: Failing::default(),
            failed: None,
            not_offline: false,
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
            self.save(self.now(), Deny::tick);
        }
    }

    /// Tells the crawler after each look whether packets may leave, and the owner what changed, until the other end of
    /// `over` is gone. Only `direct` needs more than one look: the other ways out are what the config says.
    ///
    /// Nothing here waits for the desk, which is busy as long as the disk is, or for the terminal, which the owner can halt:
    /// the crawler closes everything when it hears nothing for 5 s.
    fn watch_the_way(
        &self,
        over: &Receiver<()>,
        every: Duration,
        memory: &mut Memory,
        may_leave: impl Fn(Option<Instant>),
        mut sign: impl FnMut() -> Option<Sign>,
    ) {
        let began = Instant::now();
        let (tell, told) = mpsc::channel();
        let (telling, end) = mpsc::channel::<()>();
        let desk = self.clone();
        // Not waited for longer than a moment: a terminal that is halted would keep Sift from ending
        let tells = move || {
            let _telling = telling;
            told.iter().for_each(|event| desk.tell(event));
        };
        named("telling").spawn(tells).expect(NO_THREAD);
        loop {
            // What the look finds can be over by the time it is written down, so a yes counts from here
            let looked = Instant::now();
            let Some(sign) = sign() else { break };
            if matches!(sign, Sign::Tunnel | Sign::Proxy) {
                let _ = tell.send(Event::Way(sign));
                break;
            }
            let failed = memory.remember(sign);
            let status = memory.judge(sign);
            may_leave((!status.held).then(|| looked + YES_LASTS));
            if failed.is_none() {
                memory.try_again();
            }
            let news = memory.news(status, began.elapsed());
            failed.into_iter().chain(news).for_each(|event| {
                let _ = tell.send(event);
            });
            if over.recv_timeout(every) != Err(RecvTimeoutError::Timeout) {
                break;
            }
        }
        drop(tell);
        let _ = end.recv_timeout(LAST_WORDS);
    }

    /// In the log, and to whoever started Sift.
    fn tell(&self, event: Event) {
        self.write(event);
        say(event);
    }

    /// What is refused has to be remembered. If it cannot be for a minute, the crawler stops, and Sift with it (SPEC 4.9).
    /// Until then the marks are held in memory, here and by the crawler. `how` says whether it saved anything.
    fn save(&self, now: Now, how: impl FnOnce(&mut Deny, Now) -> Result<bool, files::Error>) {
        self.with(|inside| {
            let done = match inside.deny.as_mut().map(|deny| how(deny, now)) {
                None | Some(Ok(false)) => return,
                Some(done) => done,
            };
            match (inside.failing.after(done.is_ok(), now.running), done) {
                (Some(Turn::Over), _) => {
                    inside.log.write(Event::SavedAgain(Kept::Deny), now.wall);
                }
                (Some(Turn::Began), Err(e)) => {
                    let kind = match e {
                        files::Error::Io(_, kind) => kind,
                        _ => io::ErrorKind::Other,
                    };
                    let event = Event::NotSaved(Kept::Deny, kind);
                    inside.log.write(event, now.wall);
                }
                (Some(Turn::TooLong), Err(e)) if inside.failed.is_none() => {
                    inside.failed = Some(e);
                    inside.stopper.stop();
                }
                _ => {}
            }
        });
    }

    /// The last commit. What it cannot save within `limit` is lost, and that is an error.
    fn save_all(&self, limit: Duration, began: Instant) {
        let mut why = None;
        let saved = keep_trying(
            limit,
            || began.elapsed(),
            thread::sleep,
            || {
                why = None;
                self.save(self.now(), |deny, now| {
                    let done = deny.commit(now);
                    why = done.clone().err();
                    done.map(|()| true)
                });
                why.is_none()
            },
        );
        if !saved {
            self.with(|inside| inside.failed = why);
        }
    }
}

/// Tries until it works or the time is up, and at least once.
fn keep_trying(
    limit: Duration,
    elapsed: impl Fn() -> Duration,
    mut sleep: impl FnMut(Duration),
    mut attempt: impl FnMut() -> bool,
) -> bool {
    loop {
        if attempt() {
            return true;
        }
        if elapsed() + PAUSE > limit {
            return false;
        }
        sleep(PAUSE);
    }
}

/// To whoever started Sift. A keeper whose output was closed goes on all the same.
fn say(words: impl std::fmt::Display) {
    let _ = writeln!(io::stdout(), "{words}");
}

impl Sink for Desk {
    /// Not earlier: what the keeper gives up here, a crawler started afterwards would not have either.
    fn ready(&mut self) {
        self.write(Event::Sandboxed);
        if sandbox::no_connections().is_err() {
            self.write(Event::NotOffline);
            self.with(|inside| {
                inside.not_offline = true;
                inside.stopper.stop();
            });
            return;
        }
        say(sandbox::WORDS);
    }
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
        let line = Event::Crawler(event);
        self.write(line);
        if event == pipe::Event::NoLandlock {
            say(line);
        }
    }
    fn events_lost(&mut self, number: u64) {
        self.write(Event::CrawlerCutShort(number));
    }
    /// Nothing asks for a file yet: that comes with the daily look for a new rule set (issue #66).
    fn fetched(&mut self, _: Wanted, _: Result<Unchecked, Fetched>) {}
    fn finish(&mut self, limit: Duration) {
        self.save_all(limit, Instant::now());
    }
}

#[cfg(test)]
mod tests;
