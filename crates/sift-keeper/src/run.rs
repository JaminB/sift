//! `sift run`: the files, then the crawler, until one of them ends.

use crate::{
    config::{self, Config, Egress},
    crawler::{Crawler, Fault, Limits, NotRun, Sink, Stopper},
    deny::{Deny, Now, install_key},
    files::{self, Data, Kept, Loaded},
    index::{self, Fall},
    log::{Event, Log},
    look::Looker,
    places::Places,
    records::Records,
    rules::{self, Keys},
    saving::{Failing, Turn},
    sign::{Memory, Sign},
    storing::{Around, Queue, Writer},
};
use ring::rand::{SystemRandom, generate};
use sift_core::{
    caught,
    mark::{InstallKey, Mark},
    nodes::{self, Cache},
    pipe::{
        self, Again, Bootstrap, Counter, Fetched, Met, NodesPart, Part, ProxyWay, Settings, Start,
        Unchecked, Wanted,
    },
    record::{Hashes, Record},
};
use sift_filter::sieve::Sieve;
use sift_store::deny::marks_an_hour;
use sift_sys::sandbox;
use sift_wire::{
    dns::Name,
    egress::{LOOKED, YES_LASTS},
    tunnel,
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
/// How long the end waits at least for the last write of the store. Sift itself waits for it without a limit, but a system that
/// shuts down does not.
const LAST_WRITE: Duration = Duration::from_secs(1);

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
    let (mut start, deny, events) = start(&config, &data, desk.now(), fresh()?)?;
    let sieve = Sieve::new(rules.rules().clone());
    rules.hand_to(&mut start);
    events.into_iter().for_each(|event| desk.write(event));
    let (records, events) = Records::open(&data, config.store.dir.as_deref(), desk.now())?;
    events.into_iter().for_each(|event| desk.write(event));
    start.set(Part::Stored, stored(&records)?);
    desk.with(|inside| {
        inside.key = start.settings.install_key.clone();
        inside.deny = Some(deny);
    });
    let writer = Writer {
        records,
        sieve,
        data: data.clone(),
        around: desk.clone(),
    };
    let (done, wait) = mpsc::channel::<()>();
    let (looked, no_more) = mpsc::channel::<()>();
    let (stopper, mut looker) = (crawler.stopper(), Looker::open());
    let queue = desk.queue.clone();
    queue.begin();
    let ended = thread::scope(|scope| {
        named("storing")
            .spawn_scoped(scope, || writer.run(&queue))
            .expect(NO_THREAD);
        let _closed = Closed(&queue);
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
    desk.outcome(ended)
}

/// Lets the writer end, also when the crawler could not be started.
struct Closed<'a>(&'a Queue);

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        self.0.close(Duration::ZERO, Instant::now());
    }
}

/// From the system, for a key or a salt.
fn fresh() -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = generate(&SystemRandom::new()).map_err(|_| "the system gave no random numbers")?;
    Ok(bytes.expose())
}

/// The filter of what is in the store, so that the crawler does not fetch it again. Its salt is new each time: whoever knew it
/// could make hashes that the filter takes for stored ones.
fn stored(records: &Records) -> Result<Wiped, Box<dyn Error>> {
    let fresh = fresh()?;
    let (a, b) = fresh.split_at(16);
    let number = |of: &[u8]| of[..8].iter().fold(0, |n, b| n << 8 | u64::from(*b));
    let known = records.known([number(a), number(b)])?;
    let (head, parts) = known.pieces();
    // Not wiped memory for a secret's sake, but the type of every part
    Ok([&head[..]]
        .into_iter()
        .chain(parts)
        .collect::<Vec<_>>()
        .concat()
        .into())
}

/// What the crawler is handed, the do-not-fetch set to go on with, and what the log has to say about it. The rule set
/// comes from [`rules::load`], and which torrents are stored from the store. `fresh` is the key of a first start.
fn start(
    config: &Config,
    data: &Arc<Data>,
    now: Now,
    fresh: [u8; 32],
) -> Result<(Start, Deny, Vec<Event>), files::Error> {
    let key = install_key(data, now.wall, fresh)?;
    let install_key = key.key.clone();
    let tunnel = match &config.egress {
        Egress::WireGuard { config } => {
            let bytes = files::load_tunnel(config)?;
            // Said here, where the owner is. The crawler could only say that there is no way out
            tunnel::parse(&bytes).map_err(|_| files::Error::Unreadable(files::TUNNEL))?;
            Some(bytes)
        }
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
    let an_hour = marks_an_hour(config.budget.queries, config.budget.connections);
    let (deny, mut events) = Deny::open(data.clone(), key, an_hour, now)?;
    let mut start = Start::new(Settings {
        install_key: Some(install_key.clone()),
        tunnel,
        direct,
        proxy,
        dns,
        forbid: config.forbid.clone(),
        budget: config.budget,
        bootstrap: config.bootstrap.iter().filter_map(bootstrap).collect(),
    });
    {
        let pieces = deny.pieces();
        let mut bytes = Wiped::with_capacity(pieces.bytes());
        pieces.iter().for_each(|piece| bytes.push(piece));
        start.set(Part::Denied, bytes);
    }
    let cache = |bytes: &[u8]| Cache::read(bytes, &install_key).map(|_| bytes.to_vec());
    match data.load(Kept::Nodes, now.wall, cache)? {
        Loaded::Fine(bytes) => start.set(Part::Nodes, bytes.into()),
        Loaded::Missing => {}
        Loaded::SetAside => events.push(Event::SetAside(Kept::Nodes)),
    }
    Ok((start, deny, events))
}

/// The config has no other names: it was checked when it was read.
fn bootstrap(node: &config::Node) -> Option<Bootstrap> {
    Some(match node {
        config::Node::Address(at) => Bootstrap::At(*at),
        config::Node::Name { host, port } => Bootstrap::Named(Name::new(host)?, *port),
    })
}

/// Where the crawler's messages end: the log, which outlives the crawler, and the do-not-fetch set, and the queue to
/// the thread that has the store.
#[derive(Clone)]
struct Desk {
    inside: Arc<Mutex<Inside>>,
    /// Not in there: whoever waits for room must not hold up the rest.
    queue: Queue,
    stopper: Stopper,
}

struct Inside {
    log: Log,
    deny: Option<Deny>,
    /// Of the node cache, and of the marks.
    key: Option<InstallKey>,
    /// What came of the next node cache. None once it is longer than one can be.
    nodes: Option<Vec<u8>>,
    began: Instant,
    /// How long refusals could not be saved.
    failing: Failing,
    /// Why Sift ends: refusals or torrents could not be saved for too long. The first of them.
    failed: Option<files::Error>,
    /// The system would not take the right to open connections from this process, so Sift ends.
    not_offline: bool,
}

impl Inside {
    /// By either hash of a hybrid. Without the key or the set nobody can say that it is not, and then it is.
    fn knows_as_refused(&self, hashes: &Hashes) -> bool {
        let (Some(key), Some(deny)) = (&self.key, &self.deny) else {
            return true;
        };
        marks(key, hashes).any(|mark| deny.holds(&mark))
    }

    /// Whoever sent it, a mark that comes this way counts as the crawler's: it chose the torrent, and there is a limit to how
    /// many it may bar (SPEC 4.4).
    fn refused(&mut self, mark: &Mark, now: Now) {
        let deny = self.deny.as_mut();
        if let Some(event) = deny.and_then(|deny| deny.refused(mark, now.running)) {
            self.log.write(event, now.wall);
        }
    }
}

/// Of a torrent of which there is no dict. A record of one kind only says one of its two hashes (SPEC 4.4).
fn marks(key: &InstallKey, hashes: &Hashes) -> impl Iterator<Item = Mark> + use<> {
    let both = [Some(hashes.key()), hashes.other()];
    both.map(|hash| hash.map(|hash| Mark::of(key, &hash)))
        .into_iter()
        .flatten()
}

impl Desk {
    fn new(log: Log, stopper: Stopper) -> Self {
        Self {
            inside: Arc::new(Mutex::new(Inside {
                log,
                deny: None,
                key: None,
                nodes: Some(Vec::new()),
                began: Instant::now(),
                failing: Failing::default(),
                failed: None,
                not_offline: false,
            })),
            queue: Queue::default(),
            stopper,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inside) -> T) -> Option<T> {
        self.inside.lock().ok().map(|mut inside| f(&mut inside))
    }

    /// What Sift ends with. What could not be saved goes before what became of the crawler: it may be why that was stopped.
    fn outcome(&self, ended: Result<Result<(), Fault>, NotRun>) -> Result<(), Box<dyn Error>> {
        if let Some(failed) = self.with(|inside| inside.failed.take()).flatten() {
            return Err(failed.into());
        }
        ended??;
        if self.with(|inside| inside.not_offline) == Some(true) {
            return Err(Event::NotOffline.to_string().into());
        }
        Ok(())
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
                    let event = Event::NotSaved(Kept::Deny, e.kind());
                    inside.log.write(event, now.wall);
                }
                (Some(Turn::TooLong), Err(e)) if inside.failed.is_none() => {
                    inside.failed = Some(e);
                    self.stopper.stop();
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
            self.with(|inside| inside.failed = inside.failed.take().or(why));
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
                self.stopper.stop();
            });
            return;
        }
        say(sandbox::WORDS);
    }
    /// The writer has the filter, and asks whether it was refused before (`storing.rs`). A crawler that behaves sends no larger
    /// number than this. One that was taken over can.
    fn record(&mut self, record: Record, met: Met) {
        let met = Met {
            nodes: met.nodes.min(Met::MOST_NODES),
            ..met
        };
        let ending = || self.stopper.asked();
        self.queue.record(record, met, SystemTime::now(), ending);
    }
    fn again(&mut self, again: Again) {
        let ending = || self.stopper.asked();
        self.queue.again(again, SystemTime::now(), ending);
    }
    fn nodes(&mut self, part: NodesPart) {
        self.with(|inside| {
            let nodes = inside.nodes.take();
            let room = |n: &Vec<u8>| n.len() + part.bytes().len() <= nodes::LONGEST;
            inside.nodes = nodes.filter(room).map(|mut nodes| {
                nodes.extend_from_slice(part.bytes());
                nodes
            });
        });
    }
    fn nodes_whole(&mut self) {
        let whole = self.with(|inside| {
            let bytes = inside.nodes.replace(Vec::new())?;
            let key = inside.key.as_ref()?;
            // The next start would set another one aside
            Cache::read(&bytes, key).is_some().then_some(bytes)
        });
        if let Some(bytes) = whole.flatten() {
            self.queue.nodes(bytes);
        }
    }
    fn refused(&mut self, mark: Mark) {
        let now = self.now();
        self.with(|inside| inside.refused(&mark, now));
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
    /// What was refused comes first: it is little, and the one thing that must not be fetched again.
    fn finish(&mut self, limit: Duration) {
        let began = Instant::now();
        self.save_all(limit, began);
        self.queue.close(limit, began);
        // The rest of a write that is under way comes on top, as with the set
        self.queue.wait(limit.max(LAST_WRITE));
    }
}

impl Around for Desk {
    fn now(&self) -> Now {
        Desk::now(self)
    }

    fn log(&self, event: Event) {
        self.write(event);
    }

    fn failed(&self, why: files::Error) {
        self.with(|inside| {
            inside.failed.get_or_insert(why);
        });
        self.stopper.stop();
    }

    /// Not a word of it in the log: that would say that a refused torrent is among these (SPEC 4.1).
    fn knows_as_refused(&self, hashes: &Hashes) -> bool {
        self.with(|inside| inside.knows_as_refused(hashes)) != Some(false)
    }

    fn bar(&self, hashes: &Hashes) {
        let now = Desk::now(self);
        self.with(|inside| {
            let Some(key) = inside.key.clone() else {
                return;
            };
            marks(&key, hashes).for_each(|mark| inside.refused(&mark, now));
        });
    }

    /// The marks the writer made after the last commit of them. It is tried as long as that one was (SPEC 4.4), but once only
    /// when that one had failed already.
    fn save_the_rest(&self) {
        let failed = self.with(|inside| inside.failed.is_some());
        let limit = match failed {
            Some(false) => self.queue.limit(),
            _ => Duration::ZERO,
        };
        self.save_all(limit, Instant::now());
    }
}

#[cfg(test)]
mod tests;
