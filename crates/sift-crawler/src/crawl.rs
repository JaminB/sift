//! The running crawl (SPEC 8.2): the stages A to F and what goes between them.
//!
//! ```text
//! this loop     A  Discover   whom to ask for samples             drops what it has no room for
//!               B  Past       what is known of a hash already     drops
//!               C  Peers      whom to ask for peers               drops
//!               D  best()     which torrent is fetched next       drops
//! tasks         E  Crew       fetch the info dicts                wait for F
//! one task      F  judge      reads each and shows the filter     waits for the pipe
//! ```
//!
//! Nothing goes backwards but the end of a torrent, which its claim leaves behind for the loop to find, and nobody waits for
//! that. So a keeper that is slow stops F, then E, and A to D go on and drop.
//!
//! The loop takes in packets all the time, also when nothing is asked and while the way out is lost: a proxy is taken for dead
//! when nobody does, and what strangers sent would wait for the moment of the return.
//!
//! **A loss** (SPEC 6.4): the way out itself sends nothing any more, and the workers give up. The loop forgets its open questions
//! and starts over with its rate. What waits to be asked or fetched stays.
//!
//! **The end**: no more questions, the connections closed, the dicts that are there read and handed over, and last what is
//! known of the nodes.

use crate::{
    budget::Budgets,
    counts::{Counts, Kinds},
    dicts::{Crew, Worker},
    discover::{self, Arrival, Discover, Step, cached},
    judge::{self, Judge, Where},
    open::{Asked, Heard, Open},
    pace::Ticket,
    panel::Panel,
    past::{End, Past},
    peers::{self, Peers, Who},
    pipe::{Outbox, Stopping},
    queries::Queries,
    teller::{self, Batch},
    turn::{Turn, Turns},
    way_out::{Road, filter},
};
use sift_core::{
    mark::InstallKey,
    nodes::Cache,
    pipe::{Bootstrap, Counter, Part, Start},
};
use sift_filter::sieve::Sieve;
use sift_net::gate::State;
use sift_store::{deny::View, known::Known};
use sift_wire::{
    addr::{Contact, Filter},
    dns::Name,
    id::NodeId,
    krpc::Response,
};
use std::{
    collections::VecDeque,
    future::{Future, pending, poll_fn},
    net::{Ipv4Addr, SocketAddrV4},
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{
        mpsc::{self, error::TrySendError},
        watch,
    },
    time::{Instant, sleep},
};

/// How often the keeper hears of what was added up, and the crawl looks at the day's clock.
const MINUTE: Duration = Duration::from_secs(60);
/// The next `nodes.bin` goes over in one of so many minutes, and at the end. So a crash costs ten.
const NODES: u32 = 10;
/// The least that the loop waits when it has nothing to do.
const SOON: Duration = Duration::from_millis(1);

/// What the crawl takes from the machine it runs on. A run in the simulator brings its own, and repeats exactly.
pub struct Host {
    /// Numbers nobody can guess (SPEC 6.6): for the questions, and for the connections.
    pub random: [Box<dyn FnMut() -> u64 + Send>; 2],
    /// The day's clock, since 1970.
    pub wall: Box<dyn Fn() -> Duration + Send>,
    pub place: Where,
    /// All nodes of the simulator are of a few /16, so there the rule for the first minutes would hold for an hour. A
    /// measurement leaves it out.
    #[cfg(test)]
    pub plain: bool,
    /// Off, nothing is counted for the plates.
    #[cfg(test)]
    pub counting: bool,
    /// For so many networks the crew remembers its peers, if not for all it can.
    #[cfg(test)]
    pub rows: Option<usize>,
    /// Is shown the numbers of the crawl once a minute.
    #[cfg(test)]
    pub look: Box<dyn FnMut(&tests::Look) + Send>,
}

impl Host {
    pub fn system() -> Self {
        // Without them Sift could be told from others, so there is no crawl then: the process ends
        let random = || {
            let bytes = sift_net::random().expect("random numbers from the system");
            u64::from_le_bytes(bytes)
        };
        let since = || SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            random: [Box::new(random), Box::new(random)],
            wall: Box::new(move || since().unwrap_or_default()),
            place: Where::Aside,
            #[cfg(test)]
            plain: false,
            #[cfg(test)]
            counting: true,
            #[cfg(test)]
            rows: None,
            #[cfg(test)]
            look: Box::new(|_| {}),
        }
    }
}

fn bytes<const N: usize>(random: &mut dyn FnMut() -> u64) -> [u8; N] {
    let mut out = [0; N];
    for part in out.chunks_mut(8) {
        part.copy_from_slice(&random().to_le_bytes()[..part.len()]);
    }
    out
}

/// Who asked, to give the answer back.
#[derive(Debug, Clone, Copy)]
enum Tag {
    Walk(Step),
    Peers(Who),
}

/// The names of the bootstrap list on their way to addresses. One list at a time.
enum Names {
    /// Looked up through the way out.
    Looking(Pin<Box<dyn Future<Output = Vec<Contact>> + Send>>),
    /// Each is asked for nodes by its name, which the proxy looks up. Those still to ask, and the nodes they gave.
    Asking(VecDeque<(Name, u16)>, Vec<Contact>),
}

struct Crawl<T: Road> {
    way: Arc<T>,
    state: watch::Receiver<State>,
    /// By this no node and no peer is Sift itself, or the owner's proxy.
    own: Option<Ipv4Addr>,
    filter: Filter,
    key: InstallKey,
    began: Instant,
    walk: Discover,
    peers: Peers<Known>,
    queries: Queries,
    open: Open<Tag>,
    turns: Turns,
    bootstrap: Vec<Bootstrap>,
    names: Option<Names>,
    crew: Crew<T>,
    /// One with nothing to do.
    worker: Option<Worker<T>>,
    /// What the keeper is to hear next, and when.
    batch: Batch,
    batches: mpsc::Sender<Batch>,
    minute: Duration,
    minutes: u32,
    dials: u64,
    counts: Counts,
    kinds: Kinds,
    /// The full hours of this run that were told of.
    told: u64,
    random: Box<dyn FnMut() -> u64 + Send>,
    wall: Box<dyn Fn() -> Duration + Send>,
    #[cfg(test)]
    look: Box<dyn FnMut(&tests::Look) + Send>,
    #[cfg(test)]
    plain: bool,
    #[cfg(test)]
    counting: bool,
}

enum Event<T> {
    Stop,
    Packet(SocketAddrV4, Vec<u8>),
    Idle(Worker<T>),
    /// Of the bootstrap list.
    Found(Vec<Contact>),
    /// The time is up, or the way out changed.
    Look,
}

/// Crawls until it is asked to stop, and returns when all that was there is handed over. Returns at once, and sends nothing,
/// when a part of the start message is missing without which nothing may be fetched (SPEC 4.9).
pub async fn run<T: Road>(
    way: Arc<T>,
    mut start: Start,
    sieve: Sieve,
    out: Outbox,
    mut stopping: Stopping,
    host: Host,
) {
    let settings = std::mem::take(&mut start.settings);
    let Some(budgets) = Budgets::new(&settings.budget) else {
        return;
    };
    let Some(key) = settings.install_key else {
        return;
    };
    let denied = start.part(Part::Denied).map(|set| View::read(set, &key));
    let stored = start.part(Part::Stored).and_then(Known::read);
    let (Some(Ok(denied)), Some(stored)) = (denied, stored) else {
        return;
    };
    let [mut random, mut others] = host.random;
    let now = (host.wall)();
    // The state first: a change after this is seen
    let mut state = way.state();
    state.mark_unchanged();
    let own = way.own();
    let filter = filter(own);

    let cache = start.part(Part::Nodes);
    let cache = cache.and_then(|cache| Cache::read(cache, &key));
    let mut queries = Queries::new(&budgets, &key);
    queries.resume(cache.as_ref(), now);
    let mut walk = Discover::new(Arrival);
    walk.start(cache.iter().flat_map(|cache| cached(cache, &filter)));
    // Up to 200 MB in two copies until here
    drop(start);

    let fresh = bytes(&mut *random);
    let panel = Panel::new(fresh);
    // Out of the same number, so that the crawl draws none for the counts
    let fresh = InstallKey::new(fresh).seal("sift: the key of the counts", &[]);
    let counts = Counts::new(std::array::from_fn(|n| fresh[n]), now);
    let kinds = Kinds::default();
    let past = Past::new(&key, stored, denied, panel);
    let open = Open::new(NodeId(bytes(&mut *random)));
    let ids = move || bytes(&mut *others);
    let (crew, dicts) = Crew::new(way.clone(), &budgets, open.alive(), ids);
    #[cfg(test)]
    if let Some(rows) = host.rows {
        crew.remember_few(rows);
    }
    let judge = Judge {
        sieve,
        key: key.clone(),
        most: budgets.info_dict_bytes() as usize,
        kinds: kinds.clone(),
    };
    let judging = tokio::spawn(judge::run(
        judge,
        dicts,
        out.clone(),
        host.place,
        stopping.clone(),
    ));
    let (batches, told) = mpsc::channel(1);
    let telling = tokio::spawn(teller::run(told, out));

    let mut crawl = Crawl {
        way,
        state,
        own,
        filter,
        key,
        began: Instant::now(),
        walk,
        peers: Peers::new(&budgets, past),
        queries,
        open,
        turns: Turns::default(),
        bootstrap: settings.bootstrap,
        names: None,
        crew,
        worker: None,
        batch: Batch::default(),
        batches,
        minute: MINUTE,
        minutes: 0,
        dials: 0,
        counts,
        kinds,
        told: 0,
        random,
        wall: host.wall,
        #[cfg(test)]
        look: host.look,
        #[cfg(test)]
        plain: host.plain,
        #[cfg(test)]
        counting: host.counting,
    };
    crawl.go(&mut stopping).await;

    // No question leaves any more. An idle worker would be waited for
    crawl.worker = None;
    crawl.names = None;
    crawl.crew.stop().await;
    let (last, batches) = crawl.end();
    // Over when the last worker has handed over what it had, and in 2 s if reading takes longer. A panic in a task has ended the process
    let _ = judging.await;
    let _ = batches.send(last).await;
    drop(batches);
    let _ = telling.await;
}

impl<T: Road> Crawl<T> {
    fn now(&self) -> Duration {
        self.began.elapsed()
    }

    async fn go(&mut self, stopping: &mut Stopping) {
        loop {
            let ready = self.look();
            let now = self.now();
            self.time_out(now);
            if now >= self.minute {
                self.each_minute(now);
            }
            let mut wait = self.minute;
            if ready {
                self.feed(now);
                match self.ask(now) {
                    Ok(()) => continue,
                    Err(until) => wait = wait.min(until),
                }
            }
            if let Some(until) = self.open.next() {
                wait = wait.min(until);
            }
            debug_assert!(wait > now, "it would turn without an end");
            let wait = wait.saturating_sub(now).max(SOON);
            match self.event(stopping, wait).await {
                Event::Stop => return,
                Event::Packet(from, data) => self.hear(from, &data),
                Event::Idle(worker) => self.worker = Some(worker),
                // The way out can be lost while the names are looked up. Then this is no answer, and the next look says so
                Event::Found(_) if self.state.has_changed().unwrap_or(false) => {}
                Event::Found(nodes) => {
                    self.names = None;
                    self.walk.bootstrap(nodes);
                }
                Event::Look => {}
            }
        }
    }

    /// Questions whose time is over. Who was asked has not answered.
    fn time_out(&mut self, now: Duration) {
        while let Some(asked) = self.open.late(now) {
            match asked.tag {
                Tag::Walk(step) => self.walk.silent(&asked.tagged(|_| step), now),
                Tag::Peers(who) => self.peers.silent(&asked.tagged(|_| who), now),
            }
        }
    }

    /// Whether packets may leave. Any change since the last look was a loss, however short, and what is asked or known of the
    /// way out from before it counts no longer.
    fn look(&mut self) -> bool {
        let changed = self.state.has_changed().unwrap_or(false);
        let state = *self.state.borrow_and_update();
        if changed {
            let now = self.now();
            self.open.clear();
            self.peers.lost(now);
            self.queries.pace.lost(now);
            self.walk.way_back();
            if self.names.take().is_some() {
                self.walk.names_lost(now);
            }
        }
        let own = self.way.own();
        if own != self.own {
            self.own = own;
            self.filter = filter(own);
        }
        state == State::Ready
    }

    /// Whether nothing new says that this address is not to be reached. It passed the filter when it was named, which can be a
    /// while ago, and Sift may be at another address now.
    fn may(&self, to: Contact) -> bool {
        self.filter.allow(to.addr()).is_some()
    }

    /// Gives workers what there is, as long as both are there.
    fn feed(&mut self, now: Duration) {
        while self.worker.is_some()
            && let Some(mut torrent) = self.peers.best(now)
        {
            torrent.peers.retain(|peer| self.may(*peer));
            if torrent.peers.is_empty() {
                torrent.claim.end(End::Unreached);
            } else if let Some(worker) = self.worker.take() {
                worker.fetch(torrent);
            }
        }
    }

    /// Sends the next question, or says when there may be one.
    fn ask(&mut self, now: Duration) -> Result<(), Duration> {
        if let Some(asked) = self.ask_named(now) {
            return asked;
        }
        let (asked, ticket) = self.next(now)?;
        let to = asked.to;
        let packet = self.open.ask(asked, ticket, now, &mut self.random);
        // An error means that the way out is lost, which the next look finds
        if self.may(to) && self.way.send(to, &packet).is_ok() {
            self.batch.count(Counter::QueriesSent, 1);
        }
        Ok(())
    }

    fn next(&mut self, now: Duration) -> Result<(Asked<Tag>, Ticket), Duration> {
        let mut wait = Duration::MAX;
        let need = self.peers.need(now);
        #[cfg(test)]
        let need = if self.plain {
            crate::turn::Need::Plain
        } else {
            need
        };
        for turn in self.turns.order(need) {
            let (random, queries) = (&mut self.random, &mut self.queries);
            let ask = if turn == Turn::Walk {
                match self.walk.next(queries, now, random) {
                    discover::Next::Ask(asked, ticket) => Ok((asked.tagged(Tag::Walk), ticket)),
                    discover::Next::Wait(until) => Err(until),
                    discover::Next::Lost => {
                        self.start_over();
                        // It may have somebody to ask now
                        Err(now + SOON)
                    }
                }
            } else if self.walk.quiet(now) {
                // The walk finds out when somebody answers again
                Err(Duration::MAX)
            } else {
                match self.peers.next(turn, queries, now, random) {
                    peers::Next::Ask(asked, ticket) => Ok((asked.tagged(Tag::Peers), ticket)),
                    peers::Next::Wait(until) => Err(until),
                    peers::Next::Nothing => Err(Duration::MAX),
                }
            };
            match ask {
                Ok(ask) => {
                    self.turns.sent(turn);
                    return Ok(ask);
                }
                Err(until) => wait = wait.min(until),
            }
        }
        Err(wait)
    }

    /// Nobody is known, or nobody answers: the bootstrap list, and only now its names (SPEC 6.5).
    fn start_over(&mut self) {
        if self.names.is_some() {
            return;
        }
        let at = |node: &Bootstrap| match node {
            Bootstrap::At(at) => self.filter.allow(*at),
            Bootstrap::Named(..) => None,
        };
        let mut nodes: Vec<Contact> = self.bootstrap.iter().filter_map(at).collect();
        let name = |node: &Bootstrap| match node {
            Bootstrap::Named(name, port) => Some((name.clone(), *port)),
            Bootstrap::At(_) => None,
        };
        let names: VecDeque<_> = self.bootstrap.iter().filter_map(name).collect();
        if names.is_empty() {
            self.walk.bootstrap(nodes);
        } else if self.way.far() {
            self.names = Some(Names::Asking(names, nodes));
        } else {
            let (way, filter) = (self.way.clone(), filter(self.own));
            self.names = Some(Names::Looking(Box::pin(async move {
                for (name, port) in names {
                    nodes.extend(way.resolve(&name, port, &filter).await);
                }
                nodes
            })));
        }
    }

    /// The same for the next name of the list, which a proxy looks up. None when no name waits for that.
    fn ask_named(&mut self, now: Duration) -> Option<Result<(), Duration>> {
        let Some(Names::Asking(names, nodes)) = &mut self.names else {
            return None;
        };
        if names.is_empty() && !self.open.named() {
            // All have answered or had their time
            let nodes = std::mem::take(nodes);
            self.names = None;
            self.walk.bootstrap(nodes);
            return None;
        }
        if names.is_empty() {
            return None;
        }
        if let Some(until) = self.queries.pace.wait(now) {
            return Some(Err(until));
        }
        let (name, port) = names.pop_front()?;
        let ticket = self.queries.pace.sent(false, now, (self.random)() as u32);
        let packet = self.open.ask_named(ticket, now, &mut self.random);
        if self.way.send_named(&name, port, &packet).is_ok() {
            self.batch.count(Counter::QueriesSent, 1);
        }
        Some(Ok(()))
    }

    fn hear(&mut self, from: SocketAddrV4, data: &[u8]) {
        // Again: it may have waited here through a loss, or longer than its question is open
        self.look();
        let now = self.now();
        self.time_out(now);
        let heard = self
            .open
            .hear(from, data, &self.filter, &mut self.queries.pace);
        let (asked, answer) = match heard {
            Heard::Answer(asked, answer, _) => (asked, answer),
            Heard::Named(more) => {
                if let Some(Names::Asking(_, nodes)) = &mut self.names {
                    nodes.extend(more);
                }
                return self.batch.count(Counter::AnswersHeard, 1);
            }
            Heard::Question(hash) => return self.peers.harvested(hash, now),
            Heard::Nothing => return,
        };
        self.batch.count(Counter::AnswersHeard, 1);
        if let Some(answer) = &answer {
            self.note(asked.to, answer, now);
        }
        match asked.tag {
            Tag::Walk(step) => {
                self.peers.heard(now);
                let asked = asked.tagged(|_| step);
                let (queries, random) = (&mut self.queries, &mut self.random);
                let found = self.walk.answered(&asked, answer, queries, now, random);
                if let Some(found) = found {
                    // By whom stays here (SPEC 10.1)
                    for hash in self.peers.found(&found, now) {
                        self.batch.met(hash);
                    }
                }
            }
            Tag::Peers(who) => {
                self.walk.heard(asked.to, now);
                self.peers.answered(&asked.tagged(|_| who), answer, now);
            }
        }
    }

    fn each_minute(&mut self, now: Duration) {
        self.minute = now + MINUTE;
        self.minutes += 1;
        let wall = (self.wall)();
        self.queries.clock(now, wall);
        #[cfg(test)]
        self.show(now);
        if self.minutes.is_multiple_of(NODES) {
            let cache = self.walk.cache(&self.queries, now, wall, &self.key);
            self.batch.nodes(cache);
        }
        self.count_dials();
        self.tell_counts(now, wall, false);
        if let Err(TrySendError::Full(batch)) =
            self.batches.try_send(std::mem::take(&mut self.batch))
        {
            self.batch = batch;
        }
    }

    #[cfg(test)]
    fn show(&mut self, now: Duration) {
        let look = tests::Look::of(self, now);
        (self.look)(&look);
    }

    /// Counts an answer for the plates. Nothing the crawl does goes by it.
    fn note(&mut self, from: Contact, answer: &Response, now: Duration) {
        #[cfg(test)]
        if !self.counting {
            return;
        }
        let samples = answer.samples.as_ref().map_or(0, |s| s.hashes.len());
        self.batch.count(Counter::SamplesHeard, samples as u32);
        // An answer after midnight is one of the new day
        if let Some(day) = self.counts.clock((self.wall)()) {
            self.batch.shape(day);
        }
        self.counts.heard(from, answer, now);
    }

    /// Once an hour of the run, when a day ends, and at the end: what there is for the plates.
    fn tell_counts(&mut self, now: Duration, wall: Duration, last: bool) {
        #[cfg(test)]
        if !self.counting {
            return;
        }
        if let Some(day) = self.counts.clock(wall) {
            self.batch.shape(day);
        }
        let hours = now.as_secs() / 3600;
        if hours > self.told
            && let Some(figures) = self.peers.figures(now)
        {
            self.batch.figures(figures);
        }
        if hours > self.told || last {
            self.told = hours;
            // By the clock and not by their number, which would show in when it begins
            if hours >= 24
                && let Some(shares) = self.kinds.shares()
            {
                self.batch.kinds(shares);
            }
            if let Some(day) = self.counts.snapshot() {
                self.batch.shape(day);
            }
        }
    }

    fn count_dials(&mut self) {
        let dials = self.crew.tally().dials;
        let more = (dials - self.dials).try_into().unwrap_or(u32::MAX);
        self.dials = dials;
        self.batch.count(Counter::PeersTried, more);
    }

    /// The last batch, and where it goes once everything else is there. All of the crawl is dropped, its workers' end of the
    /// queue of dicts too: that is what ends the reading of them.
    fn end(mut self) -> (Batch, mpsc::Sender<Batch>) {
        self.count_dials();
        let (now, wall) = (self.now(), (self.wall)());
        #[cfg(test)]
        self.show(now);
        let cache = self.walk.cache(&self.queries, now, wall, &self.key);
        self.batch.nodes(cache);
        self.tell_counts(now, wall, true);
        (self.batch, self.batches)
    }

    /// The first of what can happen. Packets come behind what a stranger cannot bring about, or a flood of them would stop
    /// everything else.
    async fn event(&mut self, stopping: &mut Stopping, wait: Duration) -> Event<T> {
        let Self {
            way,
            state,
            crew,
            worker,
            names,
            ..
        } = self;
        let idle = worker.is_none();
        let mut stop = pin!(stopping.wait());
        let mut changed = pin!(async {
            // Without anybody who could say so nothing changes any more
            if state.changed().await.is_err() {
                pending::<()>().await;
            }
            state.mark_changed();
        });
        let mut packet = pin!(way.recv());
        let mut worker = pin!(async {
            let worker = if idle { crew.idle().await } else { None };
            match worker {
                Some(worker) => worker,
                None => pending().await,
            }
        });
        let mut time = pin!(sleep(wait));
        poll_fn(|cx| {
            if stop.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Stop);
            }
            if changed.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Look);
            }
            if let Poll::Ready(worker) = worker.as_mut().poll(cx) {
                return Poll::Ready(Event::Idle(worker));
            }
            if let Some(Names::Looking(found)) = names
                && let Poll::Ready(found) = found.as_mut().poll(cx)
            {
                return Poll::Ready(Event::Found(found));
            }
            if let Poll::Ready((from, data)) = packet.as_mut().poll(cx) {
                return Poll::Ready(Event::Packet(from, data));
            }
            time.as_mut().poll(cx).map(|()| Event::Look)
        })
        .await
    }
}

#[cfg(test)]
mod tests;
