use super::*;
use crate::{
    dicts::Tally,
    pipe::Frames,
    tests::{rule_set, with},
};
use sha1::{Digest, Sha1};
use sift_core::{
    mark::Mark,
    pipe::{Budget, Met, Settings, ToKeeper, frame::Decoder},
    record::Record,
    shape::{Figures, Snapshot, Table},
};
use sift_net::{
    gate::Lost,
    sim::{
        Link, Rng, Sent, Sim, SimStream, What,
        dht::{Config, Dht, Dial, NodeKind, PeerKind, Question},
        run as simulate,
    },
    transport::{Inspect, Transport},
};
use sift_store::deny::Set;
use sift_wire::id::InfoHash;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    sync::Mutex,
};
use tokio::task::JoinHandle;

const SEC: Duration = Duration::from_secs(1);
const FOREVER: Duration = Duration::from_secs(1 << 30);
/// The day's clock at the start of a run.
const WALL: Duration = Duration::from_secs(1_790_000_000);

/// The numbers of the crawl at one minute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    now: Duration,
    /// Waiting for a question, for one of a lookup, and for a worker.
    waiting: [usize; 3],
    crew: Tally,
    /// Questions a second, rounded down.
    rate: u32,
    /// Whether anything is asked, and a question of a lookup.
    asked: [bool; 2],
    /// Whether the walk takes it that nobody is there.
    quiet: bool,
}

impl Look {
    pub(super) fn of<T: Road>(crawl: &Crawl<T>, now: Duration) -> Self {
        Self {
            now,
            waiting: crawl.peers.lengths(),
            crew: crawl.crew.tally(),
            rate: crawl.queries.pace.rate() as u32,
            asked: [crawl.open.next().is_some(), crawl.peers.asked() > 0],
            quiet: crawl.walk.quiet(now),
        }
    }
}

/// The simulator as a way out with an address of its own and names it can look up.
struct Through {
    sim: Sim,
    own: Mutex<Option<Ipv4Addr>>,
    far: bool,
    names: BTreeMap<String, Vec<SocketAddrV4>>,
    /// Names that were looked up or asked, and when.
    asked: Mutex<Vec<(Duration, String)>>,
    /// What a look-up gave.
    found: Mutex<Vec<SocketAddrV4>>,
    /// The way out is lost for a moment just as a packet comes in, or while a name is looked up, which then fails.
    flaps: bool,
    /// No packet comes in before this.
    not_before: Duration,
}

impl Through {
    fn new(sim: &Sim) -> Self {
        Self {
            sim: sim.clone(),
            own: Mutex::default(),
            far: false,
            names: BTreeMap::new(),
            asked: Mutex::default(),
            found: Mutex::default(),
            flaps: false,
            not_before: Duration::ZERO,
        }
    }

    fn note(&self, name: &Name) -> &[SocketAddrV4] {
        let asked = &mut self.asked.lock().unwrap();
        asked.push((self.sim.now(), name.text()));
        self.names.get(&name.text()).map_or(&[], |found| found)
    }
}

impl Transport for Through {
    type Stream = SimStream;

    fn send(&self, to: Contact, packet: &[u8]) -> Result<(), Lost> {
        self.sim.send(to, packet)
    }

    async fn recv(&self) -> (SocketAddrV4, Vec<u8>) {
        sleep(self.not_before.saturating_sub(self.sim.now())).await;
        let packet = self.sim.recv().await;
        if self.flaps {
            self.sim.set(State::Lost);
            self.sim.set(State::Ready);
        }
        packet
    }

    async fn connect(&self, to: Contact) -> io::Result<SimStream> {
        self.sim.connect(to).await
    }

    fn state(&self) -> watch::Receiver<State> {
        self.sim.state()
    }

    fn stop(&self) {
        self.sim.stop();
    }

    fn inspect(&self, by: Inspect) {
        self.sim.inspect(by);
    }
}

impl Road for Through {
    fn own(&self) -> Option<Ipv4Addr> {
        *self.own.lock().unwrap()
    }

    fn far(&self) -> bool {
        self.far
    }

    async fn resolve(&self, name: &Name, port: u16, filter: &Filter) -> Vec<Contact> {
        assert!(!self.far);
        let found = self.note(name).to_vec();
        sleep(SEC).await;
        if self.flaps {
            self.sim.set(State::Lost);
            self.sim.set(State::Ready);
            return vec![];
        }
        let at = |at: &SocketAddrV4| filter.allow(SocketAddrV4::new(*at.ip(), port));
        let found: Vec<_> = found.iter().filter_map(at).collect();
        let mut all = self.found.lock().unwrap();
        all.extend(found.iter().map(|at| at.addr()));
        found
    }

    fn send_named(&self, name: &Name, port: u16, packet: &[u8]) -> Result<(), Lost> {
        assert!(self.far);
        if let Some(at) = self.note(name).first() {
            let at = SocketAddrV4::new(*at.ip(), port);
            return self.sim.send(filter(None).allow(at).unwrap(), packet);
        }
        Ok(())
    }
}

fn key() -> InstallKey {
    InstallKey::new([7; 32])
}

/// What the keeper hands over when nothing is known yet.
fn start(bootstrap: &[SocketAddrV4]) -> Start {
    let mut start = with(&rule_set());
    start.settings = Settings {
        install_key: Some(key()),
        bootstrap: bootstrap.iter().copied().map(Bootstrap::At).collect(),
        ..Settings::default()
    };
    let set = Set::new(0);
    let pieces = set.pieces(&key());
    let bytes: Vec<u8> = pieces.iter().flatten().copied().collect();
    start.set(Part::Denied, bytes.into());
    stored(&mut start, []);
    start
}

/// Leaves out every part but this one.
fn only(start: &mut Start, part: Part) {
    let bytes = start.part(part).unwrap().to_vec();
    *start = Start::new(std::mem::take(&mut start.settings));
    start.set(part, bytes.into());
}

fn stored(start: &mut Start, hashes: impl IntoIterator<Item = InfoHash>) {
    let mut known = Known::new([1, 2], 1000);
    for hash in hashes {
        known.insert(&hash);
    }
    let (head, pieces) = known.pieces();
    let mut bytes = head;
    pieces.for_each(|piece| bytes.extend(piece));
    start.set(Part::Stored, bytes.into());
}

fn host(seed: u64, looks: &Arc<Mutex<Vec<Look>>>) -> Host {
    let numbers = |seed| {
        let mut rng = Rng::new(seed);
        Box::new(move || rng.number())
    };
    let (began, looks) = (Instant::now(), looks.clone());
    Host {
        random: [numbers(seed ^ 0xa11), numbers(seed ^ 0xfe7c)],
        wall: Box::new(move || WALL + began.elapsed()),
        place: Where::Here,
        plain: false,
        counting: true,
        rows: None,
        look: Box::new(move |look| looks.lock().unwrap().push(look.clone())),
    }
}

/// A run of the crawl, with a keeper that takes one message after the other.
struct Run {
    sim: Sim,
    way: Arc<Through>,
    stop: watch::Sender<bool>,
    crawl: JoinHandle<()>,
    keeper: JoinHandle<()>,
    heard: Arc<Mutex<Vec<(Duration, ToKeeper)>>>,
    looks: Arc<Mutex<Vec<Look>>>,
    /// How long the keeper takes for a message from now on.
    pause: watch::Sender<Duration>,
}

/// So many messages wait in the program, and so many bytes.
const QUEUE: (usize, usize) = (1024, 32 << 20);

impl Run {
    fn new(sim: &Sim, way: Through, start: Start, seed: u64, queue: (usize, usize)) -> Self {
        Self::with(sim, way, start, seed, queue, |_| {})
    }

    fn with(
        sim: &Sim,
        way: Through,
        start: Start,
        seed: u64,
        queue: (usize, usize),
        change: impl FnOnce(&mut Host),
    ) -> Self {
        let sieve = crate::sieve(&start).unwrap();
        let (out, frames) = Outbox::new(queue.0, queue.1);
        let (stop, stopping) = Stopping::when_told();
        let (heard, looks) = (Arc::default(), Arc::default());
        let way = Arc::new(way);
        let mut host = host(seed, &looks);
        change(&mut host);
        let (pause, takes) = watch::channel(Duration::ZERO);
        let crawl = run(way.clone(), start, sieve, out, stopping, host);
        Self {
            sim: sim.clone(),
            way,
            stop,
            crawl: tokio::spawn(crawl),
            keeper: tokio::spawn(keep(sim.clone(), frames, Arc::clone(&heard), takes)),
            heard,
            looks,
            pause,
        }
    }

    async fn until(&self, at: u64) {
        sleep((at as u32 * SEC).saturating_sub(self.sim.now())).await;
    }

    fn heard(&self) -> Vec<ToKeeper> {
        let heard = self.heard.lock().unwrap();
        heard.iter().map(|(_, message)| message.clone()).collect()
    }

    /// Asks it to stop. Gives how long that took, and all that the keeper heard.
    async fn end(self) -> (Duration, Vec<ToKeeper>) {
        let before = self.sim.now();
        let questions = |sim: &Sim| {
            let sent = sim.sent();
            let datagram = |s: &&_| {
                matches!(
                    s,
                    Sent {
                        what: What::Datagram(_),
                        ..
                    }
                )
            };
            sent.iter().filter(datagram).count()
        };
        let _ = self.stop.send(true);
        let asked = questions(&self.sim);
        self.crawl.await.unwrap();
        let took = self.sim.now() - before;
        self.keeper.await.unwrap();
        sleep(10 * SEC).await;
        assert_eq!(questions(&self.sim), asked, "a question after the end");
        let heard = self.heard.lock().unwrap();
        (took, heard.iter().map(|(_, m)| m.clone()).collect())
    }
}

/// Over when nobody can send any more.
async fn keep(
    sim: Sim,
    mut frames: Frames,
    heard: Arc<Mutex<Vec<(Duration, ToKeeper)>>>,
    mut pause: watch::Receiver<Duration>,
) {
    let mut decoder = Decoder::<ToKeeper>::default();
    while let Some((frame, room)) = frames.recv().await {
        decoder.feed(frame.bytes());
        let message = decoder.next().unwrap().unwrap();
        heard.lock().unwrap().push((sim.now(), message));
        let long = *pause.borrow_and_update();
        let _ = tokio::time::timeout(long, pause.changed()).await;
        drop(room);
    }
}

/// Every message, by what it is.
#[derive(Default)]
struct Sorted {
    records: Vec<(Record, Met)>,
    marks: Vec<Mark>,
    again: Vec<(InfoHash, u16)>,
    caches: Vec<Vec<u8>>,
    counts: BTreeMap<u8, u64>,
    figures: Vec<Figures>,
    shapes: Vec<Snapshot>,
}

impl Sorted {
    fn of(heard: Vec<ToKeeper>) -> Self {
        let (mut all, mut cache) = (Self::default(), Vec::new());
        for message in heard {
            match message {
                ToKeeper::Record(record, met) => all.records.push((record, met)),
                ToKeeper::Refused(mark) => all.marks.push(mark),
                ToKeeper::Again(met) => all.again.extend(met.iter()),
                ToKeeper::Nodes(part) => cache.extend_from_slice(part.bytes()),
                ToKeeper::NodesWhole => all.caches.push(std::mem::take(&mut cache)),
                ToKeeper::Count(c, n) => *all.counts.entry(c as u8).or_default() += u64::from(n),
                ToKeeper::Figures(figures) => all.figures.push(figures),
                ToKeeper::Shape(shape) => all.shapes.push(shape),
                other => panic!("{other:?}"),
            }
        }
        assert!(cache.is_empty());
        all
    }

    /// Every hash that leads to a record.
    fn hashes(&self) -> BTreeSet<InfoHash> {
        let both = |(r, _): &(Record, Met)| [Some(r.hashes.key()), r.hashes.other()];
        self.records.iter().flat_map(both).flatten().collect()
    }
}

/// A single file of 5 bytes.
fn dict(name: &str) -> Vec<u8> {
    let head = format!("d6:lengthi5e4:name{}:{name}", name.len());
    let tail = format!("12:piece lengthi16384e6:pieces20:{}e", "p".repeat(20));
    (head + &tail).into_bytes()
}

/// Its only hash, or the one a v1 program knows it by.
fn hash(dict: &[u8]) -> InfoHash {
    InfoHash(Sha1::digest(dict).into())
}

/// Few torrents that each have good peers, so that much of it is found in a minute or two.
fn easy(seed: u64) -> Config {
    Config {
        seed,
        nodes: 300,
        node_mix: vec![(NodeKind::Honest, 9), (NodeKind::Silent, 1)],
        torrents: 300,
        peers: 1500,
        both: 0,
        peer_mix: vec![(PeerKind::Plain, 3), (PeerKind::Refuses, 1)],
        ..Config::default()
    }
}

/// For a few minutes there is always more to find.
fn endless(seed: u64) -> Config {
    Config {
        nodes: 1000,
        torrents: 20_000,
        peers: 20_000,
        interval: 60 * SEC,
        ..easy(seed)
    }
}

fn first(dht: &Dht) -> Start {
    start(&dht.bootstrap(3))
}

/// For a run that needs nothing else.
fn simple(sim: &Sim, dht: &Dht, seed: u64) -> Run {
    Run::new(sim, Through::new(sim), first(dht), seed, QUEUE)
}

fn sim(dht: &Dht, seed: u64) -> Sim {
    Sim::new(seed, Link::default(), dht.clone())
}

/// SPEC 4.1: what is refused leaves two keyed marks and nothing else, and is not fetched again. All of the pipe is looked
/// through for it.
#[test]
fn a_refused_torrent_leaves_two_marks_and_nothing_else() {
    let bad: Vec<_> = (0..20).map(|n| dict(&format!("quokkel {n}"))).collect();
    // Not to be read: no name
    let odd = |n: u8| [b"d6:lengthi5e6:pieces20:", &[n; 20][..], b"e"].concat();
    let mut own = bad.clone();
    own.extend((0..20).map(odd));
    let refused: Vec<_> = own.iter().map(|d| hash(d)).collect();
    let dht = Dht::new(Config {
        own,
        torrents: 100,
        ..easy(3)
    });
    let heard = simulate(async {
        let sim = sim(&dht, 3);
        let run = simple(&sim, &dht, 3);
        run.until(300).await;
        run.end().await.1
    });
    let mut bytes = Vec::new();
    for message in &heard {
        bytes.extend_from_slice(message.frame().unwrap().bytes());
    }
    let has = |what: &[u8]| bytes.windows(what.len()).any(|w| w == what);
    assert!(!has(b"quokkel"));
    let all = Sorted::of(heard);
    assert!(all.records.len() > 40, "{}", all.records.len());
    let mut met = [0, 0];
    for (n, hash) in refused.iter().enumerate() {
        assert!(!has(&hash.0), "a hash");
        assert!(all.again.iter().all(|(h, _)| h != hash));
        // Nobody finds all there is. One that was fetched was so once, and then the keeper has its mark once
        let gave = |d: &&Dial| d.hash == Some(*hash) && d.requests > 0;
        let fetched = dht.dials().iter().filter(gave).count();
        let mark = Mark::of(&key(), hash);
        assert_eq!(all.marks.iter().filter(|m| **m == mark).count(), fetched);
        assert!(fetched <= 1);
        met[n / 20] += fetched;
    }
    assert!(met[0] > 10 && met[1] > 10, "{met:?}");
    assert_eq!(all.marks.len(), 2 * (met[0] + met[1]));
    // No address beside a torrent: not in 4 bytes, as they come
    let peers: Vec<_> = dht.dials().iter().map(|d| d.to.ip().octets()).collect();
    for (record, _) in &all.records {
        let one = ToKeeper::Record(record.clone(), Met { nodes: 1, peers: 1 });
        let one = one.frame().unwrap();
        let within = |ip: &[u8; 4]| one.bytes().windows(4).any(|w| w == ip);
        assert!(!peers.iter().any(within));
    }
}

/// SPEC 4.9: with one of these missing nothing may be fetched, and nothing is sent at all.
#[test]
fn without_the_key_or_a_filter_over_the_past_nothing_is_sent() {
    let dht = Dht::new(easy(1));
    let without: [fn(&mut Start); 8] = [
        |_| {},
        |s| s.settings.install_key = None,
        |s| s.settings.budget.queries = 401,
        |s| *s = Start::new(std::mem::take(&mut s.settings)),
        |s| only(s, Part::Denied),
        |s| only(s, Part::Stored),
        |s| s.set(Part::Denied, b"plum".to_vec().into()),
        |s| s.set(Part::Stored, b"plum".to_vec().into()),
    ];
    for (n, change) in without.into_iter().enumerate() {
        let heard = simulate(async {
            let sim = sim(&dht, 1);
            let mut start = first(&dht);
            change(&mut start);
            if start.part(Part::Rules).is_none() {
                start.set_rules(rule_set().into());
            }
            let run = Run::new(&sim, Through::new(&sim), start, 1, QUEUE);
            run.until(20).await;
            assert_eq!(run.crawl.is_finished(), n > 0, "{n}");
            assert_eq!(sim.sent().is_empty(), n > 0, "{n}");
            run.end().await.1
        });
        assert_eq!(heard.is_empty(), n > 0, "{n}");
    }
}

/// Everything that was sent, and everything the keeper heard.
fn whole(seed: u64) -> (Vec<Sent>, Vec<(Duration, String)>) {
    let dht = Dht::new(easy(seed));
    simulate(async {
        let sim = sim(&dht, seed);
        let run = simple(&sim, &dht, seed);
        run.until(60).await;
        sim.set(State::Lost);
        run.until(70).await;
        sim.set(State::Ready);
        run.until(130).await;
        let heard = run.heard.clone();
        run.end().await;
        let heard = std::mem::take(&mut *heard.lock().unwrap());
        // The file has the intervals in the order of a map, and whoever reads it does not go by that. It is sealed
        let in_order = |(at, message)| match message {
            ToKeeper::Nodes(part) => {
                let cache = Cache::read(part.bytes(), &key()).unwrap();
                let nodes: Vec<_> = cache.nodes().collect();
                let interval = |i: sift_core::nodes::Interval| (i.place, i.until, i.heard);
                let mut intervals: Vec<_> = cache.intervals().map(interval).collect();
                intervals.sort_unstable();
                (at, format!("{nodes:?} {intervals:?}"))
            }
            message => (at, format!("{message:?}")),
        };
        (sim.take_sent(), heard.into_iter().map(in_order).collect())
    })
}

#[test]
fn a_run_repeats_from_its_seed() {
    let once = whole(5);
    assert!(once.0.len() > 1000 && once.1.len() > 50);
    assert!(once == whole(5));
    assert!(once.0 != whole(6).0);
}

/// SPEC 10.1: no packet for a picture. The same crawl sends the same bytes at the same moments, whether anything is counted or
/// not, past the full hour in which most of it is told. And the keeper hears of each torrent all the same.
#[test]
fn counting_changes_nothing_that_is_sent() {
    let run = |counting: bool| {
        let dht = Dht::new(easy(5));
        simulate(async {
            let sim = sim(&dht, 5);
            let change = |host: &mut Host| host.counting = counting;
            let run = Run::with(&sim, Through::new(&sim), first(&dht), 5, QUEUE, change);
            run.until(3700).await;
            let heard = Sorted::of(run.end().await.1);
            (sim.take_sent(), heard)
        })
    };
    let ((sent, on), (without, off)) = (run(true), run(false));
    assert!(sent.len() > 5000, "{}", sent.len());
    assert!(sent == without);
    assert_eq!(on.records.len(), off.records.len());
    assert!(off.shapes.is_empty() && off.figures.is_empty());
    assert_eq!(off.counts.get(&(Counter::SamplesHeard as u8)), None);
    assert!(on.counts[&(Counter::SamplesHeard as u8)] > 1000);
    // After the hour and at the end
    assert_eq!((on.shapes.len(), on.figures.len()), (2, 1));
    assert_eq!(on.figures[0].hours, 1);
    let day = (WALL.as_secs() / 86_400) as u32;
    assert!(on.shapes.iter().all(|s| s.day == day));
    let nodes = |table| {
        let cells = on.shapes[1].table(table).iter();
        cells.filter_map(|c| c.at_least()).sum::<u32>()
    };
    // Each of these nodes has a /16 of its own, so none of those has five
    assert_eq!(nodes(Table::Blocks), 0);
    assert!(nodes(Table::Clients) > 200);
    assert!(nodes(Table::Loads) > 200);
    assert!(nodes(Table::Reach) > 200);
}

/// An answer counts for the day in which it came, also when midnight was less than a minute ago.
#[test]
fn an_answer_after_midnight_is_one_of_the_new_day() {
    let dht = Dht::new(easy(5));
    let day = WALL.as_secs() / 86_400;
    let heard = simulate(async {
        let sim = sim(&dht, 5);
        let began = Instant::now();
        let midnight = Duration::from_secs((day + 1) * 86_400);
        let change = |host: &mut Host| {
            host.wall = Box::new(move || midnight - 10 * SEC + began.elapsed());
        };
        let run = Run::with(&sim, Through::new(&sim), first(&dht), 5, QUEUE, change);
        run.until(50).await;
        Sorted::of(run.end().await.1)
    });
    let days: Vec<_> = heard.shapes.iter().map(|s| u64::from(s.day)).collect();
    assert_eq!(days, [day, day + 1]);
    let new = heard.shapes[1].table(Table::Clients).iter();
    assert!(new.filter_map(|c| c.at_least()).sum::<u32>() > 50);
}

/// Each minute of a run: how much the keeper heard by then, and all that was sent in it. Not as a whole, which would be hundreds of
/// megabytes.
fn minutes(c: Config, rows: Option<usize>, long: u64) -> Vec<(usize, Vec<u8>)> {
    let (seed, dht) = (c.seed, Dht::new(c));
    simulate(async {
        let sim = sim(&dht, seed);
        let change = |host: &mut Host| host.rows = rows;
        let run = Run::with(&sim, Through::new(&sim), first(&dht), seed, QUEUE, change);
        let mut minutes = Vec::new();
        for minute in 1..=long {
            run.until(60 * minute).await;
            let mut sum = Sha1::new();
            for sent in sim.take_sent() {
                sum.update(format!("{sent:?}"));
            }
            minutes.push((run.heard().len(), sum.finalize().to_vec()));
        }
        run.end().await;
        minutes
    })
}

/// Issue #130: which networks share a row of the table of peers follows from a key, and shows only once a row is full. Here that is
/// after a minute, since there are few rows.
#[test]
fn a_run_repeats_also_when_its_tables_are_full() {
    let run = || minutes(endless(11), Some(8), 2);
    let once = run();
    assert!(once.last().unwrap().0 > 100);
    assert!(once == run());
    // The table does make a difference
    assert!(once != minutes(endless(11), None, 2));
}

/// The same with the table as it is. With a key of the system's two such runs were no longer the same in the twelfth minute.
#[test]
#[ignore = "takes minutes; what came of it is in #130"]
fn a_run_of_twenty_minutes_repeats_from_its_seed() {
    let c = || Config {
        seed: 11,
        sybil_nets: 1,
        torrents: 20_000,
        peers: 20_000,
        ..Config::default()
    };
    let once = minutes(c(), None, 20);
    assert!(once.last().unwrap().0 > 1000);
    assert!(once == minutes(c(), None, 20));
}

/// SPEC 8.2, asked at every stage: before the first answer, while torrents are fetched, with the keeper behind so that dicts
/// wait to be read, and while the way out is lost. It ends within the 2 s for the connections, and the keeper hears of each
/// dict that was there.
#[test]
fn it_ends_in_order_whenever_it_is_asked() {
    for (at, pause, lost) in [
        (0, 0, false),
        (1, 0, false),
        (9, 0, false),
        (20, 0, false),
        (45, 0, false),
        (45, 0, true),
        (45, 1, false),
        (45, 1, true),
    ] {
        let dht = Dht::new(easy(9));
        let what = format!("at {at}, {pause} s, {lost}");
        let (took, heard, looks) = simulate(async {
            let sim = sim(&dht, 9);
            // The keeper takes one message a second, and two wait in the program
            let queue = if pause > 0 { (2, 1 << 20) } else { QUEUE };
            let run = Run::new(&sim, Through::new(&sim), first(&dht), 9, queue);
            run.pause.send_replace(pause * SEC);
            run.until(at).await;
            if lost {
                sim.set(State::Lost);
            }
            if pause > 0 {
                // It catches up while F still reads
                let pause = run.pause.clone();
                tokio::spawn(async move {
                    sleep(SEC / 2).await;
                    pause.send_replace(Duration::ZERO);
                });
            }
            let looks = run.looks.clone();
            let (took, heard) = run.end().await;
            (took, heard, looks)
        });
        assert!(took <= 3 * SEC, "{what}: {took:?}");
        assert!(matches!(heard.last(), Some(ToKeeper::NodesWhole)), "{what}");
        let all = Sorted::of(heard);
        assert_eq!(all.caches.len(), 1, "{what}");
        assert!(Cache::read(&all.caches[0], &key()).is_some(), "{what}");
        // None was refused, so each is a record
        let looks = looks.lock().unwrap();
        let dicts = looks.last().unwrap().crew.dicts;
        assert_eq!(all.records.len() as u64, dicts, "{what}");
        assert_eq!(at >= 9, dicts > 20, "{what}: {dicts}");
        // The worker that has nothing to do yet is not waited for
        assert!(at > 1 || took < SEC, "{what}: {took:?}");
    }
}

/// SPEC 8.2: the keeper waits 10 s for the end, and 3 s when Windows shuts down. So what waits to be read is not all read, and
/// the node cache goes out all the same, also behind a dict that takes for ever. While Sift runs F takes its time.
#[test]
fn dicts_that_take_long_to_read_do_not_hold_up_the_end() {
    for (each, enough) in [(SEC / 2, true), (3 * SEC / 2, true), (FOREVER, false)] {
        let dht = Dht::new(endless(4));
        simulate(async {
            let sim = sim(&dht, 4);
            let slow = |host: &mut Host| host.place = Where::Slow(each);
            let run = Run::with(&sim, Through::new(&sim), first(&dht), 4, QUEUE, slow);
            run.until(90).await;
            let before = Sorted::of(run.heard()).records.len();
            assert_eq!(before > 30, enough, "{before}");
            let looks = run.looks.clone();
            let (took, heard) = run.end().await;
            // 1 s in which one is begun, and 1 s more for that one
            assert!(took <= 2 * SEC + SEC / 10, "{each:?}: {took:?}");
            assert!(matches!(heard.last(), Some(ToKeeper::NodesWhole)));
            let all = Sorted::of(heard);
            assert!(Cache::read(&all.caches[0], &key()).is_some());
            let dicts = looks.lock().unwrap().last().unwrap().crew.dicts as usize;
            assert!(all.records.len() <= before + 3, "{before}");
            assert!(all.records.len() + 200 < dicts, "{dicts} were there");
            // Nobody knows what the others are
            assert_eq!(all.marks.len(), 0);
        });
    }
}

/// F waits for the keeper, E for F, and nobody else for anybody.
#[test]
fn a_slow_keeper_stops_the_fetching_and_not_the_walk() {
    let dht = Dht::new(endless(4));
    simulate(async {
        let sim = sim(&dht, 4);
        let run = Run::new(&sim, Through::new(&sim), first(&dht), 4, (4, 1 << 20));
        run.until(60).await;
        let before = run.heard().len();
        assert!(before > 50, "{before} {:?}", run.looks.lock().unwrap());
        run.pause.send_replace(FOREVER);
        run.until(241).await;
        let at = |n: usize| run.looks.lock().unwrap()[n].clone();
        // 256 dicts wait to be read, and one with each of the 128 workers. Then there is no worker for another
        let (three, four) = (at(2), at(3));
        assert_eq!(three.crew.dicts, four.crew.dicts);
        assert!(run.heard().len() <= before + 1);
        let most = before as u64 + 1 + 4 + 1 + 256 + 128;
        assert!(four.crew.dicts <= most, "{} of {most}", four.crew.dicts);
        let asked = |from: u32| {
            sim.sent()
                .iter()
                .filter(|s| s.at >= from * SEC && matches!(s.what, What::Datagram(_)))
                .count()
        };
        assert!(asked(230) > 50, "{}", asked(230));
        // The keeper is back, and nothing was lost meanwhile
        run.pause.send_replace(Duration::ZERO);
        run.until(245).await;
        let records = Sorted::of(run.heard()).records.len();
        assert!(records as u64 >= four.crew.dicts, "{records}");
        run.until(330).await;
        let more = Sorted::of(run.heard()).records.len();
        assert!(more > records + 100, "{more} {records}");
        // Nor any count of the minutes in which there was no room for them
        let counts = Sorted::of(run.end().await.1).counts;
        let sent = sim.sent();
        let datagram = |s: &&Sent| matches!(s.what, What::Datagram(_));
        let asked = sent.iter().filter(datagram).count() as u64;
        assert_eq!(counts[&(Counter::QueriesSent as u8)], asked);
    });
}

/// SPEC 6.4: nothing leaves during a loss, what is there is handed over, and no torrent counts as failed for it.
#[test]
fn a_loss_stops_all_sending_and_it_goes_on_by_itself() {
    let dht = Dht::new(endless(8));
    simulate(async {
        let sim = sim(&dht, 8);
        let run = simple(&sim, &dht, 8);
        run.until(61).await;
        let heard = Sorted::of(run.heard()).records.len();
        assert!(heard > 50, "{heard}");
        sim.set(State::Lost);
        let last = sim.sent().len();
        sleep(SEC).await;
        let there = Sorted::of(run.heard()).records.len();
        run.until(400).await;
        assert_eq!(sim.sent().len(), last);
        assert_eq!(Sorted::of(run.heard()).records.len(), there);
        // At one minute and at two. The workers gave up what they had, and that is held against no torrent
        let [before, after] = [0, 1].map(|n| run.looks.lock().unwrap()[n].crew);
        assert!(after.given_up > before.given_up + 10, "{after:?}");
        assert!(after.failed < before.failed + 20, "{after:?}");
        sim.set(State::Ready);
        run.until(405).await;
        assert!(sim.sent().len() > last);
        // The rate starts over
        let sent = sim.sent();
        let first = sent.iter().filter(|s| {
            (400 * SEC..401 * SEC).contains(&s.at) && matches!(s.what, What::Datagram(_))
        });
        assert!(first.count() < 60);
        run.until(520).await;
        let more = Sorted::of(run.heard()).records.len();
        assert!(more > there + 100, "{more} {there}");
        // It comes and goes, faster than anybody looks
        for _ in 0..50 {
            sim.set(State::Lost);
            sim.set(State::Ready);
            sleep(SEC / 10).await;
        }
        run.until(700).await;
        let last = Sorted::of(run.heard()).records.len();
        assert!(
            last > more,
            "{last} {more} {:?}",
            run.looks.lock().unwrap().last()
        );
        run.end().await;
    });
}

/// What was asked before a loss, or is believed of the way out, does not count after it, however short it was. While it lasts
/// nothing is taken for asked.
#[test]
fn a_loss_makes_it_forget_what_was_open() {
    let dht = Dht::new(endless(8));
    // What it is after this time and then these states of the way out
    let look = |from: Start, at: Duration, states: &[State]| {
        simulate(async {
            let sim = sim(&dht, 8);
            let run = Run::new(&sim, Through::new(&sim), from, 8, QUEUE);
            sleep(at).await;
            for state in states {
                sim.set(*state);
            }
            sleep(SEC / 10).await;
            let looks = run.looks.clone();
            run.end().await;
            let looks = looks.lock().unwrap();
            looks.last().unwrap().clone()
        })
    };
    let (none, lost, short) = (
        &[][..],
        &[State::Lost][..],
        &[State::Lost, State::Ready][..],
    );
    let before = look(first(&dht), 50 * SEC, none);
    assert!(before.asked == [true; 2] && before.rate > 30, "{before:?}");
    let after = look(first(&dht), 50 * SEC, lost);
    assert_eq!((after.asked, after.rate), ([false; 2], 25), "{after:?}");
    let after = look(first(&dht), 50 * SEC, short);
    assert_eq!(after.rate, 25, "{after:?}");
    // Nobody is there, and the walk knows it
    let nobody: Vec<_> = (1..=30)
        .map(|n| SocketAddrV4::new(Ipv4Addr::new(185, n, 0, 1), 9))
        .collect();
    let quiet = [none, lost, short].map(|states| look(start(&nobody), 40 * SEC, states).quiet);
    assert_eq!(quiet, [true, false, false]);
    // Of two names the second is not looked up once the way out is lost
    let names = [none, lost].map(|states| {
        simulate(async {
            let sim = sim(&dht, 8);
            let mut start = start(&[]);
            let named = |name| Bootstrap::Named(Name::new(name).unwrap(), 1);
            start.settings.bootstrap = ["a.example", "b.example"].map(named).into();
            let run = Run::new(&sim, Through::new(&sim), start, 8, QUEUE);
            while run.way.asked.lock().unwrap().is_empty() {
                sleep(SEC / 100).await;
            }
            for state in states {
                sim.set(*state);
            }
            sleep(10 * SEC).await;
            let asked = run.way.asked.lock().unwrap().len();
            run.end().await;
            asked
        })
    });
    assert_eq!(names, [2, 1]);
}

/// SPEC 12: neither where Sift is nor where the owner's proxy is, though nodes name it as a node and as a peer. It moves in
/// a loss, when both are known and wait to be asked.
#[test]
fn nothing_is_sent_to_an_address_of_sifts_own() {
    let dht = Dht::new(Config {
        both: 100,
        ..easy(2)
    });
    let bootstrap = dht.bootstrap(3);
    // One that is a node and a peer
    let run = |own: Option<(u64, Ipv4Addr)>| {
        simulate(async {
            let sim = sim(&dht, 2);
            let way = Through::new(&sim);
            if let Some((0, own)) = own {
                *way.own.lock().unwrap() = Some(own);
            }
            let run = Run::new(&sim, way, start(&bootstrap), 2, QUEUE);
            if let Some((at @ 1.., own)) = own {
                run.until(at).await;
                sim.set(State::Lost);
                *run.way.own.lock().unwrap() = Some(own);
                sim.set(State::Ready);
            }
            run.until(120).await;
            let counts = Sorted::of(run.end().await.1).counts;
            let sent = sim.take_sent();
            // Nor is it counted as sent
            let datagram = |s: &&Sent| matches!(s.what, What::Datagram(_));
            let asked = sent.iter().filter(datagram).count() as u64;
            assert_eq!(counts[&(Counter::QueriesSent as u8)], asked);
            sent
        })
    };
    let count = |sent: &[Sent], ip: Ipv4Addr, from: Duration| {
        let to = |s: &&Sent| s.to.ip() == &ip && s.at >= from;
        let all: Vec<_> = sent.iter().filter(to).collect();
        let datagrams = all.iter().filter(|s| matches!(s.what, What::Datagram(_)));
        (
            datagrams.count(),
            all.iter()
                .filter(|s| matches!(s.what, What::Connect(_)))
                .count(),
        )
    };
    let free = run(None);
    let late = 12 * SEC;
    let both = free.iter().map(|s| *s.to.ip()).find(|ip| {
        let (asked, dialled) = count(&free, *ip, late);
        asked > 0 && dialled > 0 && bootstrap.iter().all(|b| b.ip() != ip)
    });
    let both = both.expect("a node that is a peer");
    assert_eq!(count(&run(Some((0, both))), both, Duration::ZERO), (0, 0));
    let moved = run(Some((10, both)));
    assert_eq!(count(&moved, both, 10 * SEC), (0, 0));
}

/// The same for a peer of a torrent that waited for a worker while Sift moved to that peer's address.
#[test]
fn a_peer_that_waits_is_looked_at_again() {
    let run = |own: Option<Ipv4Addr>| {
        simulate(async {
            // A new one each time: it remembers what it was asked
            let dht = Dht::new(endless(5));
            let sim = sim(&dht, 5);
            let mut start = first(&dht);
            start.settings.budget.connections = 8;
            let run = Run::new(&sim, Through::new(&sim), start, 5, QUEUE);
            run.until(60).await;
            sim.set(State::Lost);
            *run.way.own.lock().unwrap() = own;
            sim.set(State::Ready);
            run.until(75).await;
            run.end().await;
            let sent = sim.take_sent().into_iter();
            let dial = |s: &Sent| s.at >= 60 * SEC && matches!(s.what, What::Connect(_));
            sent.filter(dial).map(|s| *s.to.ip()).collect::<Vec<_>>()
        })
    };
    // Whoever is dialled right after the loss was named before it
    let free = run(None);
    for ip in &free[..3] {
        assert!(!run(Some(*ip)).contains(ip));
    }
}

/// SPEC 6.5: no name is looked up while anybody answers, and never beside the way out. A list without an answer waits for the
/// next time.
#[test]
fn names_are_asked_for_only_when_nobody_is_known() {
    for far in [false, true] {
        let dht = Dht::new(easy(6));
        let hosts = dht.bootstrap(2);
        simulate(async {
            let sim = sim(&dht, 6);
            let mut start = start(&[]);
            let named = |name: &str, port| Bootstrap::Named(Name::new(name).unwrap(), port);
            start.settings.bootstrap = vec![
                named("a.example", hosts[0].port()),
                named("nobody.example", 1),
                named("b.example", hosts[1].port()),
            ];
            let mut way = Through::new(&sim);
            way.far = far;
            way.names = [("a.example", hosts[0]), ("b.example", hosts[1])]
                .map(|(name, at)| (name.to_owned(), vec![at]))
                .into();
            let run = Run::new(&sim, way, start, 6, QUEUE);
            run.until(100).await;
            let asked = std::mem::take(&mut *run.way.asked.lock().unwrap());
            let names: Vec<_> = asked.iter().map(|(_, name)| name.as_str()).collect();
            assert_eq!(names, ["a.example", "nobody.example", "b.example"]);
            assert!(asked.iter().all(|(at, _)| *at < 10 * SEC));
            assert!(!Sorted::of(run.heard()).records.is_empty(), "{far}");
            run.end().await;
        });
    }
}

/// SPEC 12: a name of the list that leads to Sift's own address leads nowhere.
#[test]
fn a_name_does_not_lead_to_sifts_own_address() {
    let dht = Dht::new(easy(6));
    let hosts = dht.bootstrap(2);
    let found = |own: Option<Ipv4Addr>| {
        simulate(async {
            let sim = sim(&dht, 6);
            let mut start = start(&[]);
            let named =
                |name, at: &SocketAddrV4| Bootstrap::Named(Name::new(name).unwrap(), at.port());
            start.settings.bootstrap =
                vec![named("a.example", &hosts[0]), named("b.example", &hosts[1])];
            let mut way = Through::new(&sim);
            *way.own.lock().unwrap() = own;
            way.names = [("a.example", hosts[0]), ("b.example", hosts[1])]
                .map(|(name, at)| (name.to_owned(), vec![at]))
                .into();
            let run = Run::new(&sim, way, start, 6, QUEUE);
            run.until(10).await;
            let found = run.way.found.lock().unwrap().clone();
            run.end().await;
            found
        })
    };
    assert_eq!(found(None), hosts);
    assert_eq!(found(Some(*hosts[0].ip())), hosts[1..]);
}

/// A proxy asks for the owner's names what Sift sends to them, and that is held to the rate like every other question.
#[test]
fn nodes_with_names_are_asked_no_faster_than_others() {
    let dht = Dht::new(easy(6));
    simulate(async {
        let sim = sim(&dht, 6);
        let mut start = start(&[]);
        let named = |n| Bootstrap::Named(Name::new(&format!("n{n}.example")).unwrap(), 1);
        start.settings.bootstrap = (0..100).map(named).collect();
        let mut way = Through::new(&sim);
        way.far = true;
        let run = Run::new(&sim, way, start, 6, QUEUE);
        run.until(20).await;
        let asked: Vec<_> = run.way.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 100);
        // 25 a second at the start, each after a pause that is up to twice as long as the mean
        let took = asked[99].0 - asked[0].0;
        assert!((3 * SEC..6 * SEC).contains(&took), "{took:?}");
        run.end().await;
    });
}

/// What is taken out of the socket in the moment in which the way out is lost was asked before that, and counts no longer.
#[test]
fn an_answer_that_comes_with_a_loss_is_not_heard() {
    let answers = |flaps: bool| {
        let dht = Dht::new(easy(6));
        simulate(async {
            let sim = sim(&dht, 6);
            let mut way = Through::new(&sim);
            way.flaps = flaps;
            let run = Run::new(&sim, way, first(&dht), 6, QUEUE);
            run.until(30).await;
            let counts = Sorted::of(run.end().await.1).counts;
            assert!(counts[&(Counter::QueriesSent as u8)] > 3);
            let heard = counts.get(&(Counter::AnswersHeard as u8));
            heard.copied().unwrap_or(0)
        })
    };
    assert_eq!(answers(true), 0);
    assert!(answers(false) > 100);
}

/// A question has 2 s. An answer that comes at that very moment is too late, though its packet is seen before the time is.
#[test]
fn an_answer_that_comes_too_late_is_not_heard() {
    let answers = |not_before: Duration| {
        let dht = Dht::new(easy(6));
        simulate(async {
            let sim = sim(&dht, 6);
            let mut way = Through::new(&sim);
            way.not_before = not_before;
            // The one node there is gets one question in this time
            let run = Run::new(&sim, way, start(&dht.bootstrap(1)), 6, QUEUE);
            sleep(2 * SEC + SEC / 100).await;
            let counts = Sorted::of(run.end().await.1).counts;
            let heard = counts.get(&(Counter::AnswersHeard as u8));
            heard.copied().unwrap_or(0)
        })
    };
    assert_eq!(answers(2 * SEC), 0);
    assert_eq!(answers(2 * SEC - SEC / 100), 1);
}

/// SPEC 6.5: a first start on a line that comes and goes. A loss while the names are looked up costs no attempt, and the owner's
/// resolver is asked every 30 s at most.
#[test]
fn a_loss_does_not_use_up_the_look_up_of_the_list() {
    for far in [false, true] {
        let dht = Dht::new(easy(6));
        let host = dht.bootstrap(1)[0];
        simulate(async {
            let sim = sim(&dht, 6);
            let mut start = start(&[]);
            let name = Name::new("a.example").unwrap();
            start.settings.bootstrap = vec![Bootstrap::Named(name, host.port())];
            let mut way = Through::new(&sim);
            way.far = far;
            way.names = [("a.example".to_owned(), vec![host])].into();
            let run = Run::new(&sim, way, start, 6, QUEUE);
            // Lost each time while the name is on its way, for five minutes
            while sim.now() < 300 * SEC {
                let before = run.way.asked.lock().unwrap().len();
                sleep(SEC / 1000).await;
                if run.way.asked.lock().unwrap().len() > before {
                    sim.set(State::Lost);
                    sleep(SEC).await;
                    sim.set(State::Ready);
                }
            }
            let asked: Vec<_> = {
                let asked = run.way.asked.lock().unwrap();
                asked.iter().map(|(at, _)| *at).collect()
            };
            assert_eq!(asked.len(), 10, "{asked:?}");
            assert!(asked.windows(2).all(|two| {
                let pause = two[1] - two[0];
                (30 * SEC..31 * SEC).contains(&pause)
            }));
            assert!(Sorted::of(run.heard()).records.is_empty());
            // The line holds
            run.until(400).await;
            assert_eq!(run.way.asked.lock().unwrap().len(), 11);
            assert!(!Sorted::of(run.heard()).records.is_empty(), "{far}");
            run.end().await;
        });
    }
}

/// A look-up that ends because the way out was lost is seen before the loss itself is. It is no answer either.
#[test]
fn a_look_up_that_fails_with_the_loss_is_no_attempt() {
    let dht = Dht::new(easy(6));
    simulate(async {
        let sim = sim(&dht, 6);
        let mut start = start(&[]);
        // With an address of nobody in the list there is something to hand over, and it is no answer all the same
        start.settings.bootstrap = vec![
            Bootstrap::At("185.0.0.9:9".parse().unwrap()),
            Bootstrap::Named(Name::new("a.example").unwrap(), 1),
        ];
        let mut way = Through::new(&sim);
        way.flaps = true;
        let run = Run::new(&sim, way, start, 6, QUEUE);
        run.until(100).await;
        // Each takes 1 s, and 30 s later there is another. Otherwise it would be at 0 and 60 s
        assert_eq!(run.way.asked.lock().unwrap().len(), 4);
        run.end().await;
    });
}

/// Nobody there at all: the list is asked for again after a pause that grows, and the names with it.
#[test]
fn a_list_that_leads_nowhere_is_tried_again_and_again() {
    for far in [false, true] {
        let dht = Dht::new(easy(6));
        simulate(async {
            let sim = sim(&dht, 6);
            let mut start = start(&[]);
            start.settings.bootstrap =
                vec![Bootstrap::Named(Name::new("nobody.example").unwrap(), 1)];
            let mut way = Through::new(&sim);
            way.far = far;
            let run = Run::new(&sim, way, start, 6, QUEUE);
            run.until(3600).await;
            let asked = run.way.asked.lock().unwrap().len();
            // After 1, 2, 4, 8, 16 and 32 minutes, more or less
            assert!((5..=8).contains(&asked), "{asked}");
            assert!(sim.sent().is_empty());
            // A loss in the middle of a look-up leaves nothing behind
            sim.set(State::Lost);
            sleep(60 * SEC).await;
            run.end().await;
        });
    }
}

/// The nodes of one run, and the hashes it stored, are what the next one starts with.
#[test]
fn the_next_run_goes_on_where_this_one_ended() {
    let dht = Dht::new(easy(7));
    let first = simulate(async {
        let sim = sim(&dht, 7);
        let run = simple(&sim, &dht, 7);
        run.until(630).await;
        Sorted::of(run.end().await.1)
    });
    // One after ten minutes and one at the end
    assert_eq!(first.caches.len(), 2);
    let kept = first.hashes();
    assert!(kept.len() > 100, "{}", kept.len());
    for (record, met) in &first.records {
        assert!(
            met.nodes > 0 && met.peers > 0,
            "{met:?} {}",
            record.files.len()
        );
    }
    let next = simulate(async {
        let sim = sim(&dht, 70);
        // Nobody else to begin with
        let mut start = start(&[]);
        start.set(Part::Nodes, first.caches[1].clone().into());
        stored(&mut start, kept.iter().copied());
        let run = Run::new(&sim, Through::new(&sim), start, 70, QUEUE);
        // The nodes that gave samples may be asked again after their interval, as the clock on the wall says
        run.until(7 * 3600).await;
        Sorted::of(run.end().await.1)
    });
    assert!(next.hashes().is_disjoint(&kept));
    let again: BTreeSet<_> = next.again.iter().map(|(hash, _)| *hash).collect();
    assert!(
        again.len() * 2 > kept.len(),
        "{} of {}",
        again.len(),
        kept.len()
    );
    // Those that this run stored as well
    let known = kept.union(&next.hashes()).copied().collect();
    assert!(again.is_subset(&known));
}

/// The counts that go over the pipe are those of what was sent, but for the last few.
#[test]
fn the_keeper_hears_how_much_was_asked() {
    let dht = Dht::new(easy(3));
    let (sent, all) = simulate(async {
        let sim = sim(&dht, 3);
        let run = simple(&sim, &dht, 3);
        run.until(150).await;
        let all = Sorted::of(run.end().await.1);
        (sim.take_sent(), all)
    });
    let count = |what: fn(&What) -> bool| sent.iter().filter(|s| what(&s.what)).count() as u64;
    assert_eq!(
        all.counts[&(Counter::QueriesSent as u8)],
        count(|w| matches!(w, What::Datagram(_)))
    );
    assert_eq!(
        all.counts[&(Counter::PeersTried as u8)],
        count(|w| matches!(w, What::Connect(_)))
    );
    let answers = all.counts[&(Counter::AnswersHeard as u8)];
    assert!(answers > 100 && answers < all.counts[&(Counter::QueriesSent as u8)]);
}

/// An hour among every kind of node and peer there is, a gang of 250 nodes in one network included. Gives for each of so many
/// five minutes the looks, the questions sent, the connections begun and the records that came.
struct Part5 {
    look: Look,
    asked: usize,
    records: usize,
    refused: usize,
    /// Hashes that nodes were asked about, and those of them that exist.
    looked: [usize; 2],
}

fn hour(c: Config, seed: u64, budget: Budget, plain: bool, fives: u64) -> Vec<Part5> {
    let dht = Dht::new(c);
    simulate(async {
        let sim = Sim::new(
            seed,
            Link {
                lost_per_mille: 20,
                ..Link::default()
            },
            dht.clone(),
        );
        let mut start = first(&dht);
        start.settings.budget = budget;
        let mut run = Run::with(&sim, Through::new(&sim), start, seed, QUEUE, |host| {
            host.plain = plain;
        });
        let mut parts = Vec::new();
        for n in 1..=fives {
            let (mut asked, mut records, mut refused, mut real) = (0, 0, 0, 0);
            let mut looked = BTreeSet::new();
            for minute in 1..=5 {
                run.until((n - 1) * 300 + minute * 60).await;
                // Taken out, or the hour would be held in memory
                let sent = sim.take_sent();
                asked += sent
                    .iter()
                    .filter(|s| matches!(s.what, What::Datagram(_)))
                    .count();
                dht.take_dials();
                for asked in dht.take_asked() {
                    if let Question::GetPeers(hash) = asked.what
                        && looked.insert(hash)
                    {
                        real += usize::from(!dht.swarm(&hash).is_empty());
                    }
                }
                for (_, message) in std::mem::take(&mut *run.heard.lock().unwrap()) {
                    records += usize::from(matches!(message, ToKeeper::Record(..)));
                    refused += usize::from(matches!(message, ToKeeper::Refused(_)));
                }
            }
            let look = run.looks.lock().unwrap().last().unwrap().clone();
            parts.push(Part5 {
                look,
                asked,
                records,
                refused,
                looked: [looked.len(), real],
            });
        }
        let _ = run.stop.send(true);
        let before = sim.now();
        (&mut run.crawl).await.unwrap();
        assert!(sim.now() - before <= 3 * SEC);
        parts
    })
}

/// SPEC 8.2, the limits of each stage.
fn within_the_limits(parts: &[Part5]) {
    for part in parts {
        let [waiting, looking, ranked] = part.look.waiting;
        let within = waiting <= 50_000 && looking <= 4096 + 256 && ranked <= 5000;
        assert!(within, "{:?}", part.look);
    }
}

/// With small budgets, so that it does not take long here. The whole is below.
#[test]
fn an_hour_among_every_bad_kind_neither_stops_nor_grows() {
    let c = Config {
        sybil_nets: 1,
        huge: 3,
        interval: 600 * SEC,
        // A dict that is refused among them
        own: vec![dict("quokkel")],
        ..Config::default()
    };
    let budget = Budget {
        queries: 10,
        connections: 8,
        ..Default::default()
    };
    let parts = hour(c, 21, budget, false, 12);
    within_the_limits(&parts);
    assert_eq!(parts.len(), 12);
    for part in &parts {
        assert!(part.asked > 1000, "{} {:?}", part.asked, part.look);
    }
    let records: usize = parts.iter().map(|p| p.records).sum();
    assert!(records > 200, "{records}");
}

/// The simulator checks each of up to 200 questions a second, so this takes minutes in a release build. Memory is read from outside.
#[test]
#[ignore = "takes minutes; its numbers are in SPEC 8.5 and in #24"]
fn hour_measured() {
    let fives = std::env::var("FIVES").map_or(12, |n| n.parse().unwrap());
    let seeds = std::env::var("SEEDS").unwrap_or("1".to_owned());
    for seed in seeds.split(' ').map(|s| s.parse().unwrap()) {
        let worlds = [(600, true), (600, false), (21_600, true)];
        let most = std::env::var("WORLDS").map_or(3, |n| n.parse().unwrap());
        for (interval, plain) in worlds.into_iter().take(most) {
            let c = Config {
                seed,
                nodes: 4000,
                sybil_nets: 2,
                torrents: 40_000,
                huge: 40,
                peers: 100_000,
                both: 2000,
                interval: interval * SEC,
                ..Config::default()
            };
            let parts = hour(c, seed, Default::default(), plain, fives);
            within_the_limits(&parts);
            println!("seed {seed}, samples change every {interval} s, plain {plain}");
            println!(
                "| min | questions/s | records | questions a record | dials/s | dicts | waiting | to look up | to fetch | failed | given up | looked up | of them real |"
            );
            let mut last = Tally::default();
            let (mut all, mut got) = (0, 0);
            for (n, p) in parts.iter().enumerate() {
                let crew = p.look.crew;
                let [a, b, c] = p.look.waiting;
                println!(
                    "| {} | {} | {} | {:.1} | {} | {} | {a} | {b} | {c} | {} | {} | {} | {} |",
                    5 * n + 5,
                    p.asked / 300,
                    p.records,
                    p.asked as f64 / (p.records + p.refused / 2).max(1) as f64,
                    (crew.dials - last.dials) / 300,
                    crew.dicts - last.dicts,
                    crew.failed - last.failed,
                    crew.given_up - last.given_up,
                    p.looked[0],
                    p.looked[1],
                );
                last = crew;
                all += p.asked;
                got += p.records;
            }
            println!(
                "all: {all} questions, {got} records, {:.1} each",
                all as f64 / got.max(1) as f64
            );
        }
    }
}
