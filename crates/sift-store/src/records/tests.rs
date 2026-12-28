use super::*;
use redb::{ReadTransaction, ReadableDatabase, ReadableTableMetadata, TableHandle};
use sift_core::{
    code::Beside,
    identity::Identity,
    record::{Attributes, File, V2Hash},
    testkit,
};
use std::sync::{Arc, Mutex};

/// 2027, in seconds.
pub(crate) const NOW: u64 = 1_800_000_000;

pub(crate) struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let n = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let n = (n ^ n >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        n ^ n >> 31
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() >> 11) as usize % n
    }
}

/// A disk in memory. It knows what was synced, so its power can go at any moment, and it can fail.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ram(Arc<Mutex<State>>);

#[derive(Debug, Default)]
struct State {
    /// As a program sees it.
    now: Vec<u8>,
    /// What was synced, and what came after that.
    safe: Vec<u8>,
    since: Vec<Step>,
    steps: usize,
    /// From this step on everything fails, until this one.
    broken: std::ops::Range<usize>,
    /// It does and then says that it did not.
    lies: bool,
    /// Bytes there are.
    room: Option<u64>,
}

#[derive(Debug)]
enum Step {
    Len(u64),
    Write(u64, Vec<u8>),
}

fn apply(to: &mut Vec<u8>, step: &Step, part: usize) {
    match step {
        Step::Len(len) => to.resize(*len as usize, 0),
        Step::Write(at, bytes) => {
            let (at, bytes) = (*at as usize, &bytes[..part.min(bytes.len())]);
            if to.len() < at + bytes.len() {
                to.resize(at + bytes.len(), 0);
            }
            to[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }
}

type Out<T> = Result<T, BackendError>;

fn fails<T>(kind: io::ErrorKind) -> Out<T> {
    Err(BackendError::Io(kind.into()))
}

impl Ram {
    pub fn of(bytes: Vec<u8>) -> Self {
        let ram = Self::default();
        ram.with(|s| (s.now, s.safe) = (bytes.clone(), bytes));
        ram
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.with(|s| s.now.clone())
    }

    /// How many steps have reached it.
    pub fn steps(&self) -> usize {
        self.with(|s| s.steps)
    }

    /// Everything fails in these steps.
    pub fn breaks(&self, at: std::ops::Range<usize>) {
        self.with(|s| s.broken = at);
    }

    pub fn disk(&self) -> Box<dyn Backend> {
        Box::new(self.clone())
    }

    pub fn opener(&self) -> Opener {
        let ram = self.clone();
        Box::new(move || Ok(ram.disk()))
    }

    /// One way in which the disk can look after a power cut: of what was not synced any part can be there, in any order,
    /// and one of the writes only in part.
    pub fn after_a_cut(&self, rng: &mut Rng) -> Vec<u8> {
        self.with(|s| {
            let mut out = s.safe.clone();
            let share = rng.below(5);
            for step in &s.since {
                if rng.below(4) < share {
                    let whole = rng.below(8) > 0;
                    let part = if whole {
                        usize::MAX
                    } else {
                        512 * rng.below(8)
                    };
                    apply(&mut out, step, part);
                }
            }
            out
        })
    }

    fn step(&self, step: Step) -> Out<()> {
        self.with(|s| {
            let broken = s.broken.contains(&s.steps);
            s.steps += 1;
            if broken && !s.lies {
                return fails(io::ErrorKind::Other);
            }
            let end = match &step {
                Step::Len(len) => *len,
                Step::Write(at, bytes) => at + bytes.len() as u64,
            };
            if s.room
                .is_some_and(|room| end > room && end > s.now.len() as u64)
            {
                return fails(io::ErrorKind::StorageFull);
            }
            apply(&mut s.now, &step, usize::MAX);
            s.since.push(step);
            if broken {
                fails(io::ErrorKind::Other)
            } else {
                Ok(())
            }
        })
    }
}

impl Backend for Ram {
    fn len(&self) -> Out<u64> {
        Ok(self.with(|s| s.now.len() as u64))
    }

    fn read(&self, at: u64, out: &mut [u8]) -> Out<()> {
        self.with(|s| {
            let at = at as usize;
            match s.now.get(at..at + out.len()) {
                Some(bytes) => out.copy_from_slice(bytes),
                None => return fails(io::ErrorKind::UnexpectedEof),
            }
            Ok(())
        })
    }

    fn set_len(&self, len: u64) -> Out<()> {
        self.step(Step::Len(len))
    }

    fn sync_data(&self) -> Out<()> {
        self.with(|s| {
            let broken = s.broken.contains(&s.steps);
            s.steps += 1;
            if broken && !s.lies {
                return fails(io::ErrorKind::Other);
            }
            s.safe = s.now.clone();
            s.since.clear();
            if broken {
                fails(io::ErrorKind::Other)
            } else {
                Ok(())
            }
        })
    }

    fn write(&self, at: u64, bytes: &[u8]) -> Out<()> {
        self.step(Step::Write(at, bytes.to_vec()))
    }
}

pub(crate) fn empty() -> Ram {
    let ram = Ram::default();
    make(ram.disk(), 77).unwrap();
    ram
}

pub(crate) fn open_at(ram: &Ram) -> Store {
    Store::open(ram.opener()).unwrap()
}

pub(crate) const ONCE: Sighting = Sighting {
    times: 1,
    nodes: 1,
    peers: None,
};

const WORDS: [&str; 10] = [
    "Quill",
    "Glass",
    "Harbor",
    "Lantern",
    "Marble",
    "Orbit",
    "Velvet",
    "夜",
    "Город",
    "Thistle",
];
const PIECE: u64 = 16_384;

pub(crate) fn file(path: String, length: u64) -> File {
    File {
        path,
        length,
        attributes: Attributes::default(),
        oddities: Default::default(),
        beside: Beside::Same,
    }
}

/// An invented torrent, another for each `n`: of each kind, with one file or some, and with identities that few others
/// share.
pub(crate) fn torrent(n: u64) -> Record {
    let mut rng = Rng(n);
    let mut word = || WORDS[rng.below(WORDS.len())];
    let name = format!("{} {} {}", word(), word(), word());
    let mut hash = [0; 32];
    hash.chunks_mut(8)
        .for_each(|part| part.copy_from_slice(&rng.next().to_le_bytes()));
    let (v1, v2) = (InfoHash(hash[12..].try_into().unwrap()), V2Hash(hash));
    if rng.below(4) == 0 {
        let mut r = testkit::record(&format!("{name}.mkv"), 1 + rng.next() as u32 / 2);
        r.hashes = Hashes::V1(v1);
        return r;
    }
    let count = 1 + rng.below(12);
    let files = (0..count)
        .map(|m| {
            let word = WORDS[rng.below(WORDS.len())];
            let ending = ["exe", "mkv", "txt"][rng.below(3)];
            // Whole pieces, so that each file begins with one
            file(
                format!("{word} {m}/{word}.{ending}"),
                PIECE * (2 + rng.below(100) as u64),
            )
        })
        .collect();
    let mut r = testkit::torrent(&name, files);
    r.hashes = match rng.below(3) {
        0 => Hashes::V1(v1),
        1 => Hashes::V2(v2),
        _ => Hashes::Hybrid(v1, v2),
    };
    r.piece_length = PIECE;
    r.piece_count = r.derived.total / PIECE;
    r.dict_size = 100_000;
    for (m, f) in (0..).zip(&r.files) {
        if !f.path.ends_with("exe") {
            continue;
        }
        let same = [rng.below(50) as u8; 16];
        if !matches!(r.hashes, Hashes::V2(_)) {
            r.identities.push(Identity {
                file: m,
                id: Print::V1(same),
            });
        }
        if !matches!(r.hashes, Hashes::V1(_)) {
            r.identities.push(Identity {
                file: m,
                id: Print::V2(same),
            });
        }
    }
    r
}

/// What a store should hold, kept without one.
#[derive(Clone, Default, PartialEq)]
pub(super) struct Model {
    pub there: BTreeMap<u64, (Record, Seen)>,
    pub next: u64,
}

impl fmt::Debug for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} torrents, next {}", self.there.len(), self.next)
    }
}

impl Model {
    fn find(&self, hash: InfoHash) -> Option<u64> {
        let has = |r: &Record| r.hashes.key() == hash || r.hashes.other() == Some(hash);
        self.there
            .iter()
            .find(|(_, (r, _))| has(r))
            .map(|(id, _)| *id)
    }

    pub fn add(&mut self, r: &Record, s: Sighting, at: u64) {
        match self.find(r.hashes.key()) {
            Some(_) => self.sight(r.hashes.key(), s, at),
            None => {
                let seen = Seen {
                    first: at,
                    last: at,
                    times: s.times.into(),
                    nodes: s.nodes.into(),
                    peers: s.peers.map(|count| Peers { count, at }),
                };
                self.there.insert(self.next, (r.clone(), seen));
                self.next += 1;
            }
        }
    }

    pub fn sight(&mut self, hash: InfoHash, s: Sighting, at: u64) {
        if let Some(id) = self.find(hash) {
            let seen = &mut self.there.get_mut(&id).unwrap().1;
            (seen.first, seen.last) = (seen.first.min(at), at);
            seen.times += u32::from(s.times);
            seen.nodes = seen.nodes.max(s.nodes.into());
            seen.peers = s.peers.map(|count| Peers { count, at }).or(seen.peers);
        }
    }

    pub fn delete(&mut self, hash: InfoHash) {
        if let Some(id) = self.find(hash) {
            self.there.remove(&id);
        }
    }
}

/// Everything the store holds, with each table held against the records.
pub(super) fn all(shelf: &Shelf) -> Result<Model, Fault> {
    let snapshot = shelf.snapshot()?;
    let mut there = BTreeMap::new();
    let (mut hashes, mut titles, mut marks) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
    let mut crowd = BTreeSet::new();
    for id in snapshot.ids(Id(0), usize::MAX)? {
        let record = snapshot.record(id)?.ok_or(Fault::Damaged)?;
        let seen = snapshot.seen(id)?.ok_or(Fault::Damaged)?;
        hashes.insert(record.hashes.key().0, id.0);
        record.hashes.other().map(|h| hashes.insert(h.0, id.0));
        let title = record.derived.guesses.title_key();
        titles.extend(title.map(|t| with_id::<16, 24>(&t, id.0)));
        marks.extend(
            prints(&record)
                .iter()
                .map(|(p, main)| (with_id::<17, 25>(p, id.0), *main)),
        );
        let rows = sift_core::crowd::rows(&record).into_iter();
        crowd.extend(rows.map(|row| with_id::<26, 34>(&row, id.0)));
        there.insert(id.0, (record, seen));
    }
    let tables = snapshot.tables()?;
    // A row too many or too few in any table is damage that no single look-up shows
    if tables != (hashes, titles, marks, crowd, there.len() as u64) {
        return Err(Fault::Damaged);
    }
    snapshot.read(tally::fits)?;
    let next = snapshot.mark()?.next;
    Ok(Model { there, next })
}

type Tables = (
    BTreeMap<[u8; 20], u64>,
    BTreeSet<[u8; 24]>,
    BTreeMap<[u8; 25], bool>,
    BTreeSet<Key>,
    u64,
);

impl Snapshot {
    fn tables(&self) -> Result<Tables, Fault> {
        self.read(Self::tables_of)
    }

    fn tables_of(tx: &ReadTransaction) -> Result<Tables, Fault> {
        let (mut hashes, mut titles, mut marks, mut crowd, _) = Tables::default();
        for row in tx.open_table(HASHES)?.iter()? {
            let (hash, id) = row?;
            hashes.insert(*hash.value(), id.value());
        }
        for row in tx.open_table(TITLES)?.iter()? {
            titles.insert(*row?.0.value());
        }
        for row in tx.open_table(PRINTS)?.iter()? {
            let (key, main) = row?;
            marks.insert(*key.value(), main.value());
        }
        for row in tx.open_table(CROWD)?.iter()? {
            crowd.insert(*row?.0.value());
        }
        let (lists, seen) = (tx.open_table(LISTS)?.len()?, tx.open_table(SEEN)?.len()?);
        if lists != seen {
            return Err(Fault::Damaged);
        }
        Ok((hashes, titles, marks, crowd, lists))
    }
}

/// Work of every kind, a batch for each commit, and what must be there after each.
fn work(seed: u64, commits: usize) -> Vec<(Vec<Change>, Model)> {
    let mut rng = Rng(seed);
    let mut model = Model::default();
    let mut out = vec![(Vec::new(), model.clone())];
    for n in 0..commits {
        let mut changes = Vec::new();
        for _ in 0..1 + rng.below(6) {
            // Each time is its own, so that a sighting that is lost or comes twice shows
            let at = NOW + rng.next() % 1_000_000;
            let s = Sighting {
                times: 1 + rng.below(9) as u16,
                nodes: rng.below(9) as u16,
                peers: (rng.below(2) == 0).then(|| rng.below(300) as u16),
            };
            let one = torrent(rng.below(40) as u64);
            match rng.below(6) {
                0..=2 => {
                    model.add(&one, s, at);
                    changes.push(adding(&one, s, at));
                }
                3 | 4 => {
                    let hash = one.hashes.other().unwrap_or(one.hashes.key());
                    model.sight(hash, s, at);
                    changes.push(Change::Sight(hash, s, at));
                }
                _ => {
                    model.delete(one.hashes.key());
                    changes.push(Change::Delete(one.hashes.key()));
                }
            }
        }
        if n % 7 == 6 {
            changes.push(Change::Indexed(Mark {
                store: 77,
                next: model.next,
                change: 5,
            }));
        }
        out.push((changes, model.clone()));
    }
    out
}

fn adding(r: &Record, sighting: Sighting, at: u64) -> Change {
    let ram = empty();
    let mut store = open_at(&ram);
    store.add(r, sighting, at).unwrap();
    store.waiting.pop().unwrap()
}

impl Clone for Change {
    fn clone(&self) -> Self {
        match self {
            Change::Add(new) => {
                let New {
                    hashes,
                    head,
                    list,
                    title,
                    prints,
                    crowd,
                    sighting,
                    at,
                } = &**new;
                Change::Add(Box::new(New {
                    hashes: *hashes,
                    head: head.clone(),
                    list: list.clone(),
                    title: *title,
                    prints: prints.clone(),
                    crowd: crowd.clone(),
                    sighting: *sighting,
                    at: *at,
                }))
            }
            Change::Sight(h, s, at) => Change::Sight(*h, *s, *at),
            Change::Delete(h) => Change::Delete(*h),
            Change::Drop(id) => Change::Drop(*id),
            Change::LeftIsTold => Change::LeftIsTold,
            Change::Indexed(m) => Change::Indexed(*m),
        }
    }
}

#[test]
fn records_come_back_as_they_were() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut model = Model::default();
    let mut rng = Rng(5);
    for n in 0..400 {
        let r = torrent(n);
        let s = Sighting {
            times: 2,
            nodes: 1,
            peers: Some(rng.below(9) as u16),
        };
        store.add(&r, s, NOW + n).unwrap();
        model.add(&r, s, NOW + n);
        if rng.below(30) == 0 {
            store.commit().unwrap();
            assert!(!store.waits());
        }
    }
    store.commit().unwrap();
    assert_eq!(all(&store.shelf()).unwrap(), model);
    let kinds: BTreeSet<_> = model
        .there
        .values()
        .map(|(r, _)| match r.hashes {
            Hashes::V1(_) => 1,
            Hashes::V2(_) => 2,
            Hashes::Hybrid(..) => 3,
        })
        .collect();
    assert_eq!(kinds.len(), 3);
    // Found under each hash, and nothing under another
    let snapshot = store.shelf().snapshot().unwrap();
    for (id, (r, _)) in &model.there {
        for hash in [Some(r.hashes.key()), r.hashes.other()]
            .into_iter()
            .flatten()
        {
            assert_eq!(snapshot.id(&hash).unwrap(), Some(Id(*id)));
        }
    }
    assert_eq!(snapshot.id(&InfoHash([0; 20])).unwrap(), None);
    assert_eq!(snapshot.record(Id(400)).unwrap(), None);
    assert_eq!(snapshot.seen(Id(400)).unwrap(), None);
    assert_eq!(snapshot.count().unwrap(), 400);
    assert_eq!(snapshot.ids(Id(10), 3).unwrap(), [10, 11, 12].map(Id));
    drop(snapshot);
    drop(store);
    assert_eq!(all(&open_at(&ram).shelf()).unwrap(), model);
}

/// A torrent with as many files and as much text as the limits let through.
#[test]
fn the_longest_list_there_is() {
    let files = (0..90_000).map(|n| file(format!("{n:0>160}"), n)).collect();
    let mut r = testkit::torrent("Quill", files);
    r.dict_size = 16 << 20;
    let mut store = open_at(&empty());
    store.add(&r, ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert!(store.shelf().snapshot().unwrap().record(Id(0)).unwrap() == Some(r));
}

/// Cut off after each step that reaches the disk, by a kill and by a power cut: what was committed is there to the last
/// sighting, and of what was not there is all or nothing.
#[test]
fn a_cut_at_any_point_loses_at_most_the_last_commit() {
    let work = work(3, 24);
    let steps = {
        let ram = empty();
        let mut store = open_at(&ram);
        for (changes, model) in &work[1..] {
            store.waiting = changes.clone();
            store.commit().unwrap();
            assert_eq!(all(&store.shelf()).unwrap(), *model);
        }
        drop(store);
        ram.with(|s| s.steps)
    };
    assert!(steps > 200, "{steps}");
    let mut rng = Rng(9);
    let (mut last, mut next) = (0, 0);
    for cut in empty().with(|s| s.steps)..steps {
        let ram = empty();
        ram.with(|s| s.broken = cut..usize::MAX);
        let mut told = 0;
        if let Ok(mut store) = Store::open(ram.opener()) {
            for (changes, _) in &work[1..] {
                store.waiting = changes.clone();
                if store.commit().is_err() {
                    break;
                }
                told += 1;
            }
        }
        let mut images = vec![ram.bytes()];
        images.extend((0..3).map(|_| ram.after_a_cut(&mut rng)));
        for (n, image) in images.into_iter().enumerate() {
            let ram = Ram::of(image);
            let mut store = open_at(&ram);
            let found = all(&store.shelf()).unwrap();
            let one_more = work.get(told + 1).is_some_and(|(_, m)| found == *m);
            assert!(
                found == work[told].1 || one_more,
                "step {cut}, image {n}, {told} commits"
            );
            last += u32::from(found == work[told].1);
            next += u32::from(one_more);
            // And it goes on from there
            let mut model = found;
            let more = torrent(1_000);
            store.add(&more, ONCE, NOW).unwrap();
            store.commit().unwrap();
            model.add(&more, ONCE, NOW);
            assert_eq!(all(&store.shelf()).unwrap(), model);
        }
    }
    // Both kinds of end came up
    assert!(last > 100 && next > 10, "{last} {next}");
}

/// The check above would see a sighting that is missing, one that counts twice, a row that is left behind and one that is
/// gone.
#[test]
fn a_planted_loss_is_found() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut model = Model::default();
    for n in 0..9 {
        store.add(&torrent(n), ONCE, NOW).unwrap();
        model.add(&torrent(n), ONCE, NOW);
    }
    let hash = torrent(3).hashes.key();
    store.sight(hash, ONCE, NOW + 5).unwrap();
    store.commit().unwrap();
    assert!(all(&store.shelf()).unwrap() != model);
    model.sight(hash, ONCE, NOW + 5);
    assert!(all(&store.shelf()).unwrap() == model);
    store.sight(hash, ONCE, NOW + 5).unwrap();
    store.commit().unwrap();
    assert!(all(&store.shelf()).unwrap() != model);
    drop(store);

    let plant = |f: &dyn Fn(&WriteTransaction)| {
        let ram = Ram::of(ram.bytes());
        let db = open(ram.disk()).unwrap();
        let tx = db.begin_write().unwrap();
        f(&tx);
        tx.commit().unwrap();
        drop(db);
        all(&open_at(&ram).shelf())
    };
    assert!(plant(&|_| {}).is_ok());
    let gone = Err(Fault::Damaged);
    let one = |tx: &WriteTransaction| {
        tx.open_table(HASHES).unwrap().pop_first().unwrap();
    };
    assert_eq!(plant(&one), gone);
    let one = |tx: &WriteTransaction| {
        tx.open_table(TITLES).unwrap().insert(&[1; 24], ()).unwrap();
    };
    assert_eq!(plant(&one), gone);
    let one = |tx: &WriteTransaction| {
        tx.open_table(PRINTS).unwrap().pop_last().unwrap();
    };
    assert_eq!(plant(&one), gone);
    let one = |tx: &WriteTransaction| {
        tx.open_table(CROWD).unwrap().pop_last().unwrap();
    };
    assert_eq!(plant(&one), gone);
    let one = |tx: &WriteTransaction| {
        tx.open_table(LISTS).unwrap().pop_last().unwrap();
    };
    assert_eq!(plant(&one), gone);
    // A row under the id of another
    let one = |tx: &WriteTransaction| {
        let mut table = tx.open_table(SEEN).unwrap();
        let row = table.get(1).unwrap().unwrap().value().to_vec();
        table.insert(2, &row[..]).unwrap();
    };
    assert_eq!(plant(&one), gone);
}

/// Trouble with the disk at each step, for one step or some, also of the kind that did the work before it failed. All that
/// waits is there in the end, and once.
#[test]
fn after_an_error_nothing_is_lost_and_nothing_done_twice() {
    let work = work(11, 12);
    let end = &work.last().unwrap().1;
    let mut failures = 0;
    let first = empty().with(|s| s.steps);
    let whole = {
        let mut store = open_at(&empty());
        work[1..].iter().fold(Done::default(), |sum, (changes, _)| {
            store.waiting.extend(changes.iter().cloned());
            sum.and(store.commit().unwrap())
        })
    };
    assert!(whole.added > 0 && whole.sighted > 0 && whole.deleted > 0);
    for lies in [false, true] {
        for at in first..first + 170 {
            let ram = empty();
            let mut store = open_at(&ram);
            ram.with(|s| (s.broken, s.lies) = (at..at + 1 + at % 5, lies));
            let mut told = Done::default();
            for (changes, model) in &work[1..] {
                // More comes while the last batch still waits
                store.waiting.extend(changes.iter().cloned());
                match store.commit() {
                    Ok(done) => {
                        told = told.and(done);
                        assert_eq!(all(&store.shelf()).unwrap(), *model);
                    }
                    Err(fault) => {
                        failures += 1;
                        assert_eq!(fault, Fault::Io(io::ErrorKind::Other));
                        assert!(fault.may_pass() && store.waits());
                        // Nobody reads from a file that may not be what it seems
                        assert!(matches!(store.shelf().snapshot(), Err(Fault::Io(_))));
                    }
                }
            }
            loop {
                match store.commit() {
                    Ok(done) => break told = told.and(done),
                    Err(_) => failures += 1,
                }
            }
            assert_eq!(all(&store.shelf()).unwrap(), *end, "step {at}, {lies}");
            assert_eq!(told, whole, "each told once: step {at}, {lies}");
            drop(store);
            assert_eq!(all(&open_at(&ram).shelf()).unwrap(), *end);
        }
    }
    assert!(failures > 300, "{failures}");
}

#[test]
fn a_full_disk_stops_a_commit_and_harms_nothing() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut model = Model::default();
    let mut add = |store: &mut Store, n| {
        store.add(&torrent(n), ONCE, NOW).unwrap();
        model.add(&torrent(n), ONCE, NOW);
        model.clone()
    };
    let before = (0..50).map(|n| add(&mut store, n)).last().unwrap();
    store.commit().unwrap();
    ram.with(|s| s.room = Some(s.now.len() as u64 + 10_000));
    let after = (50..2_000).map(|n| add(&mut store, n)).last().unwrap();
    for _ in 0..3 {
        assert_eq!(store.commit(), Err(Fault::Io(io::ErrorKind::StorageFull)));
    }
    // Whoever starts now finds the last good commit
    assert_eq!(
        all(&open_at(&Ram::of(ram.bytes())).shelf()).unwrap(),
        before
    );
    ram.with(|s| s.room = None);
    assert_eq!(store.commit().unwrap().added, 1_950);
    assert_eq!(all(&store.shelf()).unwrap(), after);
}

#[test]
fn only_so_much_may_wait() {
    let ram = empty();
    let mut store = open_at(&ram);
    let files: Vec<_> = (0..20_000)
        .map(|n| file(format!("{:x}", Rng(n).next()), n))
        .collect();
    let mut long = testkit::torrent("Quill", files);
    long.dict_size = 16 << 20;
    let mut n = 0;
    let refused = loop {
        long.hashes = Hashes::V1(InfoHash([n; 20]));
        if let Err(not) = store.add(&long, ONCE, NOW) {
            break not;
        }
        n += 1;
    };
    assert_eq!(refused, Not::Full);
    assert!(n > 10 && store.bytes < MAX_WAITING + (1 << 20));
    assert_eq!(store.sight(long.hashes.key(), ONCE, NOW), Err(Not::Full));
    // What has to go is always taken
    store.delete(InfoHash([0; 20]));
    let done = store.commit().unwrap();
    assert_eq!((done.added, done.deleted), (n.into(), 1));
    assert_eq!(store.bytes, 0);
    store.add(&long, ONCE, NOW).unwrap();
    // Sightings alone reach the limit too
    let one = Change::Sight(InfoHash([0; 20]), ONCE, 0).bytes();
    assert_eq!(MAX_WAITING / one, 65_536);
}

#[test]
fn a_record_that_could_not_be_read_back_is_not_taken() {
    let mut store = open_at(&empty());
    let mut r = torrent(0);
    r.files[0].path = "a\nb".to_owned();
    r.single = false;
    assert_eq!(store.add(&r, ONCE, NOW), Err(Not::Sound));
    // Written well enough, and refused by whoever reads it
    r = torrent(0);
    r.piece_count += 1;
    assert!(r.to_store().is_some());
    assert_eq!(store.add(&r, ONCE, NOW), Err(Not::Sound));
    assert!(!store.waits());
    assert_eq!(store.commit(), Ok(Done::default()));
}

#[test]
fn times_and_numbers_of_sightings() {
    let mut store = open_at(&empty());
    let r = torrent(1);
    let hash = r.hashes.key();
    let most = Sighting {
        times: u16::MAX,
        nodes: 3,
        peers: Some(7),
    };
    store.add(&r, most, NOW).unwrap();
    // The same torrent again is a sighting, and a hash that nobody has is none
    store.add(&r, ONCE, NOW + 9).unwrap();
    store.sight(InfoHash([9; 20]), ONCE, NOW).unwrap();
    store.delete(InfoHash([9; 20]));
    let done = store.commit().unwrap();
    assert_eq!(
        done,
        Done {
            added: 1,
            sighted: 1,
            unknown: 1,
            missing: 1,
            ..Done::default()
        }
    );
    let seen = |store: &Store| {
        store
            .shelf()
            .snapshot()
            .unwrap()
            .seen(Id(0))
            .unwrap()
            .unwrap()
    };
    let want = Seen {
        first: NOW,
        last: NOW + 9,
        times: 65_536,
        nodes: 3,
        peers: Some(Peers { count: 7, at: NOW }),
    };
    assert_eq!(seen(&store), want);
    // A clock that was never set is not believed, one that went back is
    store
        .sight(
            hash,
            Sighting {
                peers: Some(8),
                ..ONCE
            },
            5,
        )
        .unwrap();
    store.commit().unwrap();
    assert_eq!(
        (seen(&store).last, seen(&store).peers.unwrap().at),
        (NOW + 9, NOW + 9)
    );
    store.sight(hash, ONCE, NOW - 5).unwrap();
    store.commit().unwrap();
    assert_eq!((seen(&store).first, seen(&store).last), (NOW - 5, NOW - 5));
    assert_eq!(Seen::new(ONCE, 0).first, CLOCK_IS_SET);
    // Numbers stop at their end
    let mut many = Seen {
        times: u32::MAX - 1,
        nodes: u32::MAX,
        ..want
    };
    many.add(most, NOW);
    assert_eq!((many.times, many.nodes), (u32::MAX, u32::MAX));
    // Nodes of another time can be the same ones. Of a torrent that is stored the crawler says none
    let mut seen = want;
    for (nodes, most) in [(0, 3), (2, 3), (16, 16), (0, 16)] {
        seen.add(Sighting { nodes, ..ONCE }, NOW);
        assert_eq!(seen.nodes, most);
    }
    assert_eq!(seen.times, 65_540);
}

#[test]
fn an_id_never_comes_back() {
    let ram = empty();
    let mut store = open_at(&ram);
    for n in 0..5 {
        store.add(&torrent(n), ONCE, NOW).unwrap();
    }
    store.commit().unwrap();
    // The last one, then all of them, over a restart and a new file
    store.delete(torrent(4).hashes.key());
    store.add(&torrent(4), ONCE, NOW).unwrap();
    store.commit().unwrap();
    let ids = |s: &Store| s.shelf().snapshot().unwrap().ids(Id(0), 99).unwrap();
    assert_eq!(ids(&store), [0, 1, 2, 3, 5].map(Id));
    (0..5).for_each(|n| store.delete(torrent(n).hashes.key()));
    store.commit().unwrap();
    drop(store);
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    for ram in [ram, new] {
        let mut store = open_at(&ram);
        assert_eq!(ids(&store), []);
        store.add(&torrent(7), ONCE, NOW).unwrap();
        store.commit().unwrap();
        assert_eq!(ids(&store), [Id(6)]);
    }
}

#[test]
fn whoever_reads_sees_one_state() {
    let mut store = open_at(&empty());
    store.add(&torrent(1), ONCE, NOW).unwrap();
    store.commit().unwrap();
    let before = store.shelf().snapshot().unwrap();
    store.delete(torrent(1).hashes.key());
    store.add(&torrent(2), ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert_eq!(before.count().unwrap(), 1);
    assert!(before.record(Id(0)).unwrap() == Some(torrent(1)));
    let after = store.shelf().snapshot().unwrap();
    assert!(after.record(Id(0)).unwrap().is_none());
    // Until the file is closed
    let shelf = store.shelf();
    store.close();
    assert!(after.record(Id(1)).is_err());
    assert!(shelf.snapshot().is_err());
}

/// Two dicts with one SHA-1 or one half of a SHA-256: only a crawler that lies has them.
#[test]
fn a_record_that_takes_the_hash_of_another() {
    let mut store = open_at(&empty());
    let with = |hashes| Record {
        hashes,
        identities: Vec::new(),
        ..hybrid(1, 1, 2)
    };
    let (one, two) = (InfoHash([1; 20]), V2Hash([2; 32]));
    store
        .add(&with(Hashes::Hybrid(one, two)), ONCE, NOW)
        .unwrap();
    for other in [
        Hashes::V1(one),
        Hashes::V2(two),
        Hashes::Hybrid(one, V2Hash([3; 32])),
        Hashes::Hybrid(InfoHash([3; 20]), two),
        Hashes::V1(two.short()),
    ] {
        store.add(&with(other), ONCE, NOW).unwrap();
    }
    let done = store.commit().unwrap();
    assert_eq!((done.added, done.sighted, done.clashes), (1, 0, 5));
    assert_eq!(all(&store.shelf()).unwrap().there.len(), 1);
    // Under its other hash it is found, seen and taken out
    store.sight(two.short(), ONCE, NOW).unwrap();
    store.delete(two.short());
    let done = store.commit().unwrap();
    assert_eq!((done.sighted, done.deleted), (1, 1));
    assert_eq!(all(&store.shelf()).unwrap().there.len(), 0);
}

/// A torrent of both kinds whose installer has these identities.
fn hybrid(n: u8, v1: u8, v2: u8) -> Record {
    let files = vec![
        file("Quill.exe".into(), 9 * PIECE),
        file(format!("{n}.txt"), PIECE),
    ];
    let mut r = testkit::torrent(&format!("Quill {n}"), files);
    r.hashes = Hashes::Hybrid(InfoHash([n; 20]), V2Hash([n; 32]));
    (r.piece_length, r.piece_count, r.dict_size) = (PIECE, 10, 1_000);
    r.identities = [Print::V1([v1; 16]), Print::V2([v2; 16])]
        .map(|id| Identity { file: 0, id })
        .to_vec();
    r
}

fn of_one_kind(r: Record, kind: u8) -> Record {
    let hashes = match r.hashes {
        Hashes::Hybrid(v1, _) if kind == 1 => Hashes::V1(v1),
        Hashes::Hybrid(_, v2) => Hashes::V2(v2),
        other => other,
    };
    let identities = r.identities.iter().copied();
    let identities = identities.filter(|i| i.id.kind() == kind).collect();
    Record {
        hashes,
        identities,
        ..r
    }
}

#[test]
fn a_family_is_what_claims_the_same_main_file() {
    let mut store = open_at(&empty());
    let mut bundled = hybrid(9, 1, 1);
    // The same file beside a larger one
    bundled.files[1].length = 20 * PIECE;
    bundled.piece_count = 29;
    bundled.derived = testkit::torrent(&bundled.name, bundled.files.clone()).derived;
    let all = [
        hybrid(0, 1, 1),
        hybrid(1, 1, 1),
        of_one_kind(hybrid(2, 1, 1), 1),
        of_one_kind(hybrid(3, 1, 1), 2),
        // Has the root of the genuine file and the pieces of another
        hybrid(4, 7, 1),
        of_one_kind(hybrid(5, 7, 7), 1),
        bundled,
    ];
    for r in &all {
        store.add(r, ONCE, NOW).unwrap();
    }
    assert_eq!(store.commit().unwrap().added, 7);
    let snapshot = store.shelf().snapshot().unwrap();
    let family = |n| -> Vec<u64> {
        let ids = snapshot.same_main_file(Id(n), 99).unwrap();
        ids.into_iter().map(|id| id.0).collect()
    };
    assert_eq!(family(0), [1, 2, 3]);
    // One of a kind has what claims its own identity. The other kind is not joined through a hybrid
    assert_eq!(family(2), [0, 1]);
    assert_eq!(family(3), [0, 1, 4]);
    // The mixed one is of the family of the v1 torrent whose bytes it brings, and of no hybrid
    assert_eq!(family(4), [3, 5]);
    assert_eq!(family(5), [4]);
    assert!(family(99).is_empty());
    // Claims are counted whoever makes them, and say where it is the main file
    let claims = snapshot.claims(&Print::V2([1; 16]), 99).unwrap();
    let claims: Vec<_> = claims.iter().map(|c| (c.id.0, c.main)).collect();
    assert_eq!(
        claims,
        [(0, true), (1, true), (3, true), (4, true), (6, false)]
    );
    assert_eq!(snapshot.claims(&Print::V1([1; 16]), 2).unwrap().len(), 2);
    // The same bytes in another kind are another thing
    assert_eq!(snapshot.claims(&Print::Sha1([1; 20]), 99).unwrap(), []);
}

#[test]
fn torrents_of_one_title() {
    let mut store = open_at(&empty());
    for (n, name) in [
        "Glass.Harbor.2019.1080p.mkv",
        "glass harbor.mkv",
        "Glass Road.mkv",
    ]
    .iter()
    .enumerate()
    {
        let mut r = testkit::record(name, 5);
        r.hashes = Hashes::V1(InfoHash([n as u8; 20]));
        store.add(&r, ONCE, NOW).unwrap();
    }
    store.commit().unwrap();
    let snapshot = store.shelf().snapshot().unwrap();
    let r = snapshot.record(Id(0)).unwrap().unwrap();
    let key = r.derived.guesses.title_key().unwrap();
    assert_eq!(snapshot.titled(&key, 99).unwrap(), [Id(0), Id(1)]);
    assert_eq!(snapshot.titled(&key, 1).unwrap(), [Id(0)]);
    assert_eq!(snapshot.titled(&[0; 16], 9).unwrap(), []);
}

/// An index, imitated: what it has of each torrent, and the mark in each of its own commits.
#[derive(Default, Clone)]
struct Index {
    has: BTreeMap<u64, Seen>,
    mark: Option<Mark>,
}

impl Index {
    fn follow(&mut self, s: &Snapshot) -> Result<(), Fault> {
        let now = s.mark()?;
        let since = match self.mark {
            Some(mark) => mark,
            None => Mark {
                next: 0,
                change: 0,
                ..now
            },
        };
        let mut after = None;
        loop {
            let Some(ids) = s.changed(&since, after, 3)? else {
                *self = Self::default();
                return self.follow(s);
            };
            let Some(last) = ids.last() else { break };
            after = Some(*last);
            for id in ids {
                match s.seen(id)? {
                    Some(seen) => self.has.insert(id.0, seen),
                    None => self.has.remove(&id.0),
                };
            }
        }
        for id in s.ids(since.next(), usize::MAX)? {
            self.has.insert(id.0, s.seen(id)?.ok_or(Fault::Damaged)?);
        }
        self.mark = Some(now);
        Ok(())
    }
}

/// The seam for the index (#36): whatever state of it a kill leaves, it catches up from its mark.
#[test]
fn an_index_catches_up_from_its_mark() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut rng = Rng(2);
    let mut index = Index::default();
    let mut model = Model::default();
    let mut forgotten = 0;
    for (changes, after) in &work(21, 300)[1..] {
        store.waiting.extend(
            changes
                .iter()
                .filter(|c| !matches!(c, Change::Indexed(_)))
                .cloned(),
        );
        store.commit().unwrap();
        model.clone_from(after);
        if rng.below(3) > 0 {
            continue;
        }
        let before = index.clone();
        let snapshot = store.shelf().snapshot().unwrap();
        index.follow(&snapshot).unwrap();
        let want = model.there.iter().map(|(id, (_, seen))| (*id, *seen));
        assert!(index.has == want.collect());
        match rng.below(3) {
            // Killed before its own commit, or before the store heard of it
            0 => index = before,
            1 => {}
            _ => {
                let rows = |s: &Store| {
                    let s = s.shelf().snapshot().unwrap();
                    s.read(|tx| Ok(tx.open_table(CHANGED)?.len()?)).unwrap()
                };
                let had = rows(&store);
                store.indexed(Mark::read(&index.mark.unwrap().bytes()).unwrap());
                // A change that comes after the index looked stays noted
                let seen_again = torrent(rng.below(40) as u64).hashes.key();
                store.sight(seen_again, ONCE, NOW).unwrap();
                model.sight(seen_again, ONCE, NOW);
                store.commit().unwrap();
                forgotten += u32::from(rows(&store) < had);
                let mut index = index.clone();
                index.follow(&store.shelf().snapshot().unwrap()).unwrap();
                let want = model.there.iter().map(|(id, (_, seen))| (*id, *seen));
                assert!(index.has == want.collect());
                return_to(&mut store, &mut model, after);
            }
        }
    }
    assert!(forgotten > 10, "{forgotten}");
}

/// The sighting that was slipped in is no part of the work: from here on both go without comparing it.
fn return_to(store: &mut Store, model: &mut Model, after: &Model) {
    for (id, (r, seen)) in &after.there {
        if model.there[id].1 != *seen {
            store
                .shelf
                .with(
                    || Err(Fault::Damaged),
                    |db| {
                        let tx = begin(db)?;
                        tx.open_table(SEEN)?
                            .insert(id, &pack::seen(*id, seen)[..])?;
                        let change = tx.open_table(META)?.get(META_CHANGE)?.unwrap().value();
                        tx.open_table(CHANGED)?.insert(id, change)?;
                        let mut meta = tx.open_table(META)?;
                        meta.insert(META_CHANGE, change + 1)?;
                        let (store, next) = (number(&meta, META_STORE)?, number(&meta, META_NEXT)?);
                        meta.insert(META_CHECK, check(store, next, change + 1))?;
                        drop(meta);
                        Ok(tx.commit()?)
                    },
                )
                .unwrap();
            assert_eq!(r.hashes.key(), model.there[id].0.hashes.key());
        }
    }
    model.clone_from(after);
}

#[test]
fn an_index_of_another_store_or_a_later_state_is_not_believed() {
    let mut store = open_at(&empty());
    store.add(&torrent(1), ONCE, NOW).unwrap();
    store.sight(torrent(1).hashes.key(), ONCE, NOW).unwrap();
    store.commit().unwrap();
    let s = store.shelf().snapshot().unwrap();
    let mark = s.mark().unwrap();
    assert_eq!((mark.store, mark.next, mark.change), (77, 1, 1));
    let asked = |m: Mark| s.changed(&m, None, 9).unwrap();
    assert_eq!(asked(mark), Some(vec![]));
    assert_eq!(asked(Mark { change: 0, ..mark }), Some(vec![Id(0)]));
    assert_eq!(asked(Mark { store: 78, ..mark }), None);
    assert_eq!(asked(Mark { next: 2, ..mark }), None);
    assert_eq!(asked(Mark { change: 2, ..mark }), None);
    assert_eq!(Mark::read(&mark.bytes()), Some(mark));
    assert_eq!(Mark::read(&mark.bytes()[1..]), None);
    assert_eq!(Mark::read(&[0; 32]), None);
    // Nor does it make the store forget anything
    store.indexed(Mark {
        store: 78,
        change: 9,
        ..mark
    });
    store.commit().unwrap();
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(
        s.changed(&Mark { change: 0, ..mark }, None, 9).unwrap(),
        Some(vec![Id(0)])
    );
}

fn sample() -> (Vec<u8>, Model) {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut model = Model::default();
    for n in 0..60 {
        store.add(&torrent(n), ONCE, NOW).unwrap();
        model.add(&torrent(n), ONCE, NOW);
    }
    store.commit().unwrap();
    drop(store);
    (ram.bytes(), model)
}

/// Reads all of it. A panic of redb is damage.
fn outcome(bytes: Vec<u8>) -> Result<Model, Fault> {
    all(&Store::open(Ram::of(bytes).opener())?.shelf())
}

/// Changes the tables behind the store's back.
pub(super) fn change(ram: &Ram, work: impl FnOnce(&WriteTransaction)) {
    let db = open(ram.disk()).unwrap();
    let tx = db.begin_write().unwrap();
    work(&tx);
    tx.commit().unwrap();
    db.close().unwrap();
}

/// Flips a bit in the row of a torrent.
pub(super) fn spoil(ram: &Ram, table: TableDefinition<u64, &'static [u8]>, id: u64) {
    change(ram, |tx| {
        let mut table = tx.open_table(table).unwrap();
        let mut row = table.get(id).unwrap().unwrap().value().to_vec();
        row[3] ^= 1;
        table.insert(id, &row[..]).unwrap();
    });
}

/// The file with a bit, a byte or a sector changed, another place for each `n`.
fn damaged(bytes: &[u8], n: usize) -> Vec<u8> {
    let mut rng = Rng(n as u64);
    let mut bad = bytes.to_vec();
    let at = rng.below(bad.len());
    match n % 3 {
        0 => bad[at] ^= 1 << rng.below(8),
        1 => bad[at] = rng.next() as u8,
        // One that was never written
        _ => bad[at / 512 * 512..][..512].fill(0),
    }
    bad
}

const DAMAGES: usize = 1_500;
const FROM: &str = "SIFT_TEST_DAMAGE_FROM";

/// No record comes out of a damaged file that was not put in. It is refused, nothing of the damage mattered, or the process
/// ends: redb trusts a file that was closed well, and can run out of stack at one that was changed since. Its panics are
/// caught. So this runs in processes of its own, each up to the first damage that ends it.
#[test]
fn a_damaged_file_is_never_half_read() {
    let (mut fine, mut refused, mut ended, mut caught) = (0, 0, 0, 0);
    let mut from = 0;
    while from < DAMAGES {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "records::tests::reads_damaged_files",
                "--ignored",
                "--nocapture",
            ])
            .env(FROM, from.to_string())
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!out.contains("WRONG"), "{out}");
        let count = |word| out.matches(word).count();
        let (f, r) = (count("<fine>"), count("<refused>"));
        caught += count("<caught>");
        fine += f;
        refused += r;
        from += f + r;
        if from < DAMAGES {
            ended += 1;
            from += 1;
        }
    }
    println!(
        "{fine} without harm, {refused} refused, {caught} panics caught, {ended} ended by redb"
    );
    assert!(caught > 0);
    assert!(refused > 100 && fine > 100 && ended < DAMAGES / 50);
}

#[test]
#[ignore = "a child of the test above"]
fn reads_damaged_files() {
    let Ok(from) = std::env::var(FROM) else {
        return;
    };
    // As in Sift, where any other panic ends the process
    std::panic::set_hook(Box::new(|_| {
        if !sift_core::caught::excused() {
            std::process::exit(101);
        }
        println!("<caught>");
    }));
    let (bytes, model) = sample();
    for n in from.parse().unwrap()..DAMAGES {
        match outcome(damaged(&bytes, n)) {
            Ok(found) if found == model => println!("<fine>"),
            Err(Fault::Damaged) => println!("<refused>"),
            _ => println!("WRONG {n}"),
        }
    }
}

/// With the whole file checked first, nothing ends the process either.
#[test]
fn a_check_finds_all_damage_that_matters() {
    let (bytes, model) = sample();
    assert!(open_checked(Ram::of(bytes.clone()).disk()).is_ok());
    let mut refused = 0;
    for n in 0..DAMAGES {
        let ram = Ram::of(damaged(&bytes, n));
        match open_checked(ram.disk()).map(drop) {
            Ok(()) => assert_eq!(outcome(ram.bytes()), Ok(model.clone()), "{n}"),
            Err(fault) => {
                assert_eq!(fault, Fault::Damaged, "{n}");
                refused += 1;
            }
        }
    }
    assert!(refused > 100, "{refused}");
}

/// As damage could have it: these changes were forgotten.
pub(crate) fn forget(ram: &Ram, changes: u64) {
    let db = open(ram.disk()).unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(META)
        .unwrap()
        .insert(META_FORGOTTEN, changes)
        .unwrap();
    tx.commit().unwrap();
    db.close().unwrap();
}

#[test]
fn a_file_that_was_cut_off_or_is_something_else_is_refused() {
    let (bytes, _) = sample();
    for len in [
        0,
        1,
        100,
        4_096,
        bytes.len() / 2,
        bytes.len() - 4_096,
        bytes.len() - 1,
    ] {
        let found = outcome(bytes[..len].to_vec());
        assert_eq!(found, Err(Fault::Damaged), "{len}");
    }
    for other in [vec![0; 100_000], b"a text of the owner's".to_vec()] {
        assert_eq!(outcome(other), Err(Fault::Damaged));
    }
    // A file of redb that is no store of Sift
    let ram = Ram::default();
    Database::builder()
        .create_with_backend(Disk(ram.disk()))
        .unwrap()
        .close()
        .unwrap();
    assert_eq!(outcome(ram.bytes()), Err(Fault::Damaged));
}

#[test]
fn a_file_of_a_newer_sift_is_refused_and_left_as_it_is() {
    let (bytes, _) = sample();
    for (schema, fault) in [
        (SCHEMA + 1, Fault::Newer),
        (u64::MAX, Fault::Newer),
        (SCHEMA - 1, Fault::Older),
    ] {
        let ram = Ram::of(bytes.clone());
        let db = open(ram.disk()).unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .insert(META_SCHEMA, schema)
            .unwrap();
        tx.commit().unwrap();
        db.close().unwrap();
        assert_eq!(Store::open(ram.opener()).err(), Some(fault));
        if fault == Fault::Newer {
            assert_eq!(renew(ram.disk(), Ram::default().disk()), Err(fault));
        }
        let again = open(ram.disk()).unwrap();
        let tx = again.begin_read().unwrap();
        assert_eq!(
            number(&tx.open_table(META).unwrap(), META_SCHEMA),
            Ok(schema)
        );
    }
}

/// `used` stands in for what redb itself can only say after reading the whole file.
#[test]
fn the_bytes_in_use_are_counted_about_right() {
    let ram = empty();
    let mut store = open_at(&ram);
    let near = |store: &Store, ram: &Ram| {
        let said = store.shelf().snapshot().unwrap().used().unwrap() as f64;
        let copy = open(Ram::of(ram.bytes()).disk()).unwrap();
        let stats = copy.begin_write().unwrap().stats().unwrap();
        let real = (stats.allocated_pages() * stats.page_size() as u64) as f64;
        (said, real)
    };
    for n in 0..20_000 {
        let _ = store.add(&torrent(n), ONCE, NOW);
        if n % 1_000 == 999 {
            store.commit().unwrap();
        }
    }
    let (said, real) = near(&store, &ram);
    println!(
        "full: {said} said, {real} in use, {} long",
        ram.bytes().len()
    );
    // A fifth of what redb calls allocated are pages that the last commit gave up, and no row accounts for those
    assert!((0.7..1.35).contains(&(said / real)), "{said} {real}");
    for n in 0..20_000 {
        store.delete(torrent(n).hashes.key());
    }
    store.commit().unwrap();
    // To the byte, or it would drift
    assert_eq!(near(&store, &ram).0, 0.0);
}

#[test]
fn faults_say_little_and_debug_nothing() {
    let mut store = open_at(&empty());
    store.add(&torrent(1), ONCE, NOW).unwrap();
    store.commit().unwrap();
    let shelf = store.shelf();
    let snapshot = shelf.snapshot().unwrap();
    let said = format!("{store:?} {shelf:?} {snapshot:?}");
    assert_eq!(said, "Store Shelf Snapshot");
    for (fault, words) in [
        (Fault::Damaged, "damaged"),
        (Fault::Newer, "written by a newer Sift"),
        (Fault::Older, "written by an older Sift"),
        (Fault::InUse, "in use by another process"),
        (Fault::Io(io::ErrorKind::StorageFull), "no storage space"),
    ] {
        assert_eq!(fault.to_string(), words);
        assert_eq!(fault.may_pass(), matches!(fault, Fault::Io(_)));
    }
    let secret = || "Glass Harbor".to_owned();
    for (e, fault) in [
        (redb::Error::Corrupted(secret()), Fault::Damaged),
        (redb::Error::TableDoesNotExist(secret()), Fault::Damaged),
        (redb::Error::DatabaseAlreadyOpen, Fault::InUse),
        (redb::Error::PreviousIo, Fault::Io(io::ErrorKind::Other)),
        (
            redb::Error::Io(io::Error::other(secret())),
            Fault::Io(io::ErrorKind::Other),
        ),
        (
            redb::Error::Io(io::ErrorKind::UnexpectedEof.into()),
            Fault::Damaged,
        ),
    ] {
        assert_eq!(Fault::from(e), fault);
    }
}

/// A hash that leads to a torrent which does not have it would take the wrong one out.
#[test]
fn nothing_is_deleted_by_a_hash_that_is_not_its_own() {
    let ram = empty();
    let mut store = open_at(&ram);
    store.add(&torrent(1), ONCE, NOW).unwrap();
    store.commit().unwrap();
    drop(store);
    let stray = InfoHash([8; 20]);
    let db = open(ram.disk()).unwrap();
    let tx = db.begin_write().unwrap();
    tx.open_table(HASHES).unwrap().insert(&stray.0, 0).unwrap();
    tx.commit().unwrap();
    db.close().unwrap();
    let mut store = open_at(&ram);
    store.delete(stray);
    let missing = Done {
        missing: 1,
        mended: 1,
        ..Done::default()
    };
    assert_eq!(store.commit(), Ok(missing));
    let snapshot = store.shelf().snapshot().unwrap();
    assert!(snapshot.record(Id(0)).unwrap().is_some());
    assert_eq!(snapshot.id(&stray), Ok(None));
}

/// A row to an id of which nothing is there is no torrent, so nothing was deleted. The row goes.
#[test]
fn a_row_to_nothing_is_not_a_deleted_torrent() {
    let ram = empty();
    let stray = InfoHash([8; 20]);
    change(&ram, |tx| {
        tx.open_table(HASHES).unwrap().insert(&stray.0, 7).unwrap();
    });
    let mut store = open_at(&ram);
    store.delete(stray);
    let missing = Done {
        missing: 1,
        mended: 1,
        ..Done::default()
    };
    assert_eq!(store.commit(), Ok(missing));
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(s.id(&stray), Ok(None));
}

/// A damaged torrent that went earlier in a commit is not there for what comes later in it, and is counted once.
#[test]
fn what_went_in_this_commit_is_gone_at_once() {
    let ram = Ram::of(sample().0);
    spoil(&ram, RECORDS, 4);
    let mut store = open_at(&ram);
    store.delete_id(Id(4));
    store.sight(torrent(4).hashes.key(), ONCE, NOW).unwrap();
    let done = store.commit().unwrap();
    assert_eq!((done.deleted, done.damaged, done.unknown), (1, 1, 1));
}

/// A torrent whose rows cannot be read can go, comes back when it is met again, and holds up nothing else.
#[test]
fn one_damaged_torrent_holds_up_nothing() {
    let (bytes, model) = sample();
    let (bad, hash) = (torrent(4), torrent(4).hashes.key());
    for table in [RECORDS, LISTS, SEEN] {
        let numbers = table.name() == "seen";
        let spoilt = || {
            let ram = Ram::of(bytes.clone());
            spoil(&ram, table, 4);
            let store = open_at(&ram);
            (ram, store)
        };
        // Deleted, with one that is sound
        let (_ram, mut store) = spoilt();
        store.delete(hash);
        store.delete(torrent(5).hashes.key());
        let done = store.commit().unwrap();
        assert_eq!((done.deleted, done.damaged), (2, u32::from(!numbers)));
        let mut left = model.clone();
        left.delete(hash);
        left.delete(torrent(5).hashes.key());
        assert_eq!(all(&store.shelf()).unwrap(), left);
        // By its id, as by who has no hash of it. A second time and one that was never there do nothing
        let (_ram, mut store) = spoilt();
        for id in [4, 5, 4, 99] {
            store.delete_id(Id(id));
        }
        assert_eq!(store.commit(), Ok(Done { missing: 2, ..done }));
        assert_eq!(all(&store.shelf()).unwrap(), left);
        // Met again
        let (_ram, mut store) = spoilt();
        store.add(&bad, ONCE, NOW + 5).unwrap();
        store.add(&torrent(900), ONCE, NOW).unwrap();
        let done = store.commit().unwrap();
        assert_eq!(done.damaged, 1);
        let found = all(&store.shelf()).unwrap();
        let id = found.find(hash).unwrap();
        assert_eq!(id, if numbers { 4 } else { 60 });
        assert!(found.there[&id].0 == bad);
        assert_eq!((found.there[&id].1.times, found.there.len()), (1, 61));
        // Seen again. Without its record nobody can say what was seen
        let (_ram, mut store) = spoilt();
        store.sight(hash, ONCE, NOW + 5).unwrap();
        store.sight(torrent(5).hashes.key(), ONCE, NOW).unwrap();
        let done = store.commit().unwrap();
        let of_records = table.name() == "records";
        assert_eq!(done.sighted, if of_records { 1 } else { 2 });
        assert_eq!(done.damaged, u32::from(table.name() != "lists"));
        // Taken out, the other one's bytes are counted as before
        let used = |store: &Store| store.shelf().snapshot().unwrap().used().unwrap();
        let (_ram, mut store) = spoilt();
        for n in 0..60 {
            store.delete(torrent(n).hashes.key());
        }
        assert_eq!(store.commit().unwrap().deleted, 60);
        assert_eq!(used(&store), 0);
    }
}

/// An index has to hear that a torrent went, sound or not.
#[test]
fn an_index_hears_of_a_damaged_torrent_that_went() {
    let (bytes, _) = sample();
    let ram = Ram::of(bytes);
    let mark = open_at(&ram).shelf().snapshot().unwrap().mark().unwrap();
    spoil(&ram, LISTS, 4);
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    let mut store = open_at(&ram);
    store.delete(torrent(4).hashes.key());
    store.commit().unwrap();
    for store in [store, open_at(&new)] {
        let s = store.shelf().snapshot().unwrap();
        let told = s.changed(&mark, None, 99).unwrap().unwrap();
        assert!(told.contains(&Id(4)));
        // Others only for the programs they had in common, whose marks could be others without it
        for id in told.iter().filter(|id| **id != Id(4)) {
            let r = s.record(*id).unwrap().unwrap();
            let shares = |i: &Identity| torrent(4).identities.iter().any(|o| o.id == i.id);
            assert!(r.identities.iter().any(shares));
        }
        // And only once
        let now = s.mark().unwrap();
        assert_eq!(s.changed(&now, None, 9), Ok(Some(vec![])));
        assert_eq!(s.record(Id(4)), Ok(None));
    }
}

#[test]
fn a_table_that_is_missing_is_damage() {
    let (bytes, model) = sample();
    let gone = |work: &dyn Fn(&WriteTransaction) -> bool| {
        let ram = Ram::of(bytes.clone());
        change(&ram, |tx| assert!(work(tx)));
        assert_eq!(Store::open(ram.opener()).err(), Some(Fault::Damaged));
        assert_eq!(
            renew(ram.disk(), Ram::default().disk()),
            Err(Fault::Damaged)
        );
    };
    gone(&|tx| tx.delete_table(META).unwrap());
    gone(&|tx| tx.delete_table(HASHES).unwrap());
    gone(&|tx| tx.delete_table(RECORDS).unwrap());
    gone(&|tx| tx.delete_table(LISTS).unwrap());
    gone(&|tx| tx.delete_table(SEEN).unwrap());
    gone(&|tx| tx.delete_table(TITLES).unwrap());
    gone(&|tx| tx.delete_table(PRINTS).unwrap());
    gone(&|tx| tx.delete_table(CHANGED).unwrap());
    gone(&|tx| tx.delete_table(CROWD).unwrap());
    // The sums are made anew for each new file, so that one is refused only until then
    let ram = Ram::of(bytes.clone());
    change(&ram, |tx| assert!(tx.delete_table(TALLY).unwrap()));
    assert_eq!(Store::open(ram.opener()).err(), Some(Fault::Damaged));
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    assert_eq!(all(&open_at(&new).shelf()).unwrap(), model);
    for name in [
        META_SCHEMA,
        META_STORE,
        META_NEXT,
        META_CHANGE,
        META_USED,
        META_BATCH,
    ] {
        let ram = Ram::of(bytes.clone());
        change(&ram, |tx| {
            tx.open_table(META).unwrap().remove(name).unwrap();
        });
        assert_eq!(Store::open(ram.opener()).err(), Some(Fault::Damaged));
    }
}

/// Rows that lead to another torrent, or to none, are not believed by who reads, are put right by who writes, and do not
/// get into a new file.
#[test]
fn a_row_that_leads_elsewhere_is_not_followed() {
    let (bytes, model) = sample();
    let good = bytes.clone();
    let ram = Ram::of(bytes);
    let (three, nowhere) = (torrent(3).hashes.key(), InfoHash([1; 20]));
    let main = model
        .there
        .iter()
        .find(|(_, (r, _))| prints(r).iter().any(|(p, main)| *main && p[0] < 3))
        .unwrap();
    let print = prints(&main.1.0)
        .into_iter()
        .find(|(p, main)| *main && p[0] < 3);
    change(&ram, |tx| {
        let mut hashes = tx.open_table(HASHES).unwrap();
        hashes.insert(&three.0, 9).unwrap();
        hashes.insert(&nowhere.0, 999).unwrap();
        let mut titles = tx.open_table(TITLES).unwrap();
        titles.insert(&with_id(&[1; 16], 999), ()).unwrap();
        titles.insert(&with_id(&[2; 16], 9), ()).unwrap();
        let other = model.there.keys().rev().find(|id| {
            let (r, _) = &model.there[id];
            prints(r).iter().all(|(p, _)| *p != print.unwrap().0)
        });
        let key = with_id(&print.unwrap().0, *other.unwrap());
        tx.open_table(PRINTS).unwrap().insert(&key, true).unwrap();
    });
    let mut store = open_at(&ram);
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(s.id(&three), Err(Fault::Damaged));
    assert_eq!(s.id(&nowhere), Err(Fault::Damaged));
    // One of many is left out
    assert_eq!(s.titled(&[1; 16], 9), Ok(vec![]));
    assert_eq!(s.titled(&[2; 16], 9), Ok(vec![]));
    let family = open_at(&Ram::of(good)).shelf().snapshot().unwrap();
    assert_eq!(
        s.same_main_file(Id(*main.0), 99),
        family.same_main_file(Id(*main.0), 99)
    );
    drop(s);
    // All of it is made anew from the torrents
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    assert_eq!(all(&open_at(&new).shelf()).unwrap(), model);
    // The right torrent is found again
    store.sight(three, ONCE, NOW).unwrap();
    store.sight(nowhere, ONCE, NOW).unwrap();
    let done = store.commit().unwrap();
    assert_eq!((done.sighted, done.damaged, done.clashes), (1, 1, 0));
    assert_eq!(
        store.shelf().snapshot().unwrap().id(&three),
        Ok(Some(Id(3)))
    );
}

/// A panic of redb is damage, and nobody goes on with what it left behind.
#[test]
fn after_a_panic_the_file_is_opened_anew() {
    let (bytes, model) = sample();
    let ram = Ram::of(bytes);
    let mut store = open_at(&ram);
    let shelf = store.shelf();
    let before = shelf.snapshot().unwrap();
    assert!(!store.waits());
    let closed = Err(Fault::Io(io::ErrorKind::NotConnected));
    for n in 0..2 {
        let said: Result<(), _> = match n {
            0 => before.read(|_| panic!("wanted")),
            _ => shelf.with(|| panic!("not asked"), |_| panic!("wanted")),
        };
        assert_eq!(said, Err(Fault::Damaged));
        assert_eq!(shelf.snapshot().map(drop), closed);
        assert!(before.count().is_err());
        // Something to do, although nothing was added
        assert!(store.waits());
        assert_eq!(store.commit(), Ok(Done::default()));
        assert_eq!(all(&shelf).unwrap(), model);
        assert!(!store.waits());
    }
    // While it is opened
    shelf.close();
    let said: Result<(), _> = shelf.with(|| panic!("wanted"), |_| Ok(()));
    assert_eq!((said, store.waits()), (Err(Fault::Damaged), true));
    let opener: Opener = Box::new(|| panic!("wanted"));
    assert_eq!(Store::open(opener).err(), Some(Fault::Damaged));
}

/// SPEC 8.4 counts on it.
#[test]
fn redb_gets_no_more_memory_than_was_said() {
    assert_eq!(CACHE, 16 << 20);
}

/// A torrent that is seen again while the index writes its commit stays noted when the index says that it is done.
#[test]
fn what_changed_after_the_mark_is_not_forgotten() {
    let mut store = open_at(&empty());
    let hash = torrent(1).hashes.key();
    store.add(&torrent(1), ONCE, NOW).unwrap();
    store.sight(hash, ONCE, NOW).unwrap();
    store.commit().unwrap();
    let mark = store.shelf().snapshot().unwrap().mark().unwrap();
    let changed = |store: &Store| {
        let s = store.shelf().snapshot().unwrap();
        s.changed(&mark, None, 9).unwrap().unwrap()
    };
    assert_eq!(changed(&store), []);
    store.sight(hash, ONCE, NOW).unwrap();
    store.commit().unwrap();
    store.indexed(mark);
    store.commit().unwrap();
    assert_eq!(changed(&store), [Id(0)]);
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(s.changed(&mark, None, 0), Ok(Some(vec![])));
    assert_eq!(s.changed(&mark, None, 1), Ok(Some(vec![Id(0)])));
}

/// An index from before, put back, says less than the last one did. What that had is forgotten all the same, so the older one
/// is not told of a few changes as if they were all.
#[test]
fn what_was_forgotten_stays_so_when_an_older_mark_comes() {
    let mut store = open_at(&empty());
    (1..4).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    let mut marks = Vec::new();
    for n in 1..4 {
        store.sight(torrent(n).hashes.key(), ONCE, NOW).unwrap();
        store.commit().unwrap();
        marks.push(store.shelf().snapshot().unwrap().mark().unwrap());
    }
    let asked = |store: &Store, mark: &Mark| {
        let s = store.shelf().snapshot().unwrap();
        s.changed(mark, None, 9).unwrap()
    };
    assert_eq!(asked(&store, &marks[0]), Some(vec![Id(1), Id(2)]));
    for told in [1, 0] {
        store.indexed(marks[told]);
        store.commit().unwrap();
        assert_eq!(asked(&store, &marks[0]), None, "{told}");
        assert_eq!(asked(&store, &marks[1]), Some(vec![Id(2)]));
    }
    // One with all torrents and fewer changes, as an index has it that is not done with them
    let both = marks[2].with_changes_of(&marks[1]);
    assert_eq!((both.next, both.change), (marks[2].next, marks[1].change));
    assert_eq!(marks[1].with_changes_of(&marks[2]), marks[1]);
    let s = store.shelf().snapshot().unwrap();
    assert_eq!((s.has(Id(2)), s.has(Id(3))), (Ok(true), Ok(false)));
}

/// No torrent has the same hash twice, but one can be sent.
#[test]
fn a_hash_that_is_there_twice_counts_once() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut r = torrent(1);
    r.hashes = Hashes::Hybrid(InfoHash([7; 20]), V2Hash([7; 32]));
    store.add(&r, ONCE, NOW).unwrap();
    store.commit().unwrap();
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    let mut store = open_at(&new);
    store.delete(r.hashes.key());
    store.commit().unwrap();
    let snapshot = store.shelf().snapshot().unwrap();
    assert_eq!((snapshot.count(), snapshot.used()), (Ok(0), Ok(0)));
}

/// Each row that got lost is there again once the torrent was met again.
#[test]
fn a_lost_row_of_a_hybrid_comes_back() {
    let ram = empty();
    let mut r = torrent(1);
    r.hashes = Hashes::Hybrid(InfoHash([7; 20]), V2Hash([8; 32]));
    let mut store = open_at(&ram);
    store.add(&r, ONCE, NOW).unwrap();
    store.commit().unwrap();
    drop(store);
    for lost in both(&r.hashes) {
        change(&ram, |tx| {
            let mut hashes = tx.open_table(HASHES).unwrap();
            assert!(hashes.remove(&lost.0).unwrap().is_some());
        });
        let mut store = open_at(&ram);
        store.add(&r, ONCE, NOW).unwrap();
        let done = store.commit().unwrap();
        assert_eq!((done.added, done.sighted), (0, 1));
        let s = store.shelf().snapshot().unwrap();
        assert_eq!(s.id(&lost), Ok(Some(Id(0))));
    }
}

/// Numbers that are too low or too high, with the check they had and with one that was made for them, or without any.
/// No torrent is written over, what is new gets an id behind all others, and an index does not go on from its mark.
#[test]
fn damaged_numbers_lose_nothing() {
    type Meta<'t> = Table<'t, &'static str, u64>;
    let (bytes, mut model) = sample();
    // One change waits for the index
    let ram = Ram::of(bytes);
    let mut store = open_at(&ram);
    store.sight(torrent(1).hashes.key(), ONCE, NOW).unwrap();
    model.sight(torrent(1).hashes.key(), ONCE, NOW);
    store.commit().unwrap();
    let old = store.shelf().snapshot().unwrap().mark().unwrap();
    drop(store);
    let bytes = ram.bytes();
    let wrong: [&dyn Fn(&mut Meta); 6] = [
        &|meta| drop(meta.insert(META_NEXT, 5).unwrap()),
        &|meta| drop(meta.insert(META_NEXT, u64::MAX).unwrap()),
        &|meta| drop(meta.insert(META_CHANGE, 1 << 40).unwrap()),
        &|meta| drop(meta.insert(META_STORE, 5).unwrap()),
        &|meta| drop(meta.remove(META_CHECK).unwrap()),
        &|meta| {
            meta.insert(META_NEXT, 5).unwrap();
            meta.insert(META_CHECK, check(77, 5, 1)).unwrap();
        },
    ];
    for work in wrong {
        let ram = Ram::of(bytes.clone());
        change(&ram, |tx| work(&mut tx.open_table(META).unwrap()));
        let new = Ram::default();
        assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
        for ram in [ram, new] {
            let mut store = open_at(&ram);
            // Whoever reads before the first commit hears the same as after it
            let s = store.shelf().snapshot().unwrap();
            let first = s.mark().unwrap();
            assert_eq!((first.next, s.changed(&old, None, 9)), (60, Ok(None)));
            store.add(&torrent(900), ONCE, NOW).unwrap();
            store.commit().unwrap();
            let mut after = model.clone();
            after.add(&torrent(900), ONCE, NOW);
            assert_eq!(all(&store.shelf()).unwrap(), after);
            drop(store);
            let s = open_at(&ram).shelf().snapshot().unwrap();
            assert_eq!(s.changed(&old, None, 9), Ok(None));
            // What waited is not told to an index that is built anew
            assert_eq!(s.changed(&first, None, 9), Ok(Some(vec![])));
            assert_eq!(s.mark().unwrap().next, 61);
        }
    }
}

/// Changes that were noted under numbers an index has already behind it.
#[test]
fn an_index_misses_nothing_after_a_low_number_of_changes() {
    let ram = Ram::of(sample().0);
    let sight = |store: &mut Store, n| {
        store.sight(torrent(n).hashes.key(), ONCE, NOW).unwrap();
        store.commit().unwrap();
    };
    let mut store = open_at(&ram);
    (0..9).for_each(|n| sight(&mut store, n));
    let mark = store.shelf().snapshot().unwrap().mark().unwrap();
    store.indexed(mark);
    store.commit().unwrap();
    drop(store);
    change(&ram, |tx| {
        tx.open_table(META).unwrap().insert(META_CHANGE, 2).unwrap();
    });
    let mut store = open_at(&ram);
    (20..40).for_each(|n| sight(&mut store, n));
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(s.changed(&mark, None, 99), Ok(None));
}

/// The last ids are free again after their torrents went and the number was damaged. Those the index has not heard of are not.
#[test]
fn a_deleted_id_counts_until_the_index_has_it() {
    let ram = Ram::of(sample().0);
    let mut store = open_at(&ram);
    store.delete_id(Id(59));
    store.commit().unwrap();
    drop(store);
    change(&ram, |tx| {
        tx.open_table(META).unwrap().insert(META_NEXT, 5).unwrap();
    });
    let mut store = open_at(&ram);
    let next = |store: &Store| store.shelf().snapshot().unwrap().mark().unwrap().next;
    assert_eq!(next(&store), 60);
    store.add(&torrent(900), ONCE, NOW).unwrap();
    store.commit().unwrap();
    assert_eq!(next(&store), 61);
}

/// Should the numbers be wrong all the same, the commit is dropped and nothing is written over.
#[test]
fn add_replaces_no_row() {
    fn free(table: TableDefinition<u64, &'static [u8]>) {
        let ram = Ram::of(sample().0);
        change(&ram, |tx| {
            // Only this table still has the id
            for other in [RECORDS, LISTS, SEEN] {
                if other.name() != table.name() {
                    tx.open_table(other).unwrap().remove(59).unwrap();
                }
            }
        });
        let db = open(ram.disk()).unwrap();
        let tx = db.begin_write().unwrap();
        let mut writing = Writing::new(&tx).unwrap();
        writing.next = 59;
        let mut add = |n, done: &mut Done| match adding(&torrent(n), ONCE, NOW) {
            Change::Add(new) => writing.add(&new, done),
            _ => unreachable!(),
        };
        let mut done = Done::default();
        assert_eq!(add(900, &mut done), Err(Fault::Damaged));
        assert_eq!(done, Done::default());
        // The next one is nobody's
        assert_eq!(add(901, &mut done), Ok(()));
        assert_eq!(done.added, 1);
    }
    for table in [RECORDS, LISTS, SEEN] {
        free(table);
    }
}

/// As many lists as records, and one of each is without the other.
#[test]
fn as_many_rows_are_not_the_same_torrents() {
    let (bytes, model) = sample();
    let ram = Ram::of(bytes);
    change(&ram, |tx| {
        tx.open_table(RECORDS).unwrap().remove(4).unwrap().unwrap();
        tx.open_table(SEEN).unwrap().remove(4).unwrap().unwrap();
        tx.open_table(LISTS).unwrap().remove(5).unwrap().unwrap();
        // And one of which only the sighting is left
        tx.open_table(RECORDS).unwrap().remove(6).unwrap().unwrap();
        tx.open_table(LISTS).unwrap().remove(6).unwrap().unwrap();
    });
    let mark = open_at(&ram).shelf().snapshot().unwrap().mark().unwrap();
    let new = Ram::default();
    let left = Left {
        torrents: 3,
        sightings: 0,
    };
    assert_eq!(renew(ram.disk(), new.disk()), Ok(left));
    let shelf = open_at(&new).shelf();
    let mut rest = model;
    rest.there.retain(|id, _| !(4..7).contains(id));
    assert_eq!(all(&shelf).unwrap(), rest);
    // The index hears of each
    let gone = shelf.snapshot().unwrap().changed(&mark, None, 9);
    assert_eq!(gone, Ok(Some(vec![Id(4), Id(5), Id(6)])));
}

/// An id is not given twice, whatever the number in the file says.
#[test]
fn a_new_file_counts_on_from_its_last_id() {
    let (bytes, _) = sample();
    let ram = Ram::of(bytes);
    change(&ram, |tx| {
        tx.open_table(META).unwrap().insert(META_NEXT, 5).unwrap();
    });
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    let mut store = open_at(&new);
    store.add(&torrent(900), ONCE, NOW).unwrap();
    store.commit().unwrap();
    let s = store.shelf().snapshot().unwrap();
    assert_eq!(
        (s.count(), s.id(&torrent(900).hashes.key())),
        (Ok(61), Ok(Some(Id(60))))
    );
}

/// A row that leads to nothing, to another torrent or to one that cannot be read hides a torrent that is there. It goes
/// when it is deleted, no other goes for it, and it is not stored a second time.
#[test]
fn a_torrent_behind_a_wrong_row_is_found() {
    let (bytes, model) = sample();
    let alone = |n: &u64| torrent(*n).hashes.other().is_none();
    let (n, other) = ((0..60).find(alone).unwrap(), 59);
    let hash = torrent(n).hashes.key();
    for (to, spoilt) in [(1 << 40, None), (other, None), (other, Some(other))] {
        let ram = Ram::of(bytes.clone());
        change(&ram, |tx| {
            let mut hashes = tx.open_table(HASHES).unwrap();
            hashes.insert(&hash.0, to).unwrap();
        });
        if let Some(id) = spoilt {
            spoil(&ram, RECORDS, id);
        }
        let start = ram.bytes();
        let mut store = open_at(&ram);
        store.delete(hash);
        let gone = Done {
            deleted: 1,
            mended: 1,
            ..Done::default()
        };
        assert_eq!(store.commit(), Ok(gone));
        let s = store.shelf().snapshot().unwrap();
        assert_eq!((s.count(), s.record(Id(n))), (Ok(59), Ok(None)));
        // The one that cannot be read is another, and stays for whoever deletes it
        assert_eq!(s.record(Id(other)).is_err(), spoilt.is_some());
        let mut store = open_at(&Ram::of(start));
        store.add(&torrent(n), ONCE, NOW + 9).unwrap();
        let done = store.commit().unwrap();
        assert_eq!((done.added, done.sighted, done.damaged), (0, 1, 0));
        let s = store.shelf().snapshot().unwrap();
        assert_eq!((s.count(), s.id(&hash)), (Ok(60), Ok(Some(Id(n)))));
    }
    // The torrent the row leads to goes in the same commit
    let ram = Ram::of(bytes.clone());
    change(&ram, |tx| {
        let mut hashes = tx.open_table(HASHES).unwrap();
        hashes.insert(&hash.0, other).unwrap();
    });
    spoil(&ram, LISTS, other);
    let mut store = open_at(&ram);
    store.delete_id(Id(other));
    store.delete(hash);
    assert_eq!(store.commit().unwrap().deleted, 2);
    let mut left = model;
    left.there.remove(&n);
    left.there.remove(&other);
    assert_eq!(all(&store.shelf()).unwrap(), left);
}

/// Has a store forget that it has this torrent: its rows and the sums beside them are lost.
pub(super) fn hide(ram: &Ram, r: &Record) {
    lose(ram, &both(&r.hashes).collect::<Vec<_>>());
    sums_anew(ram);
}

/// Has the sums fit whatever rows there are.
fn sums_anew(ram: &Ram) {
    change(ram, |tx| {
        tx.delete_table(TALLY).unwrap();
        tally::begin(tx).unwrap();
    });
}

/// Takes the rows of these hashes out of the table. Their sums stay.
fn lose(ram: &Ram, lost: &[InfoHash]) {
    change(ram, |tx| {
        let mut hashes = tx.open_table(HASHES).unwrap();
        for hash in lost {
            assert!(hashes.remove(&hash.0).unwrap().is_some());
        }
    });
}

/// One of the sample with both hashes.
fn a_hybrid() -> Record {
    let hybrid = |r: &Record| r.hashes.other().is_some();
    (0..60).map(torrent).find(hybrid).unwrap()
}

/// A torrent whose rows in `hashes` got lost, one of them or all, is not stored a second time when it is met again. A
/// delete under either hash takes it out, met again or not, and nothing of it is there after that, nor in a new file.
#[test]
fn a_torrent_whose_rows_got_lost_goes_by_its_hash() {
    let (bytes, model) = sample();
    let r = a_hybrid();
    let [one, two] = [r.hashes.key(), r.hashes.other().unwrap()];
    let mut left = model.clone();
    left.delete(one);
    for lost in [&[one, two][..], &[one], &[two]] {
        for by in [one, two] {
            for met in [false, true] {
                let ram = Ram::of(bytes.clone());
                lose(&ram, lost);
                let mut store = open_at(&ram);
                if met {
                    store.add(&r, ONCE, NOW + 5).unwrap();
                    let done = store.commit().unwrap();
                    assert_eq!((done.added, done.sighted, done.mended), (0, 1, 1));
                    let mut seen = model.clone();
                    seen.sight(one, ONCE, NOW + 5);
                    assert_eq!(all(&store.shelf()).unwrap(), seen);
                }
                store.delete(by);
                let gone = Done {
                    deleted: 1,
                    mended: u32::from(!met),
                    ..Done::default()
                };
                assert_eq!(store.commit(), Ok(gone));
                assert_eq!(all(&store.shelf()).unwrap(), left);
                drop(store);
                let new = Ram::default();
                assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
                assert_eq!(all(&open_at(&new).shelf()).unwrap(), left);
            }
        }
    }
}

/// A key with a wrong bit counts like the right one, and a page is lost without any number that says so. Whatever happens
/// to the pages of the table, each torrent goes by its hash.
#[test]
fn damage_in_the_pages_of_the_hashes_hides_no_torrent() {
    const MANY: u64 = 900;
    let ram = empty();
    let mut store = open_at(&ram);
    (0..MANY).for_each(|n| store.add(&torrent(n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    drop(store);
    let bytes = ram.bytes();
    let known: BTreeMap<_, _> = (0..MANY)
        .flat_map(|n| both(&torrent(n).hashes).map(move |hash| (hash.0, n)))
        .collect();
    // Where keys stand in a page of the table: more than one after the other, in their order
    let places: Vec<_> = (0..bytes.len() - 60)
        .filter(|at| {
            let (keys, _) = bytes[*at..at + 60].as_chunks::<20>();
            keys.is_sorted() && keys.iter().all(|key| known.contains_key(key))
        })
        .collect();
    assert!(places.len() > 1_000);
    let mut lost = 0;
    for n in 0..30 {
        let mut rng = Rng(n);
        let at = places[rng.below(places.len())];
        let mut bad = bytes.clone();
        match n % 3 {
            0 => bad[at + rng.below(20)] ^= 1 << rng.below(8),
            1 => bad[at] ^= 0x80,
            _ => bad[at..at + 40].fill(0),
        }
        let ram = Ram::of(bad.clone());
        // The two torrents, and some others of that page and elsewhere
        let mut those: BTreeSet<u64> = (0..5).map(|_| rng.next() % MANY).collect();
        for at in (at..at + 200).step_by(20) {
            those.extend(bytes[at..].first_chunk().and_then(|key| known.get(key)));
        }
        let snapshot = open_at(&ram).shelf().snapshot().unwrap();
        let hidden = |n: &&u64| snapshot.id(&torrent(**n).hashes.key()) != Ok(Some(Id(**n)));
        lost += those.iter().filter(hidden).count();
        drop(snapshot);
        for met in [false, true] {
            let ram = Ram::of(bad.clone());
            let mut store = open_at(&ram);
            for n in those.iter().filter(|_| met) {
                store.add(&torrent(*n), ONCE, NOW).unwrap();
            }
            assert_eq!(store.commit().unwrap().added, 0, "{n}");
            for n in &those {
                store.delete(torrent(*n).hashes.key());
            }
            let done = store.commit().unwrap();
            assert_eq!((done.deleted, done.missing), (those.len() as u32, 0), "{n}");
            let s = store.shelf().snapshot().unwrap();
            let ids: Vec<_> = (0..MANY).filter(|n| !those.contains(n)).map(Id).collect();
            assert_eq!(s.ids(Id(0), usize::MAX), Ok(ids), "{n}");
            // Nothing is left of the damage, so it is not mended again
            for hash in known.keys() {
                let mut near = InfoHash(*hash);
                near.0[19] ^= 1;
                store.delete(near);
            }
            store.commit().unwrap();
            for n in 0..MANY {
                store.delete(torrent(n).hashes.key());
            }
            let done = store.commit().unwrap();
            assert_eq!((done.mended, done.missing), (0, those.len() as u32), "{n}");
        }
    }
    assert!(lost > 20, "{lost}");
}

/// A torrent whose hash begins with these two bytes.
fn in_part(part: u16, n: u64) -> Record {
    let mut hash = [0; 20];
    hash[..2].copy_from_slice(&part.to_be_bytes());
    hash[2..10].copy_from_slice(&Rng(n).next().to_be_bytes());
    let mut r = testkit::record(&format!("Quill {n}.mkv"), 1 + n as u32);
    r.hashes = Hashes::V1(InfoHash(hash));
    r
}

/// The keys in a branch page say which way to a row. When one is wrong, a row that is there is not found, though all rows
/// of its part are read and fit their sum.
#[test]
fn a_wrong_way_to_a_row_hides_no_torrent() {
    const MANY: u64 = 900;
    let ram = empty();
    let mut store = open_at(&ram);
    (0..MANY).for_each(|n| store.add(&in_part(7, n), ONCE, NOW).unwrap());
    store.commit().unwrap();
    drop(store);
    let bytes = ram.bytes();
    let known: BTreeSet<_> = (0..MANY).map(|n| in_part(7, n).hashes.key().0).collect();
    let near = |key: &[u8]| known.iter().any(|k| k[..10] == key[..10]);
    // The first byte of a branch page is 2
    let places: Vec<_> = (0..bytes.len() - 20)
        .filter(|at| bytes[at / 4096 * 4096] == 2 && bytes[*at] == 0 && bytes[at + 1] == 7)
        .filter(|at| near(&bytes[*at..at + 20]))
        .collect();
    assert!(places.len() > 5, "{}", places.len());
    let mut mended = 0;
    for at in places {
        for bit in [0x80, 0x10] {
            let mut bad = bytes.clone();
            bad[at + 2] ^= bit;
            let mut store = open_at(&Ram::of(bad));
            (0..MANY).for_each(|n| store.delete(in_part(7, n).hashes.key()));
            let done = store.commit().unwrap();
            assert_eq!((done.deleted, done.missing), (MANY as u32, 0));
            mended += done.mended;
        }
    }
    assert!(mended > 0);
}

/// Anybody can make many torrents of one part. Each that is new is held to the rows of the others, which are gone through
/// once for all in a commit. All torrents are gone through only when something is wrong, and then once.
#[test]
fn a_hash_that_is_not_there_costs_little() {
    let ram = empty();
    let mut store = open_at(&ram);
    let looks = |store: &mut Store| {
        let before = tally::LOOKS.with(|n| n.get());
        let done = store.commit().unwrap();
        (tally::LOOKS.with(|n| n.get()) - before, done)
    };
    for from in [0, 200] {
        (from..from + 200).for_each(|n| store.add(&in_part(7, n), ONCE, NOW).unwrap());
        (400..500).for_each(|n| store.delete(in_part(7, n).hashes.key()));
        let (looks, done) = looks(&mut store);
        assert_eq!((looks, done.added, done.missing), (1, 200, 100));
        assert_eq!(done.mended, 0);
    }
    // What is there costs none
    (0..200).for_each(|n| store.delete(in_part(7, n).hashes.key()));
    assert_eq!(looks(&mut store).0, 0);
    drop(store);
    let (gone, other) = (in_part(7, 300), in_part(8, 1));
    lose(&ram, &[gone.hashes.key()]);
    let mut store = open_at(&ram);
    for r in [&in_part(7, 900), &other, &gone] {
        store.add(r, ONCE, NOW).unwrap();
    }
    let (n, done) = looks(&mut store);
    assert_eq!((n, done.mended, done.added, done.sighted), (1, 1, 2, 1));
    store.delete(in_part(7, 901).hashes.key());
    assert_eq!(looks(&mut store).1.mended, 0);
}

/// What a try that said it failed came to is told with the next one.
#[test]
fn numbers_of_two_commits_are_added() {
    let each = |n| Done {
        added: n,
        sighted: 2 * n,
        unknown: 3 * n,
        deleted: 4 * n,
        missing: 5 * n,
        clashes: 6 * n,
        damaged: 7 * n,
        mended: 8 * n,
    };
    assert_eq!(each(1).and(each(10)), each(11));
}

/// The torrent is in hand when it is met again, so both its hashes lead to it afterwards, whatever was lost.
#[test]
fn a_hybrid_that_is_met_again_gets_both_rows() {
    let (bytes, model) = sample();
    let r = a_hybrid();
    let [one, two] = [r.hashes.key(), r.hashes.other().unwrap()];
    for lost in [one, two] {
        let ram = Ram::of(bytes.clone());
        lose(&ram, &[lost]);
        sums_anew(&ram);
        let mut store = open_at(&ram);
        store.add(&r, ONCE, NOW + 5).unwrap();
        let done = store.commit().unwrap();
        assert_eq!((done.sighted, done.mended), (1, 0));
        let mut seen = model.clone();
        seen.sight(one, ONCE, NOW + 5);
        assert_eq!(all(&store.shelf()).unwrap(), seen);
    }
}

/// The sum can be damaged like the rows. Then the rows are right, and stay as they are.
#[test]
fn a_wrong_sum_is_put_right() {
    type Tally<'t> = Table<'t, u16, u128>;
    let (bytes, model) = sample();
    let hash = torrent(3).hashes.key();
    let part = u16::from_be_bytes([hash.0[0], hash.0[1]]);
    // A part of which there is no torrent, and a hash in it
    let stray = InfoHash([8; 20]);
    let wrong: [&dyn Fn(&mut Tally); 4] = [
        &|tally| drop(tally.remove(part).unwrap().unwrap()),
        &|tally| drop(tally.insert(part, 5).unwrap()),
        &|tally| drop(tally.insert(0x0808, 5).unwrap()),
        &|tally| tally.retain(|_, _| false).unwrap(),
    ];
    for work in wrong {
        let ram = Ram::of(bytes.clone());
        change(&ram, |tx| work(&mut tx.open_table(TALLY).unwrap()));
        let start = ram.bytes();
        // Any hash of a wrong part puts all of them right
        let mut other = hash;
        other.0[19] ^= 1;
        let mut store = open_at(&ram);
        [stray, other].into_iter().for_each(|h| store.delete(h));
        assert_eq!(store.commit().unwrap().missing, 2);
        assert_eq!(all(&store.shelf()).unwrap(), model);
        // And one that changes meanwhile ends no other way
        let mut store = open_at(&Ram::of(start));
        store.delete(hash);
        store.add(&torrent(3), ONCE, NOW).unwrap();
        store.delete(torrent(3).hashes.key());
        store.delete(stray);
        let done = store.commit().unwrap();
        assert_eq!((done.deleted, done.added, done.missing), (2, 1, 1));
        let mut left = model.clone();
        left.there.remove(&3);
        left.next = 61;
        assert_eq!(all(&store.shelf()).unwrap(), left);
    }
}

/// Two copies are there only when a row was lost together with its sum. Of these the hash leads to the first again.
#[test]
fn of_two_copies_the_rows_lead_to_the_first() {
    let ram = Ram::of(sample().0);
    let r = a_hybrid();
    hide(&ram, &r);
    let mut store = open_at(&ram);
    let id = |store: &Store| {
        store
            .shelf()
            .snapshot()
            .unwrap()
            .id(&r.hashes.key())
            .unwrap()
    };
    assert_eq!(id(&store), None);
    store.add(&r, ONCE, NOW).unwrap();
    assert_eq!(store.commit().unwrap().added, 1);
    assert_eq!(id(&store), Some(Id(60)));
    drop(store);
    change(&ram, |tx| {
        let mut tally = tx.open_table(TALLY).unwrap();
        tally.retain(|_, _| false).unwrap();
    });
    let mut store = open_at(&ram);
    let mut near = r.hashes.key();
    near.0[19] ^= 1;
    store.delete(near);
    assert_eq!(store.commit().unwrap().missing, 1);
    assert!(id(&store).is_some_and(|id| id < Id(60)));
}

/// The rows are mended before one of two copies is chosen, so what was seen is counted for the one they lead to then.
#[test]
fn a_sighting_goes_to_the_copy_the_rows_lead_to() {
    let ram = Ram::of(sample().0);
    let r = a_hybrid();
    let [one, two] = [r.hashes.key(), r.hashes.other().unwrap()];
    hide(&ram, &r);
    let mut store = open_at(&ram);
    store.add(&r, ONCE, NOW).unwrap();
    assert_eq!(store.commit().unwrap().added, 1);
    drop(store);
    lose(&ram, &[two]);
    let mut store = open_at(&ram);
    store.add(&r, ONCE, NOW).unwrap();
    let done = store.commit().unwrap();
    assert_eq!((done.sighted, done.mended), (1, 1));
    let s = store.shelf().snapshot().unwrap();
    let first = s.id(&one).unwrap().unwrap();
    assert_eq!(s.id(&two), Ok(Some(first)));
    assert!(first < Id(60));
    let times = |id| s.seen(id).unwrap().unwrap().times;
    assert_eq!((times(first), times(Id(60))), (2, 1));
}

/// A commit that failed is done again, mending with it, or had reached the disk all the same. It is told once either way.
#[test]
fn mending_is_told_once_whatever_the_disk_says() {
    let bytes = sample().0;
    let r = a_hybrid();
    let (mut failed, mut at) = (0, 0);
    loop {
        let before = failed;
        for lies in [false, true] {
            let ram = Ram::of(bytes.clone());
            lose(&ram, &[r.hashes.key()]);
            let mut store = open_at(&ram);
            store.delete(r.hashes.key());
            ram.with(|s| s.lies = lies);
            let step = ram.steps() + at;
            ram.breaks(step..step + 1);
            let mut done = store.commit();
            if done.is_err() {
                failed += 1;
                done = store.commit();
            }
            let once = Done {
                deleted: 1,
                mended: 1,
                ..Done::default()
            };
            assert_eq!(done, Ok(once), "{at} {lies}");
        }
        if failed == before {
            break;
        }
        at += 1;
    }
    assert!(failed > 10, "{failed}");
}

/// Each of two torrents that share a hash stays within reach of one.
#[test]
fn a_hybrid_takes_no_row_from_a_torrent_that_has_the_hash() {
    let ram = Ram::of(sample().0);
    let r = a_hybrid();
    let [one, two] = [r.hashes.key(), r.hashes.other().unwrap()];
    lose(&ram, &[two]);
    sums_anew(&ram);
    let mut store = open_at(&ram);
    let mut other = torrent(900);
    (other.hashes, other.identities) = (Hashes::V1(two), Vec::new());
    store.add(&other, ONCE, NOW).unwrap();
    store.add(&r, ONCE, NOW).unwrap();
    let done = store.commit().unwrap();
    assert_eq!((done.added, done.sighted, done.mended), (1, 1, 0));
    let s = store.shelf().snapshot().unwrap();
    assert!(s.id(&one).unwrap().is_some_and(|id| id < Id(60)));
    assert_eq!(s.id(&two), Ok(Some(Id(60))));
}

/// What makes the rows anew has no record of a torrent that cannot be read. Its row is all that leads to it, and stays.
/// When that is lost too, the answer is that nothing was found.
#[test]
fn a_torrent_that_cannot_be_read_keeps_its_row() {
    let bytes = sample().0;
    let hash = torrent(4).hashes.key();
    for lost in [false, true] {
        let ram = Ram::of(bytes.clone());
        spoil(&ram, RECORDS, 4);
        // Every part is bad
        change(&ram, |tx| {
            let mut tally = tx.open_table(TALLY).unwrap();
            tally.retain(|_, _| false).unwrap();
        });
        if lost {
            lose(&ram, &[hash]);
        }
        let mut store = open_at(&ram);
        store.delete(InfoHash([8; 20]));
        store.commit().unwrap();
        store.delete(hash);
        let done = store.commit().unwrap();
        let (gone, missing) = (u32::from(!lost), u32::from(lost));
        assert_eq!(
            (done.deleted, done.damaged, done.missing),
            (gone, gone, missing)
        );
        let s = store.shelf().snapshot().unwrap();
        assert_eq!(s.count(), Ok(60 - u64::from(gone)));
        drop((s, store));
        // It is not in a new file in either case
        let new = Ram::default();
        assert_eq!(
            renew(ram.disk(), new.disk()).unwrap().torrents,
            u64::from(missing)
        );
        assert_eq!(all(&open_at(&new).shelf()).unwrap().there.len(), 59);
    }
}

/// A record with one hash of a hybrid whose row got lost is still no other torrent.
#[test]
fn a_lost_row_does_not_let_a_clash_in() {
    let ram = Ram::of(sample().0);
    let r = a_hybrid();
    lose(&ram, &[r.hashes.key(), r.hashes.other().unwrap()]);
    let mut store = open_at(&ram);
    let one = Record {
        identities: Vec::new(),
        hashes: Hashes::V1(r.hashes.key()),
        ..torrent(900)
    };
    store.add(&one, ONCE, NOW).unwrap();
    let done = store.commit().unwrap();
    assert_eq!((done.added, done.clashes), (0, 1));
}

/// Its list has the names of its files, so a torrent without its record is not gone yet.
#[test]
fn a_torrent_whose_record_is_lost_goes_as_a_whole() {
    let (bytes, model) = sample();
    let mut left = model.clone();
    left.there.remove(&4);
    let ram = Ram::of(bytes);
    change(&ram, |tx| {
        tx.open_table(RECORDS).unwrap().remove(4).unwrap().unwrap();
    });
    let new = Ram::default();
    let lost = Left {
        torrents: 1,
        sightings: 0,
    };
    assert_eq!(renew(ram.disk(), new.disk()), Ok(lost));
    assert_eq!(all(&open_at(&new).shelf()).unwrap(), left);
    let start = ram.bytes();
    for by_id in [true, false] {
        let mut store = open_at(&Ram::of(start.clone()));
        match by_id {
            true => store.delete_id(Id(4)),
            false => store.delete(torrent(4).hashes.key()),
        }
        let done = store.commit().unwrap();
        assert_eq!((done.deleted, done.damaged), (1, 1));
        assert_eq!(all(&store.shelf()).unwrap(), left);
    }
}

/// What a new file does not have is said until somebody was told, also by a file that is written out of that one.
#[test]
fn what_was_left_out_is_not_forgotten() {
    let (bytes, _) = sample();
    let ram = Ram::of(bytes);
    spoil(&ram, LISTS, 4);
    spoil(&ram, SEEN, 5);
    let (new, newer) = (Ram::default(), Ram::default());
    let left = Left {
        torrents: 1,
        sightings: 1,
    };
    let said = |ram: &Ram| open_at(ram).shelf().snapshot().unwrap().left();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(left));
    assert_eq!(renew(new.disk(), newer.disk()).unwrap().torrents, 1);
    assert_eq!((said(&ram), said(&new)), (Ok(Left::default()), Ok(left)));
    assert_eq!(said(&newer).unwrap().torrents, 1);
    let mut store = open_at(&newer);
    store.left_is_told();
    assert!(store.waits());
    drop(store);
    assert_eq!(said(&newer).unwrap().torrents, 1);
    let mut store = open_at(&newer);
    store.left_is_told();
    store.commit().unwrap();
    drop(store);
    assert_eq!(said(&newer), Ok(Left::default()));
}

/// Opening can wait for another program. Nobody who wants to read waits with it.
#[test]
fn readers_hear_at_once_that_the_file_is_closed() {
    let mut store = open_at(&empty());
    let (shelf, ram) = (store.shelf(), Ram::of(sample().0));
    let (tell, told) = std::sync::mpsc::channel();
    store.opener = Box::new(move || {
        let (shelf, tell) = (shelf.clone(), tell.clone());
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tell.send(shelf.snapshot().map(drop));
            let _ = done.send(());
        });
        // As long as the other program holds it
        wait.recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| io::ErrorKind::TimedOut)?;
        Ok(ram.disk())
    });
    store.shelf.close();
    store.commit().unwrap();
    let closed = Err(Fault::Io(io::ErrorKind::NotConnected));
    assert_eq!(told.recv().unwrap(), closed);
}
