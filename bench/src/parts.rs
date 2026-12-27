//! The parts of a run. Each is a process of its own, so that its memory and its writes are its own, and none profits from
//! what the one before left in memory.

use crate::{
    R,
    corpus::{self, Class, Item, Query},
    engine::{Engine, Kind, Room, Search, Sighting},
    generate::NOW,
    measure::{self, Cost, GB, Meter, Times, times},
    words::Rng,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{BufRead, Write},
    path::Path,
    sync::mpsc::sync_channel,
    time::{Duration, Instant},
};

pub struct Place<'p> {
    pub corpus: &'p Path,
    pub db: &'p Path,
    pub kind: Kind,
    /// Torrents loaded before anything is asked. The corpus has more, for what comes after.
    pub count: u64,
    /// Never fewer free bytes than this.
    pub floor: u64,
    /// The longest that one kind of question is asked.
    pub long: Duration,
    /// Off, the last part is left out: it needs room for the whole thing two times more.
    pub compact: bool,
}

/// Torrents behind the first `count`, for the parts that add some.
pub const MORE: u64 = 40_000;
/// Torrents in a durable commit while loading, and in one of the crawler: 5 a second, every 5 seconds.
const BULK: usize = 20_000;
pub const FEW: usize = 25;
/// How many the deleting part deletes.
const GONE: u64 = 1_000;
/// Commits of the store to one of the index: new torrents are found within half a minute.
const TO_INDEX: usize = 6;

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

impl Place<'_> {
    fn open(&self) -> R<Box<dyn Engine>> {
        self.kind.open(self.db, corpus::dictionary(self.corpus)?)
    }

    fn room(&self) -> R<()> {
        let free = measure::free(self.db)?;
        if free < self.floor {
            return Err(format!("only {} GB free: stopped", free / GB).into());
        }
        Ok(())
    }

    /// The torrents from `from` to before `to`, `size` at a time, read by a thread of their own.
    fn batches(&self, from: u64, to: u64, size: usize) -> R<impl Iterator<Item = Vec<Item>>> {
        let reading = corpus::read(self.corpus, from)?;
        let (send, receive) = sync_channel(1);
        std::thread::spawn(move || {
            let mut batch = Vec::with_capacity(size);
            for item in reading
                .flatten()
                .skip_while(|i| i.id < from)
                .take_while(|i| i.id < to)
            {
                batch.push(item);
                if batch.len() == size && send.send(std::mem::take(&mut batch)).is_err() {
                    return;
                }
            }
            if !batch.is_empty() {
                let _ = send.send(batch);
            }
        });
        Ok(receive.into_iter())
    }
}

#[derive(Serialize, Deserialize)]
pub struct Load {
    /// Torrents a second, settling included.
    pub rate: f64,
    /// Seconds for each tenth.
    pub tenths: Vec<f64>,
    pub settle_s: f64,
    pub cost: Cost,
    pub size: u64,
    pub store_size: u64,
    pub rooms: Vec<Room>,
}

pub fn load(p: &Place) -> R<Load> {
    let meter = Meter::start()?;
    let start = Instant::now();
    let mut db = p.open()?;
    let mut marks = vec![0.0];
    let mut done = 0;
    for batch in p.batches(0, p.count, BULK.min(p.count as usize / 10))? {
        db.add(&batch)?;
        db.index()?;
        done += batch.len() as u64;
        if done * 10 / p.count >= marks.len() as u64 {
            marks.push(start.elapsed().as_secs_f64());
            p.room()?;
        }
    }
    let loaded = Instant::now();
    db.settle()?;
    let (all, settle_s) = (
        start.elapsed().as_secs_f64(),
        loaded.elapsed().as_secs_f64(),
    );
    let cost = meter.stop();
    let rooms = db.rooms()?;
    drop(db);
    let index = p.db.join("index");
    let size = measure::size(p.db)?;
    Ok(Load {
        rate: p.count as f64 / all,
        tenths: marks.windows(2).map(|m| m[1] - m[0]).collect(),
        settle_s,
        cost,
        size,
        rooms,
        store_size: size
            - if index.is_dir() {
                measure::size(&index)?
            } else {
                0
            },
    })
}

#[derive(Serialize, Deserialize, Default)]
pub struct Ask {
    pub open_cold_ms: Times,
    pub open_warm_ms: Times,
    pub warm: BTreeMap<Class, Times>,
    /// By the score of the text alone.
    pub plain: BTreeMap<Class, Times>,
    pub cold: BTreeMap<Class, Times>,
    pub during: BTreeMap<Class, Times>,
    pub fetch_warm_ms: Times,
    pub matches: BTreeMap<Class, Times>,
    /// Of each query how many matches, and a sum over them that does not depend on their order; then the page, where its
    /// order is by numbers.
    pub answers: Vec<(u64, u64, Vec<u64>)>,
    pub cost: Cost,
}

const ROUNDS: usize = 7;
const COLD: usize = 6;

fn of_class(queries: &[Query], class: Class) -> impl Iterator<Item = &Query> {
    queries.iter().filter(move |q| q.class == class)
}

/// Each query once untimed, then all in rounds until there are enough. Of each query the quickest counts: what makes the
/// same one slower the next time is the rest of the machine.
fn rounds<'q>(
    long: Duration,
    queries: impl Iterator<Item = &'q Query>,
    mut ask: impl FnMut(&Query) -> R<Vec<u64>>,
) -> R<Times> {
    let queries: Vec<_> = queries.collect();
    let start = Instant::now();
    for q in &queries {
        ask(q)?;
        if start.elapsed() > long {
            break;
        }
    }
    let (start, mut all) = (Instant::now(), vec![f64::INFINITY; queries.len()]);
    'enough: for _ in 0..ROUNDS {
        for (q, least) in queries.iter().zip(&mut all) {
            let one = Instant::now();
            ask(q)?;
            *least = least.min(ms(one));
            if start.elapsed() > long {
                break 'enough;
            }
        }
    }
    all.retain(|t| t.is_finite());
    Ok(times(all))
}

pub fn ask(p: &Place) -> R<Ask> {
    let queries = corpus::about(p.corpus)?.queries;
    let mut out = Ask::default();
    let (mut cold, mut warm) = (Vec::new(), Vec::new());
    for class in Class::ALL {
        let mut found = Vec::new();
        for q in of_class(&queries, class).take(COLD) {
            measure::evict(p.db)?;
            let start = Instant::now();
            let db = p.open()?;
            let mut search = db.searcher()?;
            cold.push(ms(start));
            let start = Instant::now();
            search.page(q)?;
            found.push(ms(start));
        }
        out.cold.insert(class, times(found));
    }
    for _ in 0..10 {
        let start = Instant::now();
        let db = p.open()?;
        drop(db.searcher()?);
        warm.push(ms(start));
    }
    (out.open_cold_ms, out.open_warm_ms) = (times(cold), times(warm));

    let meter = Meter::start()?;
    let mut db = p.open()?;
    let mut search = db.searcher()?;
    for class in Class::ALL {
        let of = || of_class(&queries, class);
        out.warm
            .insert(class, rounds(p.long, of(), |q| search.page(q))?);
        if !matches!(class, Class::Prefix | Class::Filtered) {
            out.plain
                .insert(class, rounds(p.long, of(), |q| search.plain(q))?);
        }
    }
    out.fetch_warm_ms = fetches(p, &mut *search)?;
    out.during = during(p, &mut *db, &queries)?;
    out.cost = meter.stop();
    drop(search);

    // Not timed: do both engines find the same?
    let mut search = db.searcher()?;
    for q in &queries {
        let mut all = search.all(q)?;
        // Torrents that came while others were asked
        all.retain(|id| *id < p.count);
        let sum = all
            .iter()
            .fold(0_u64, |s, id| s.wrapping_add(Rng::new(7, *id).next()));
        let page = match q.class {
            Class::Prefix | Class::Filtered => search.page(q)?,
            _ => Vec::new(),
        };
        out.answers.push((all.len() as u64, sum, page));
    }
    for class in Class::ALL {
        let counts = queries
            .iter()
            .zip(&out.answers)
            .filter(|(q, _)| q.class == class);
        out.matches
            .insert(class, times(counts.map(|(_, a)| a.0 as f64).collect()));
    }
    Ok(out)
}

fn fetches(p: &Place, search: &mut dyn Search) -> R<Times> {
    let mut all = Vec::new();
    for round in 0..2 {
        for item in p.batches(0, p.count.min(2_000), 2_000)?.flatten() {
            let start = Instant::now();
            let files = search.fetch(&item.hash)?;
            if round > 0 {
                all.push(ms(start));
            }
            if files != Some(item.facts.files) {
                return Err("a file list came back changed".into());
            }
        }
    }
    Ok(times(all))
}

/// Queries of every kind in turn, while 100 torrents a second come in: 20 times what the crawler is meant to bring.
fn during(p: &Place, db: &mut dyn Engine, queries: &[Query]) -> R<BTreeMap<Class, Times>> {
    let long = p.long * 2;
    let batches: Vec<_> = p.batches(p.count, p.count + MORE / 4, FEW)?.collect();
    let mut search = db.searcher()?;
    let queries = queries.to_vec();
    let asking = std::thread::spawn(move || -> R<_> {
        let start = Instant::now();
        let mut all: BTreeMap<Class, Vec<f64>> = BTreeMap::new();
        let mut n = 0;
        while start.elapsed() < long {
            for class in Class::ALL {
                let of: Vec<_> = of_class(&queries, class).collect();
                let one = Instant::now();
                search.page(of[n % of.len()])?;
                all.entry(class).or_default().push(ms(one));
            }
            n += 1;
        }
        Ok(all.into_iter().map(|(c, t)| (c, times(t))).collect())
    });
    let start = Instant::now();
    for (n, batch) in batches.iter().enumerate() {
        let due = Duration::from_millis(250) * n as u32;
        if due > long {
            break;
        }
        std::thread::sleep(due.saturating_sub(start.elapsed()));
        db.add(batch)?;
        if n % TO_INDEX == TO_INDEX - 1 {
            db.index()?;
        }
    }
    db.index()?;
    asking.join().expect("no panic")
}

#[derive(Serialize, Deserialize)]
pub struct Steady {
    /// Torrents a second when nothing is waited for, and one commit of 25.
    pub rate: f64,
    pub commit_ms: Times,
    /// Bytes written for each new torrent, until all is settled.
    pub written: f64,
    pub cpu_ms: f64,
    pub cost: Cost,
    /// Torrents met again, a second, 250 to a commit; and bytes written for each.
    pub sight_rate: f64,
    pub sight_written: f64,
    pub delete_rate: f64,
}

pub fn steady(p: &Place) -> R<Steady> {
    const NEW: u64 = 10_000;
    let mut db = p.open()?;
    let from = db.next()?;
    let batches: Vec<_> = p.batches(from, from + NEW, FEW)?.collect();
    let meter = Meter::start()?;
    let start = Instant::now();
    let mut commits = Vec::new();
    for (n, batch) in batches.iter().enumerate() {
        let one = Instant::now();
        db.add(batch)?;
        if n % TO_INDEX == TO_INDEX - 1 {
            db.index()?;
        }
        commits.push(ms(one));
    }
    db.settle()?;
    let took = start.elapsed().as_secs_f64();
    let cost = meter.stop();

    let mut rng = Rng::new(11, 11);
    let meter = Meter::start()?;
    let start = Instant::now();
    for _ in 0..NEW / 250 {
        let these: Vec<_> = (0..250)
            .map(|_| Sighting {
                id: rng.below(from),
                seen: NOW + rng.below(1_000),
                swarm: rng.below(16),
            })
            .collect();
        db.sight(&these)?;
        db.index()?;
    }
    db.settle()?;
    let sight = start.elapsed().as_secs_f64();
    let sighted = meter.stop();

    // Spread over all, none twice
    let gone: Vec<_> = (0..GONE).map(|n| n * (from / GONE) + 3).collect();
    let start = Instant::now();
    for some in gone.chunks(100) {
        db.delete(some)?;
        db.index()?;
    }
    let delete = start.elapsed().as_secs_f64();
    let new = NEW as f64;
    Ok(Steady {
        rate: new / took,
        commit_ms: times(commits),
        written: cost.written as f64 / new,
        cpu_ms: cost.cpu_ms as f64 / new,
        cost,
        sight_rate: new / sight,
        sight_written: sighted.written as f64 / new,
        delete_rate: GONE as f64 / delete,
    })
}

/// Adds, sees again and deletes until somebody kills it, and says after each commit how far it got.
pub fn crash(p: &Place) -> R<()> {
    let mut db = p.open()?;
    let from = db.next()?;
    let mut out = std::io::stdout();
    writeln!(out, "{from}")?;
    out.flush()?;
    let mut rng = Rng::new(from, 1);
    for (n, batch) in p.batches(from, u64::MAX, FEW)?.enumerate() {
        db.add(&batch)?;
        writeln!(out, "{}", db.next()?)?;
        out.flush()?;
        let these: Vec<_> = (0..5)
            .map(|_| Sighting {
                id: from + rng.below(FEW as u64),
                seen: NOW,
                swarm: 3,
            })
            .collect();
        db.sight(&these)?;
        if n % TO_INDEX == TO_INDEX - 1 {
            db.index()?;
        }
    }
    Err("nobody killed it before the torrents ran out".into())
}

#[derive(Serialize, Deserialize)]
pub struct Recover {
    pub open_ms: f64,
    pub next: u64,
}

pub fn recover(p: &Place) -> R<Recover> {
    let start = Instant::now();
    let mut db = p.open()?;
    drop(db.searcher()?);
    let open_ms = ms(start);
    db.check()?;
    Ok(Recover {
        open_ms,
        next: db.next()?,
    })
}

/// Starts a [`crash`], lets it work, kills it, and gives the last id it said was stored.
pub fn kill(mut crash: std::process::Command, rng: &mut Rng) -> R<u64> {
    let mut child = crash.stdout(std::process::Stdio::piped()).spawn()?;
    let mut lines = std::io::BufReader::new(child.stdout.take().ok_or("no pipe")?).lines();
    let mut said = lines.next().ok_or("it did not start")??.parse()?;
    std::thread::sleep(Duration::from_millis(rng.from(100, 1_500)));
    child.kill()?;
    child.wait()?;
    // Everything it said before it died was on the disk
    for line in lines {
        said = line?.parse()?;
    }
    Ok(said)
}

#[derive(Serialize, Deserialize)]
pub struct Shrink {
    /// Making the index forget what was deleted, by writing it anew.
    pub purge_s: f64,
    pub compact_s: f64,
    pub size: u64,
    /// More than were loaded, since the parts before added some and deleted a few.
    pub torrents: u64,
}

pub fn shrink(p: &Place) -> R<Option<Shrink>> {
    p.room()?;
    if !p.compact {
        return Ok(None);
    }
    let mut db = p.open()?;
    let start = Instant::now();
    db.purge()?;
    let purge_s = start.elapsed().as_secs_f64();
    let start = Instant::now();
    db.compact()?;
    let compact_s = start.elapsed().as_secs_f64();
    db.check()?;
    let torrents = db.next()? - GONE;
    drop(db);
    Ok(Some(Shrink {
        torrents,
        purge_s,
        compact_s,
        size: measure::size(p.db)?,
    }))
}
