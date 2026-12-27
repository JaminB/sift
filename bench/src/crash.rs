//! Kills in the middle of the work.
//!
//! What the killed process did follows from where it began: step by step it adds 25 torrents, sees 5 again and deletes 2.
//! It says after each commit how many steps are done. So the next process can do the same steps on paper and compare
//! every torrent, with the numbers its sightings left, and not only how many there are.

use crate::{
    R,
    corpus::Item,
    engine::Sighting,
    generate::NOW,
    parts::{FEW, Place, TO_INDEX, ms},
    words::Rng,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, Write},
    time::{Duration, Instant},
};

/// Steps before a kill at least, so that each kind was done several times.
const LEAST: u64 = 9;

pub enum Step {
    Add(Vec<Item>),
    Sight(Vec<Sighting>),
    Delete(Vec<u64>),
}

/// The steps, and what must be there after them: the id of each torrent, when it was last seen, and its swarm.
pub struct Work<I> {
    batches: I,
    rng: Rng,
    done: u64,
    pub there: BTreeMap<u64, (u64, u64)>,
}

impl<I: Iterator<Item = Vec<Item>>> Work<I> {
    pub fn new(from: u64, batches: I) -> Self {
        Self {
            batches,
            rng: Rng::new(from, 1),
            done: 0,
            there: BTreeMap::new(),
        }
    }

    /// Some of the torrents that are there, never the last one: the next id follows from it, and an id that is used again
    /// would be one that the index thinks it has.
    fn some(&mut self, most: usize) -> BTreeSet<u64> {
        let ids: Vec<_> = self.there.keys().copied().collect();
        (0..most)
            .map(|_| ids[self.rng.below(ids.len() as u64 - 1) as usize])
            .collect()
    }

    /// `None` when the torrents ran out.
    pub fn next(&mut self) -> Option<Step> {
        let n = self.done;
        self.done += 1;
        Some(match n % 3 {
            0 => {
                let items = self.batches.next()?;
                let numbers = |i: &Item| (i.id, (i.facts.seen, i.facts.swarm));
                self.there.extend(items.iter().map(numbers));
                Step::Add(items)
            }
            1 => {
                let these = self.some(5).into_iter();
                let these: Vec<_> = these
                    .map(|id| Sighting {
                        id,
                        // No other step and no torrent has this one
                        seen: NOW + 1 + n,
                        swarm: self.rng.below(16),
                    })
                    .collect();
                let numbers = |s: &Sighting| (s.id, (s.seen, s.swarm));
                self.there.extend(these.iter().map(numbers));
                Step::Sight(these)
            }
            _ => {
                let gone: Vec<_> = self.some(2).into_iter().collect();
                self.there.retain(|id, _| !gone.contains(id));
                Step::Delete(gone)
            }
        })
    }
}

/// Works until somebody kills it.
pub fn crash(p: &Place) -> R<()> {
    let mut db = p.open()?;
    let from = db.next()?;
    let mut out = std::io::stdout();
    writeln!(out, "{from}")?;
    out.flush()?;
    let mut work = Work::new(from, p.batches(from, u64::MAX, FEW)?);
    let mut n = 0;
    while let Some(step) = work.next() {
        match step {
            Step::Add(items) => db.add(&items)?,
            Step::Sight(these) => db.sight(&these)?,
            Step::Delete(ids) => db.delete(&ids)?,
        }
        n += 1;
        writeln!(out, "{n}")?;
        out.flush()?;
        // Not a multiple of 3, so that it comes after each kind of step
        if n % (TO_INDEX as u64 + 1) == 0 {
            db.index()?;
        }
    }
    Err("nobody killed it before the torrents ran out".into())
}

/// Where a killed process began, and how many steps it said were done.
#[derive(Clone, Copy, Default, Debug)]
pub struct Said {
    pub from: u64,
    pub steps: u64,
}

/// Starts a [`crash`], lets it work and kills it.
pub fn kill(mut crash: std::process::Command, rng: &mut Rng) -> R<Said> {
    let mut child = crash.stdout(std::process::Stdio::piped()).spawn()?;
    let mut lines = std::io::BufReader::new(child.stdout.take().ok_or("no pipe")?).lines();
    let from = lines.next().ok_or("it did not start")??.parse()?;
    let mut steps = 0;
    while steps < LEAST {
        steps = lines.next().ok_or("it ended by itself")??.parse()?;
    }
    std::thread::sleep(Duration::from_millis(rng.from(100, 1_500)));
    child.kill()?;
    // One that ended by itself has a code of its own: see `main`
    let killed = if cfg!(windows) { Some(1) } else { None };
    if child.wait()?.code() != killed {
        return Err("it ended by itself before it was killed".into());
    }
    // Everything it said before it died was on the disk
    for line in lines {
        steps = line?.parse()?;
    }
    Ok(Said { from, steps })
}

#[derive(Serialize, Deserialize)]
pub struct Recover {
    pub open_ms: f64,
    pub steps: u64,
}

pub fn recover(p: &Place, said: Said) -> R<Recover> {
    let start = Instant::now();
    let mut db = p.open()?;
    drop(db.searcher()?);
    let open_ms = ms(start);
    // That the index has what the store has, and that the store has this
    db.check()?;
    let found = db.numbers(said.from)?;
    let mut work = Work::new(said.from, p.batches(said.from, u64::MAX, FEW)?);
    for _ in 0..said.steps {
        work.next().ok_or("too few torrents")?;
    }
    // One commit can be on the disk without having been told
    if found != work.there && (work.next().is_none() || found != work.there) {
        let wrong = work.there.iter().filter(|(id, n)| found.get(id) != Some(n));
        return Err(format!(
            "{} torrents of {} are not as {} steps left them, and {} are there",
            wrong.count(),
            work.there.len(),
            said.steps,
            found.len()
        )
        .into());
    }
    Ok(Recover {
        open_ms,
        steps: said.steps,
    })
}

#[cfg(test)]
mod tests;
