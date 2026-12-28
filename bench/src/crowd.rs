//! What marking across torrents costs a write (SPEC 5.3), on the store that `store.rs` has filled: the worst torrents that a
//! stranger can make for it, a title that thousands have, and a mark that a hundred thousand stored copies get at once.

use crate::{R, generate::NOW, measure::GB, parts::ms};
use sift_core::{
    code::Beside,
    identity::{Identity, Print},
    record::{Attributes, File, Hashes, Record, V2Hash},
    testkit,
};
use sift_store::records::{Id, Mark, Not, Sighting, Store};
use sift_wire::id::InfoHash;
use std::{path::Path, time::Instant};

const PIECE: u64 = 1 << 18;
/// The programs of the worst torrents.
const PROGRAMS: u8 = 64;
const COPIES: u64 = 100_000;

/// Makes torrents, each with a hash of its own.
pub struct Maker(pub u64);

impl Maker {
    /// `files` have a length in pieces and what their identities are made of, if they have any. With `ragged` each ends
    /// within a piece, so a hybrid does not show its v1 half and is counted in one group more.
    pub fn torrent(
        &mut self,
        name: &str,
        files: &[(u64, Option<u8>)],
        hybrid: bool,
        ragged: bool,
    ) -> Record {
        self.0 += 1;
        let made = (0..).zip(files).map(|(n, (pieces, program))| File {
            path: format!("{n}.{}", if program.is_some() { "exe" } else { "mkv" }),
            length: pieces * PIECE - u64::from(ragged),
            attributes: Attributes::default(),
            oddities: Default::default(),
            beside: Beside::Same,
        });
        let mut r = testkit::torrent(name, made.collect());
        let mut hash = [9; 32];
        hash[..8].copy_from_slice(&self.0.to_le_bytes());
        let v1 = InfoHash(*hash.first_chunk().expect("20 of 32 bytes"));
        hash[31] = 1;
        hash[8] = 1;
        r.hashes = if hybrid {
            Hashes::Hybrid(v1, V2Hash(hash))
        } else {
            Hashes::V1(v1)
        };
        r.piece_length = PIECE;
        r.padding = if ragged { files.len() as u32 } else { 0 };
        r.piece_count = files.iter().map(|(pieces, _)| pieces).sum();
        r.dict_size = 1 << 20;
        for (file, (_, program)) in (0..).zip(files) {
            let Some(program) = program else {
                // Every file of a hybrid that can keep an identity has one
                continue;
            };
            let mut add = |id| r.identities.push(Identity { file, id });
            add(Print::V1([*program; 16]));
            if hybrid {
                add(Print::V2([*program; 16]));
            }
        }
        r
    }
}

pub fn film(n: u64) -> String {
    let word: String = n.to_string().bytes().map(|b| char::from(b + 49)).collect();
    format!("Glass {word} Road 2011 1080p BluRay x264")
}

const HEARD: Sighting = Sighting {
    times: 1,
    nodes: 1,
    peers: None,
};

fn add(store: &mut Store, r: &Record) -> R<()> {
    let mut taken = store.add(r, HEARD, NOW);
    if taken == Err(Not::Full) {
        store.commit()?;
        taken = store.add(r, HEARD, NOW);
    }
    taken.map_err(|_| "a torrent that the store does not take".into())
}

/// Commits of 50 such torrents each: the one in the middle and the longest.
fn commits(store: &mut Store, times: usize, mut of: impl FnMut() -> Record) -> R<(f64, f64)> {
    let mut all = Vec::new();
    for _ in 0..times {
        for _ in 0..50 {
            add(store, &of())?;
        }
        let start = Instant::now();
        store.commit()?;
        all.push(ms(start));
    }
    all.sort_by(f64::total_cmp);
    Ok((all[times / 2], all[times - 1]))
}

fn settle(store: &mut Store) -> R<u32> {
    let mut commits = 0;
    while store.waits() {
        store.commit()?;
        commits += 1;
    }
    Ok(commits)
}

fn next(store: &Store) -> R<(Mark, Id)> {
    let mark = store.shelf().snapshot()?.mark()?;
    Ok((mark, mark.next()))
}

pub fn measure(store: &mut Store, data: &Path, floor: u64) -> R<()> {
    crate::measure::room(data, floor * GB)?;
    let mut maker = Maker(1 << 40);
    println!("marking:");

    // Torrents of 64 programs that nobody else has, as a yardstick for the same 64 below
    let own: Vec<_> = (0..PROGRAMS).map(|p| (1, Some(p + 100))).collect();
    let mut n = 0;
    let (middle, worst) = commits(store, 20, || {
        n += 1;
        maker.torrent(&format!("Quill {n}"), &own, true, true)
    })?;
    println!("  50 torrents of 64 programs, no campaign: {middle:.0} ms, at worst {worst:.0}");

    // Each of 64 other programs is a campaign, and lies beside something in more than 20 torrents
    for program in 0..PROGRAMS {
        for title in 0..5 {
            let r = maker.torrent(&film(title), &[(1, Some(program))], true, true);
            add(store, &r)?;
        }
    }
    let all: Vec<_> = (0..PROGRAMS).map(|p| (1, Some(p))).collect();
    for title in 0..30 {
        add(store, &maker.torrent(&film(title), &all, true, true))?;
    }
    settle(store)?;
    let (_, first) = next(store)?;
    let (middle, worst) = commits(store, 20, || maker.torrent(&film(3), &all, true, true))?;
    println!("  50 torrents of 64 programs, each a campaign: {middle:.0} ms, at worst {worst:.0}");
    let s = store.shelf().snapshot()?;
    let start = Instant::now();
    for id in 0..200 {
        s.risk(Id(first.0 + id))?.ok_or("a torrent that is gone")?;
    }
    println!("  the signals of such a torrent: {:.0} us", ms(start) * 5.0);
    // Those that are there, read once before, so both are timed with the same pages at hand
    let mut others = Vec::new();
    for id in (0..first.0).step_by((first.0 / 2_000).max(1) as usize) {
        if s.record(Id(id))?.is_some() {
            others.push(Id(id));
        }
    }
    let start = Instant::now();
    for id in &others {
        s.risk(*id)?;
    }
    println!(
        "  of one of {} others: {:.0} us",
        others.len(),
        ms(start) * 1e3 / others.len() as f64
    );
    let start = Instant::now();
    for id in &others {
        s.record(*id)?;
    }
    println!(
        "  reading it alone: {:.0} us",
        ms(start) * 1e3 / others.len() as f64
    );
    drop(s);

    // A title with 3,000 torrents, of which some hold a program
    let mut n = 0;
    let mut of_one = || {
        n += 1;
        let program = (n % 3 == 0).then_some((1, Some(200)));
        let files: Vec<_> = [(900, None)].into_iter().chain(program).collect();
        maker.torrent(&film(77), &files, false, false)
    };
    for _ in 0..3_000 {
        add(store, &of_one())?;
    }
    settle(store)?;
    let (middle, worst) = commits(store, 20, &mut of_one)?;
    println!("  50 torrents of a title that 3,000 have: {middle:.0} ms, at worst {worst:.0}");

    // A program that many have, and then five films
    let start = Instant::now();
    for n in 0..COPIES {
        let r = maker.torrent(&format!("Tool {n}"), &[(9, Some(201))], false, false);
        add(store, &r)?;
    }
    settle(store)?;
    println!(
        "  {COPIES} copies of one program put in: {:.0} s",
        start.elapsed().as_secs_f64()
    );
    let (mark, _) = next(store)?;
    for n in 0..5 {
        add(
            store,
            &maker.torrent(&film(n), &[(9, Some(201))], false, false),
        )?;
    }
    let start = Instant::now();
    store.commit()?;
    let first = ms(start);
    let mut told = store.shelf().snapshot()?.changed(&mark, None, usize::MAX)?;
    let at_once = told.take().map_or(0, |ids| ids.len());
    let start = Instant::now();
    let more = settle(store)?;
    let whole = store.shelf().snapshot()?.changed(&mark, None, usize::MAX)?;
    println!(
        "  they become a campaign: {first:.0} ms for the commit, which tells an index of {at_once}; {more} more of {:.0} ms \
         until it was told of {}",
        ms(start) / f64::from(more.max(1)),
        whole.map_or(0, |ids| ids.len())
    );
    Ok(())
}
