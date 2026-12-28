//! What the marks of others cost the index (SPEC 5.3): a store in which nearly every torrent claims one program, so that a
//! single film that comes or goes changes the marks of them all, and rounds that tell the index of them. The keeper commits
//! three times for each time that the index follows.

use crate::{
    Options, R,
    crowd::{Maker, film},
    generate::{NOW, Shape},
    index::{mapped, open_store, own_memory, watched},
    measure,
    parts::ms,
    store::{HEARD, sound},
    words::Rng,
};
use sift_core::{
    identity::{Identity, Print},
    record::Record,
    testkit,
};
use sift_store::{
    index::{Index, Writer},
    records::{FileBackend, Id, Not, Store, make},
};
use std::{path::Path, time::Instant};

/// Of the program that nearly all have, and of one that as many have as are told of at once.
const ALL: u8 = 201;
const FEW: u8 = 202;
const ONE_OF: u64 = 120;
/// Commits of the store until the index looks again: every 10 s and every 30 s.
const COMMITS: u32 = 3;

/// The torrent `n` with its largest file made a program under a name that is none of media, and with pieces so short that
/// the file has an identity.
fn carrier(shape: &Shape, n: u64) -> Record {
    let r = sound(shape, n);
    let largest = r.derived.largest as usize;
    let mut files = r.files.clone();
    let path = &mut files[largest].path;
    if let Some((stem, _)) = path.rsplit_once('.') {
        *path = format!("{stem}.exe");
    }
    let words: Vec<_> = r
        .name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty() && !w.contains(|c: char| c.is_numeric()))
        .take(3)
        .collect();
    let program = if n.is_multiple_of(ONE_OF) { FEW } else { ALL };
    let mut identities = r.identities.clone();
    identities.retain(|i| i.file as usize != largest);
    identities.push(Identity {
        file: largest as u32,
        id: Print::V1([program; 16]),
    });
    identities.sort_by_key(|i| i.file);
    let piece = (r.files[largest].length / 4).max(1 << 14);
    let piece = r.piece_length.min(1 << piece.ilog2());
    // Behind each file, as in `sound`
    let padding = files.len() as u32;
    let pieces = (r.derived.total + u64::from(padding)).div_ceil(piece);
    Record {
        hashes: r.hashes,
        piece_length: piece,
        padding,
        piece_count: pieces,
        dict_size: r.dict_size.max(20 * pieces as u32 + 1_000),
        identities,
        ..testkit::torrent(&format!("{} Tool", words.join(" ")), files)
    }
}

fn add(store: &mut Store, r: &Record) -> R<bool> {
    let mut taken = store.add(r, HEARD, NOW);
    if taken == Err(Not::Full) {
        store.commit()?;
        taken = store.add(r, HEARD, NOW);
    }
    Ok(taken.is_ok())
}

/// The fifth film of a program, which makes the campaign.
struct Fifth(Record, bool);

impl Fifth {
    fn new(store: &mut Store, maker: &mut Maker, program: u8) -> R<Self> {
        let mut fake = |n| maker.torrent(&film(n), &[(9, Some(program))], false, false);
        for n in 0..4 {
            assert!(add(store, &fake(n))?);
        }
        Ok(Self(fake(4), false))
    }

    fn turn(&mut self, store: &mut Store) -> R<()> {
        self.1 = !self.1;
        if self.1 {
            assert!(add(store, &self.0)?);
        } else {
            store.delete(self.0.hashes.key());
        }
        Ok(())
    }
}

struct Bench<'a> {
    store: Store,
    writer: Writer,
    dir: &'a Path,
    /// Torrents of the usual crawl that goes on.
    more: Shape,
    next: u64,
    crawl: bool,
}

impl Bench<'_> {
    /// The index follows so many times, with `work` before each commit of the store.
    fn go(&mut self, what: &str, times: usize, mut work: impl FnMut(&mut Store) -> R<()>) -> R<()> {
        let (mut all, mut told, mut changed, mut most, mut files) = (vec![], 0, 0, 0, 0);
        let mut rng = Rng::new(7, self.next);
        for _ in 0..times {
            let since = self.store.shelf().snapshot()?.mark()?;
            for _ in 0..COMMITS {
                if self.crawl {
                    for _ in 0..50 {
                        add(&mut self.store, &sound(&self.more, self.next))?;
                        self.next += 1;
                    }
                    for _ in 0..200 {
                        let one = sound(&self.more, rng.below(self.next)).hashes.key();
                        let _ = self.store.sight(one, HEARD, NOW);
                    }
                }
                work(&mut self.store)?;
                self.store.commit()?;
            }
            let shelf = self.store.shelf();
            let ids = shelf.snapshot()?.changed(&since, None, usize::MAX)?;
            told += ids.ok_or("a store that is another one")?.len();
            let start = Instant::now();
            let done = self.writer.follow(&shelf, |_| true)?;
            all.push(ms(start));
            assert!(done.all && done.unreadable == 0);
            changed += done.changed;
            if let Some(mark) = done.mark {
                self.store.indexed(mark);
            }
            most = most.max(measure::size(self.dir)?);
            files = files.max(std::fs::read_dir(self.dir)?.count());
        }
        let sum: f64 = all.iter().sum();
        all.sort_by(f64::total_cmp);
        let count = self.store.shelf().snapshot()?.count()? as f64;
        println!(
            "  {what}: {times} times, told of {} each, {} indexed anew; {:.0} ms, at worst {:.0}; {:.3} ms for one told of; \
             folder {:.0} bytes a torrent, at most {:.0}, {files} files",
            told / times,
            changed / times as u64,
            all[times / 2],
            all[times - 1],
            sum / told.max(1) as f64,
            measure::size(self.dir)? as f64 / count,
            most as f64 / count,
        );
        Ok(())
    }

    /// Until the store has nothing more to tell.
    fn settle(&mut self) -> R<()> {
        while self.store.waits() {
            self.store.commit()?;
            let done = self.writer.follow(&self.store.shelf(), |_| true)?;
            if let Some(mark) = done.mark {
                self.store.indexed(mark);
            }
        }
        Ok(())
    }
}

pub fn measure(o: &Options) -> R<()> {
    let shape = Shape {
        count: o.count,
        ..o.shape
    };
    let (at, dir) = (o.data.join("store.redb"), o.data.join("index"));
    std::fs::create_dir_all(&dir)?;
    measure::room(&o.data, o.floor * measure::GB)?;
    let mut open = std::fs::File::options();
    let file = open.read(true).write(true).create_new(true).open(&at)?;
    make(Box::new(FileBackend::new(file)), 1)?;
    let mut store = open_store(&at)?;
    let mut carriers = 0;
    for n in 0..shape.count {
        if add(&mut store, &carrier(&shape, n))? {
            carriers += 1;
        } else {
            add(&mut store, &sound(&shape, n))?;
        }
    }
    let mut maker = Maker(1 << 40);
    let mut all = Fifth::new(&mut store, &mut maker, ALL)?;
    let mut few = Fifth::new(&mut store, &mut maker, FEW)?;
    while store.waits() {
        store.commit()?;
    }
    let count = store.shelf().snapshot()?.ids(Id(0), usize::MAX)?.len() as u64;
    println!("torrents: {count}, of which {carriers} claim one of two programs");
    let index = Index::make(mapped(&dir)?)?;
    let mut writer = Writer::new(&index)?;
    let start = Instant::now();
    let done = writer.follow(&store.shelf(), |_| true)?;
    println!("index made in {:.1} s", ms(start) / 1e3);
    store.indexed(done.mark.ok_or("nothing to index")?);
    let mut b = Bench {
        store,
        writer,
        dir: &dir,
        more: Shape {
            seed: shape.seed + 1,
            count: u64::MAX,
            ..shape
        },
        next: 1,
        crawl: false,
    };
    b.settle()?;
    std::thread::sleep(std::time::Duration::from_secs(5));
    println!(
        "  {:.0} bytes a torrent",
        measure::size(&dir)? as f64 / count as f64
    );
    // How often the index follows until a round has been at all
    let whole = (count as usize).div_ceil(2_000 * COMMITS as usize) + 1;
    let (done, memory, _) = watched(&dir, || -> R<()> {
        b.crawl = true;
        b.go("a crawl, no round", 10, |_| Ok(()))?;
        b.go("a round that changes no mark", whole, |s| {
            all.turn(s)?;
            all.turn(s)
        })?;
        b.crawl = false;
        b.settle()?;
        b.go("the same without a crawl", whole, |s| {
            all.turn(s)?;
            all.turn(s)
        })?;
        b.settle()?;
        for pass in 1..=8 {
            all.turn(&mut b.store)?;
            b.go(&format!("round {pass} that changes all"), whole, |_| Ok(()))?;
            b.settle()?;
        }
        b.crawl = true;
        for pass in 1..=4 {
            all.turn(&mut b.store)?;
            let what = format!("round {pass} that changes all, 1,000 more at once, and a crawl");
            b.go(&what, whole, |s| few.turn(s))?;
        }
        b.settle()
    });
    done?;
    println!(
        "  own memory at most {memory:.0} MiB, now {:.0}",
        own_memory()
    );
    std::thread::sleep(std::time::Duration::from_secs(5));
    let count = b.store.shelf().snapshot()?.count()?;
    println!(
        "  {:.0} bytes a torrent in the end",
        measure::size(&dir)? as f64 / count as f64
    );
    // The index says what the store does
    let s = b.store.shelf().snapshot()?;
    let wrong = index.look(|searcher, _| {
        let (mut wrong, mut n) = (0, 0);
        for segment in searcher.segment_readers() {
            let (ids, scores) = (
                segment.fast_fields().u64("id")?,
                segment.fast_fields().u64("score")?,
            );
            for doc in segment.doc_ids_alive() {
                let id = Id(ids.first(doc).unwrap_or(u64::MAX));
                let now = s.risk(id).ok().flatten().map(|r| u64::from(r.score()));
                wrong += u64::from(now != scores.first(doc));
                n += 1;
            }
        }
        assert_eq!(n, count);
        Ok(wrong)
    })?;
    println!("  {wrong} of {count} have another score than the store says");
    drop((s, index, b));
    std::fs::remove_dir_all(&dir)?;
    std::fs::remove_file(&at)?;
    Ok(())
}
