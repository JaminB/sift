//! The search index of Sift itself (issue #36), made out of a store and kept up with it.

use crate::{
    Options, R,
    generate::{NOW, Shape},
    measure,
    parts::ms,
    store::{HEARD, sound},
    words::{Rng, Script, word},
};
use sift_store::{
    index::{Index, Writer, asks, check, words},
    records::{FileBackend, Id, Not, Shelf, Store, make},
};
use std::{
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};
use tantivy::{
    DocAddress,
    collector::{Count, TopDocs},
    directory::MmapDirectory,
    query::{BooleanQuery, Query},
};

/// What this process has for itself alone, in MiB: files that are mapped are not in it.
pub fn own_memory() -> f64 {
    let mut s = sysinfo::System::new();
    let own = sysinfo::get_current_pid().expect("a process");
    s.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[own]), true);
    s.process(own)
        .map_or(0, |p| measure::own(p.virtual_memory())) as f64
        / 1048576.0
}

/// The most of it, and of the bytes in the folder, while this works.
pub fn watched<T>(dir: &Path, work: impl FnOnce() -> T) -> (T, f64, u64) {
    let (done, memory, bytes) = (AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0));
    /// Also when the work panics, or the process would never end.
    struct End<'a>(&'a AtomicBool);
    impl Drop for End<'_> {
        fn drop(&mut self) {
            self.0.store(true, Relaxed);
        }
    }
    std::thread::scope(|s| {
        let end = End(&done);
        s.spawn(|| {
            while !done.load(Relaxed) {
                memory.fetch_max(own_memory() as u64, Relaxed);
                bytes.fetch_max(measure::size(dir).unwrap_or(0), Relaxed);
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let out = work();
        drop(end);
        (out, memory.load(Relaxed) as f64, bytes.load(Relaxed))
    })
}

pub fn open_store(at: &Path) -> R<Store> {
    let at = at.to_owned();
    let open = move || {
        let file = std::fs::File::options().read(true).write(true).open(&at)?;
        Ok(Box::new(FileBackend::new(file)) as Box<_>)
    };
    Ok(Store::open(Box::new(open))?)
}

fn fill(o: &Options, at: &Path, shape: &Shape) -> R<Store> {
    let mut open = std::fs::File::options();
    let file = open.read(true).write(true).create_new(true).open(at)?;
    make(Box::new(FileBackend::new(file)), 1)?;
    let mut store = open_store(at)?;
    for n in 0..shape.count {
        let r = sound(shape, n);
        if store.add(&r, HEARD, NOW) == Err(Not::Full) {
            measure::room(&o.data, o.floor * measure::GB)?;
            store.commit()?;
            let _ = store.add(&r, HEARD, NOW);
        }
    }
    store.commit()?;
    Ok(store)
}

pub fn mapped(dir: &Path) -> R<Box<MmapDirectory>> {
    Ok(Box::new(MmapDirectory::open(dir)?))
}

fn follow(writer: &mut Writer, shelf: &Shelf) -> R<()> {
    loop {
        let done = writer.follow(shelf, |_| true)?;
        assert!(done.all && done.unreadable == 0);
        if !done.later {
            return Ok(());
        }
    }
}

/// Middle, and the slowest but one in twenty, of a page of 25 by when it was first seen, with the number of all that match.
fn ask(index: &Index, texts: &[String]) -> R<(f64, f64, f64)> {
    let (mut times, mut hits) = (Vec::new(), 0);
    for text in texts {
        let start = Instant::now();
        hits += index.look(|searcher, fields| {
            let anywhere = |asked: &words::Asked| {
                let each = [fields.name, fields.paths].map(|f| asks(f, asked));
                Box::new(BooleanQuery::union(each.into())) as Box<dyn Query>
            };
            let asked = match text.strip_suffix('*') {
                Some(start) => vec![words::Asked::Start(start.to_owned())],
                None => words::asked(text),
            };
            let all = asked.iter().map(anywhere).collect();
            let page =
                TopDocs::with_limit(25).order_by_fast_field::<u64>("first", tantivy::Order::Desc);
            let both = (page, Count);
            let (page, count): (Vec<(Option<u64>, DocAddress)>, usize) =
                searcher.search(&BooleanQuery::intersection(all), &both)?;
            assert!(page.len() == count.min(25));
            Ok(count)
        })?;
        times.push(ms(start));
    }
    times.sort_by(f64::total_cmp);
    let n = times.len();
    Ok((
        times[n / 2],
        times[(n * 19 / 20).min(n - 1)],
        hits as f64 / n as f64,
    ))
}

fn questions(index: &Index, when: &str) -> R<()> {
    let one = |from: u64| (from..from + 40).map(|n| word(Script::Latin, n)).collect();
    let two = (0..40).map(|n| word(Script::Latin, n) + " " + &word(Script::Latin, 3 * n + 50));
    let asked: [(&str, Vec<String>); 5] = [
        ("common words", one(0)),
        ("rare words", one(100_000)),
        ("two words", two.collect()),
        ("Han", (0..40).map(|n| word(Script::Han, n)).collect()),
        (
            "start of a word",
            one(0)
                .iter()
                .map(|w: &String| w[..3].to_owned() + "*")
                .collect(),
        ),
    ];
    for (what, texts) in asked {
        let (middle, slow, hits) = ask(index, &texts)?;
        println!("  {when}, {what}: {middle:.2} ms, 95% within {slow:.2}; {hits:.0} hits");
    }
    Ok(())
}

pub fn measure(o: &Options) -> R<()> {
    let count = o.count;
    let shape = Shape { count, ..o.shape };
    let (at, dir) = (o.data.join("store.redb"), o.data.join("index"));
    std::fs::create_dir_all(&dir)?;
    let start = Instant::now();
    let mut store = fill(o, &at, &shape)?;
    println!("store filled in {:.0} s", start.elapsed().as_secs_f64());
    drop(store);
    store = open_store(&at)?;
    // Some of those asked for could not be torrents
    let there =
        |s: &Store| -> R<f64> { Ok(s.shelf().snapshot()?.ids(Id(0), usize::MAX)?.len() as f64) };
    let stored = there(&store)?;
    println!("torrents: {stored}");
    let each = |n: u64| n as f64 / stored;
    println!(
        "store: {:.0} bytes a torrent",
        each(std::fs::metadata(&at)?.len())
    );

    let before = own_memory();
    let start = Instant::now();
    let (made, most, room) = watched(&dir, || -> R<(Index, Writer)> {
        let index = Index::make(mapped(&dir)?)?;
        let mut writer = Writer::new(&index)?;
        follow(&mut writer, &store.shelf())?;
        println!("made in {:.0} s", start.elapsed().as_secs_f64());
        Ok((index, writer))
    });
    let (index, mut writer) = made?;
    println!(
        "  own memory at most {:.0} MiB, before {before:.0}; folder at most {:.0} bytes a torrent",
        most,
        each(room)
    );
    // Until nothing is merged any more
    let mut last = 0;
    loop {
        std::thread::sleep(Duration::from_secs(3));
        let now = measure::size(&dir)?;
        if std::mem::replace(&mut last, now) == now {
            break;
        }
    }
    println!("index: {:.0} bytes a torrent, as it is", each(last));
    for (kind, bytes) in measure::kinds(&dir)? {
        println!("  {kind}: {:.0}", each(bytes));
    }
    questions(&index, "alone")?;

    // 30 s of a crawl: 5 torrents and 20 sightings a second
    let more = Shape {
        seed: shape.seed + 1,
        ..shape
    };
    let mut rng = Rng::new(1, 1);
    let mut times = Vec::new();
    for n in 0..20 {
        for m in 0..150 {
            let _ = store.add(&sound(&more, n * 150 + m), HEARD, NOW);
        }
        for _ in 0..600 {
            let one = sound(&shape, rng.below(count)).hashes.key();
            let _ = store.sight(one, HEARD, NOW + n * 86_400);
        }
        store.commit()?;
        let start = Instant::now();
        follow(&mut writer, &store.shelf())?;
        times.push(ms(start));
        let mark = store.shelf().snapshot()?.mark()?;
        store.indexed(mark);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "a commit of 150 torrents and 600 sightings: {:.0} ms, at worst {:.0}",
        times[10], times[19]
    );

    // A tenth is seen again after more than a day: half of all segments are written anew
    for n in (0..count).step_by(10) {
        let one = sound(&shape, n).hashes.key();
        if store.sight(one, HEARD, NOW + 40 * 86_400) == Err(Not::Full) {
            store.commit()?;
            let _ = store.sight(one, HEARD, NOW + 40 * 86_400);
        }
    }
    store.commit()?;
    let busy = AtomicBool::new(true);
    let shelf = store.shelf();
    let start = Instant::now();
    std::thread::scope(|s| -> R<()> {
        let work = s.spawn(|| {
            let done = follow(&mut writer, &shelf).map_err(|e| e.to_string());
            busy.store(false, Relaxed);
            done
        });
        questions(&index, "while it writes and merges")?;
        println!("  still at it when asked: {}", busy.load(Relaxed));
        Ok(work.join().expect("no panic")?)
    })?;
    println!(
        "took over {} seen again in {:.0} s",
        count / 10,
        start.elapsed().as_secs_f64()
    );

    store.delete(sound(&shape, 3).hashes.key());
    store.commit()?;
    follow(&mut writer, &store.shelf())?;
    // The crawl above brought more
    let stored = there(&store)?;
    let each = |n: u64| n as f64 / stored;
    let start = Instant::now();
    let (done, most, room) = watched(&dir, || writer.purge(&store.shelf()));
    println!(
        "purge: {} in {:.0} s, own memory at most {most:.0} MiB, folder at most {:.0} bytes a torrent, then {:.0}",
        done?,
        start.elapsed().as_secs_f64(),
        each(room),
        each(measure::size(&dir)?)
    );
    questions(&index, "after the purge")?;
    drop((index, writer, store));
    // What only reads, in a process of its own
    let me = std::env::current_exe()?;
    let data = o.data.as_os_str();
    let out = std::process::Command::new(me)
        .arg("index-read")
        .arg("--data")
        .arg(data)
        .status()?;
    assert!(out.success());
    std::fs::remove_dir_all(&dir)?;
    std::fs::remove_file(&at)?;
    Ok(())
}

pub fn read(o: &Options) -> R<()> {
    let dir = o.data.join("index");
    let before = own_memory();
    let start = Instant::now();
    check(mapped(&dir)?, || true)?;
    println!("read through in {:.1} s", start.elapsed().as_secs_f64());
    let start = Instant::now();
    let index = Index::open(mapped(&dir)?)?;
    let opened = ms(start);
    println!(
        "opened in {opened:.0} ms; own memory {:.0} MiB, before {before:.0}",
        own_memory()
    );
    questions(&index, "reader")?;
    println!("own memory after that {:.0} MiB", own_memory());
    Ok(())
}
