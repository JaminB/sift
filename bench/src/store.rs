//! The store of Sift itself (issue #35), and the dictionary it compresses file lists with.

use crate::{
    Options, R,
    generate::{NOW, Shape},
    measure,
    parts::ms,
    words::Rng,
};
use sift_core::{
    identity::{Identity, LARGE, MAX_FILES_KNOWN, Print},
    record::Record,
    testkit,
};
use sift_store::records::{
    Backend, BackendError, FileBackend, Not, Opener, Sighting, Store, make, renew,
};
use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

/// Lists the dictionary is trained with, and the most that is taken of one.
const SAMPLES: u64 = 20_000;
const OF_ONE: usize = 16 << 10;
const DICTIONARY: usize = 16 << 10;

/// Writes the dictionary of `crates/sift-store/src/records/paths.dict`: trained with the file lists of invented torrents
/// (see `generate.rs`), and with nothing else. The same bytes come out each time.
pub fn dictionary(to: &Path) -> R<()> {
    let shape = Shape {
        seed: 35,
        count: SAMPLES,
        unique: 0.05,
        mean: 33.0,
    };
    let lists: Vec<_> = (0..SAMPLES)
        .map(|n| {
            let mut list = sound(&shape, n).to_store().expect("a sound record").list;
            list.truncate(OF_ONE);
            list
        })
        .collect();
    // How others would do, on torrents that none was trained with
    let fresh = Shape { seed: 36, ..shape };
    let fresh: Vec<_> = (0..5_000)
        .filter_map(|n| sound(&fresh, n).to_store())
        .map(|s| s.list)
        .collect();
    let plain: usize = fresh.iter().map(Vec::len).sum();
    println!("a list has {} bytes", plain / fresh.len());
    for size in [0, DICTIONARY, 32 << 10, 64 << 10, 112 << 10] {
        let dictionary = match size {
            0 => Vec::new(),
            size => zstd::dict::from_samples(&lists, size)?,
        };
        for level in [1, 3, 9] {
            let mut zip = zstd::bulk::Compressor::with_dictionary(level, &dictionary)?;
            let start = Instant::now();
            let mut sum = 0;
            for list in &fresh {
                sum += zip.compress(list)?.len().min(list.len());
            }
            let (each, us) = (sum / fresh.len(), ms(start) * 1e3 / fresh.len() as f64);
            println!("dictionary of {size}, level {level}: {each} bytes, {us:.0} us");
        }
        if size == DICTIONARY {
            std::fs::write(to, dictionary)?;
        }
    }
    Ok(())
}

/// A torrent as Sift would store it. Its files have the identities that `generate.rs` guesses at.
fn sound(shape: &Shape, n: u64) -> Record {
    let (mut r, of, _) = shape.record(n);
    if r.single {
        // Such a torrent has the name of its file
        let file = &mut r.files[0];
        let name = file.path.rsplit('/').next().unwrap_or_default().to_owned();
        file.path.clone_from(&name);
        let one = testkit::torrent(&name, std::mem::take(&mut r.files));
        r = Record {
            hashes: r.hashes,
            piece_length: r.piece_length,
            piece_count: r.piece_count,
            dict_size: r.dict_size,
            single: true,
            ..one
        };
    }
    let mut rng = Rng::new(shape.seed ^ 0x4944, of);
    let most = if rng.chance(0.2) { MAX_FILES_KNOWN } else { 1 };
    for (n, f) in r.files.iter().enumerate() {
        if f.length >= LARGE && r.identities.len() < most {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&rng.next().to_le_bytes());
            id[8..].copy_from_slice(&rng.next().to_le_bytes());
            let id = Print::V1(id);
            r.identities.push(Identity { file: n as u32, id });
            if r.single && f.length <= r.piece_length {
                // Its one piece is the whole file
                let id = Print::Sha1(r.hashes.key().0);
                r.identities.push(Identity { file: 0, id });
            }
        }
    }
    if !r.single {
        // Behind each file, as clients make them that pad at all, or files with an identity would share a piece
        r.padding = r.files.len() as u32;
        r.piece_count = (r.derived.total + u64::from(r.padding)).div_ceil(r.piece_length);
        r.dict_size = (r.dict_size + 60 * r.padding).min(16 << 20);
    }
    r
}

/// A file that counts what is written to it, and that stops hearing of anything when its process is "killed".
#[derive(Debug, Clone)]
struct Counted(Arc<(FileBackend, AtomicU64, AtomicU64, AtomicBool)>);

impl Counted {
    fn open(at: &Path) -> std::io::Result<Self> {
        let mut open = std::fs::OpenOptions::new();
        let file = open
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(at)?;
        Ok(Self(Arc::new((
            FileBackend::new(file),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicBool::new(false),
        ))))
    }

    fn dead(&self) -> bool {
        self.0.3.load(Relaxed)
    }
}

type Out<T> = Result<T, BackendError>;

impl Backend for Counted {
    fn len(&self) -> Out<u64> {
        self.0.0.len()
    }
    fn read(&self, at: u64, out: &mut [u8]) -> Out<()> {
        self.0.0.read(at, out)
    }
    fn set_len(&self, len: u64) -> Out<()> {
        if self.dead() {
            return Ok(());
        }
        self.0.0.set_len(len)
    }
    fn sync_data(&self) -> Out<()> {
        self.0.2.fetch_add(1, Relaxed);
        self.0.0.sync_data()
    }
    fn write(&self, at: u64, data: &[u8]) -> Out<()> {
        if self.dead() {
            return Ok(());
        }
        self.0.1.fetch_add(data.len() as u64, Relaxed);
        self.0.0.write(at, data)
    }
    fn close(&self) -> Out<()> {
        self.0.0.close()
    }
}

const HEARD: Sighting = Sighting {
    times: 1,
    nodes: 1,
    peers: Some(20),
};

fn memory() -> f64 {
    let mut s = sysinfo::System::new();
    let own = sysinfo::get_current_pid().expect("a process");
    s.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[own]), true);
    s.process(own).map_or(0, |p| p.memory()) as f64 / 1048576.0
}

/// The tables of the store and what each takes a torrent.
fn tables(at: &Path, count: u64) -> R<()> {
    use redb::{ReadableDatabase as _, ReadableTableMetadata as _, TableDefinition as T};
    let db = redb::Database::builder()
        .set_cache_size(16 << 20)
        .open(at)?;
    let tx = db.begin_read()?;
    let all = [
        (
            "hashes",
            tx.open_table(T::<&[u8; 20], u64>::new("hashes"))?.stats()?,
        ),
        (
            "records",
            tx.open_table(T::<u64, &[u8]>::new("records"))?.stats()?,
        ),
        (
            "lists",
            tx.open_table(T::<u64, &[u8]>::new("lists"))?.stats()?,
        ),
        (
            "seen",
            tx.open_table(T::<u64, &[u8]>::new("seen"))?.stats()?,
        ),
        (
            "titles",
            tx.open_table(T::<&[u8; 24], ()>::new("titles"))?.stats()?,
        ),
        (
            "prints",
            tx.open_table(T::<&[u8; 25], bool>::new("prints"))?
                .stats()?,
        ),
    ];
    for (name, s) in all {
        let each = |n: u64| n / count;
        let whole = s.stored_bytes() + s.metadata_bytes() + s.fragmented_bytes();
        println!(
            "  {name}: put in {}, takes {}",
            each(s.stored_bytes()),
            each(whole)
        );
    }
    Ok(())
}

fn of_redb(at: &Path) -> R<(u64, u64)> {
    let db = redb::Database::builder()
        .set_cache_size(16 << 20)
        .open(at)?;
    let stats = db.begin_write()?.stats()?;
    Ok((
        stats.allocated_pages() * stats.page_size() as u64,
        stats.stored_bytes(),
    ))
}

/// Prints; nothing is judged.
pub fn measure(o: &Options) -> R<()> {
    let count = o.count;
    let shape = Shape { count, ..o.shape };
    std::fs::create_dir_all(&o.data)?;
    let (at, copy) = (o.data.join("store.redb"), o.data.join("copy.redb"));
    for f in [&at, &copy] {
        let _ = std::fs::remove_file(f);
    }
    make(Box::new(Counted::open(&at)?), 1)?;
    let now = Arc::new(Mutex::new(Counted::open(&at)?));
    let opener = |at: &Path, now: &Arc<Mutex<Counted>>| -> Opener {
        let (at, now) = (at.to_owned(), now.clone());
        Box::new(move || {
            let disk = Counted::open(&at)?;
            *now.lock().expect("no panic") = disk.clone();
            Ok(Box::new(disk))
        })
    };
    let written = || now.lock().expect("no panic").0.1.load(Relaxed);
    println!("memory before: {:.0} MiB", memory());
    let mut store = Store::open(opener(&at, &now))?;
    let start = Instant::now();
    let (mut adding, mut storing) = (0.0, 0.0);
    let (mut hashes, mut unsound) = (Vec::new(), 0);
    let threads = 4;
    for chunk in (0..count).step_by(8_000) {
        measure::room(&o.data, o.floor * measure::GB)?;
        let of = |t: u64| (chunk..count.min(chunk + 8_000)).filter(move |n| n % threads == t);
        let made: Vec<Vec<Record>> = std::thread::scope(|s| {
            let all: Vec<_> = (0..threads)
                .map(|t| s.spawn(move || of(t).map(|n| sound(&shape, n)).collect()))
                .collect();
            all.into_iter()
                .map(|t| t.join().expect("no panic"))
                .collect()
        });
        let (start, before) = (Instant::now(), storing);
        let mut save = |store: &mut Store| -> R<()> {
            let start = Instant::now();
            store.commit()?;
            storing += start.elapsed().as_secs_f64();
            Ok(())
        };
        for r in made.iter().flatten() {
            let mut taken = store.add(r, HEARD, NOW);
            if taken == Err(Not::Full) {
                save(&mut store)?;
                taken = store.add(r, HEARD, NOW);
            }
            match taken {
                Ok(()) => hashes.push(r.hashes.key()),
                // Some of the largest: more pieces than a dict of 16 MiB has room for
                Err(_) => unsound += 1,
            }
        }
        save(&mut store)?;
        adding += start.elapsed().as_secs_f64() - (storing - before);
    }
    println!("{unsound} could not be torrents and were left out");
    let count = hashes.len() as u64;
    println!(
        "loaded {count} in {:.0} s, of which packing {adding:.0} s and storing {:.0} s; memory {:.0} MiB",
        start.elapsed().as_secs_f64(),
        storing,
        memory()
    );
    let used = |s: &Store| -> R<u64> { Ok(s.shelf().snapshot()?.used()?) };
    let each = |n: u64| n as f64 / count as f64;
    let said = used(&store)?;
    drop(store);
    tables(&at, count)?;
    let (pages, stored) = of_redb(&at)?;
    let long = std::fs::metadata(&at)?.len();
    println!(
        "bytes a torrent: put in {:.0}, in use {:.0}, as Sift counts {:.0}, file {:.0}",
        each(stored),
        each(pages),
        each(said),
        each(long)
    );

    let start = Instant::now();
    let mut store = Store::open(opener(&at, &now))?;
    println!(
        "opened after a clean end in {:.0} ms; memory {:.0} MiB",
        ms(start),
        memory()
    );
    // As a crawl: 50 torrents and 200 sightings in 10 s
    let more = Shape {
        seed: shape.seed + 1,
        ..shape
    };
    let mut rng = Rng::new(1, 1);
    let (before, mut times) = (written(), Vec::new());
    for n in 0..40 {
        for m in 0..50 {
            let _ = store.add(&sound(&more, n * 50 + m), HEARD, NOW);
        }
        for _ in 0..200 {
            let one = hashes[rng.below(hashes.len() as u64) as usize];
            store.sight(one, HEARD, NOW).expect("room");
        }
        let start = Instant::now();
        store.commit()?;
        times.push(ms(start));
    }
    times.sort_by(f64::total_cmp);
    println!(
        "a commit of 50 torrents and 200 sightings: {:.0} ms, at worst {:.0} and {:.0}, {:.0} KB written",
        times[20],
        times[39],
        times[38],
        (written() - before) as f64 / 40e3
    );
    let (before, start) = (written(), Instant::now());
    for one in &hashes[..20] {
        store.sight(*one, HEARD, NOW).expect("room");
        store.commit()?;
    }
    println!(
        "a commit of one sighting: {:.0} ms, {:.0} KB",
        ms(start) / 20.0,
        (written() - before) as f64 / 20e3
    );

    let snapshot = store.shelf().snapshot()?;
    let start = Instant::now();
    for _ in 0..2_000 {
        let one = hashes[rng.below(hashes.len() as u64) as usize];
        let id = snapshot.id(&one)?.expect("there");
        snapshot.record(id)?.expect("there");
    }
    println!("a record by its hash: {:.0} us", ms(start) / 2.0);
    let start = Instant::now();
    let known = snapshot.known([rng.next(), rng.next()])?;
    let (head, bits) = known.pieces();
    let bytes = head.len() + bits.map(<[u8]>::len).sum::<usize>();
    println!(
        "the filter for the crawler: {:.1} MB in {:.0} ms; memory {:.0} MiB",
        bytes as f64 / 1e6,
        ms(start),
        memory()
    );
    assert!(hashes.iter().all(|h| known.holds(h)));
    drop((snapshot, known));

    now.lock().expect("no panic").0.3.store(true, Relaxed);
    drop(store);
    let start = Instant::now();
    let mut store = Store::open(opener(&at, &now))?;
    println!("opened after a kill in {:.0} ms", ms(start));

    let start = Instant::now();
    for h in hashes.iter().step_by(10) {
        store.delete(*h);
        if store.waits() && rng.below(1_000) == 0 {
            store.commit()?;
        }
    }
    store.commit()?;
    println!("deleted a tenth in {:.0} s", start.elapsed().as_secs_f64());
    let said = used(&store)?;
    drop(store);
    let (pages, _) = of_redb(&at)?;
    println!(
        "bytes in use {:.0} MB, as Sift counts {:.0} MB",
        pages as f64 / 1e6,
        said as f64 / 1e6
    );
    let start = Instant::now();
    renew(
        Box::new(Counted::open(&at)?),
        Box::new(Counted::open(&copy)?),
    )?;
    println!(
        "written anew in {:.0} s; memory {:.0} MiB; file {:.0} MB, was {:.0} MB",
        start.elapsed().as_secs_f64(),
        memory(),
        std::fs::metadata(&copy)?.len() as f64 / 1e6,
        std::fs::metadata(&at)?.len() as f64 / 1e6
    );
    let (pages, _) = of_redb(&copy)?;
    println!("bytes in use {:.0} MB", pages as f64 / 1e6);
    for f in [&at, &copy] {
        std::fs::remove_file(f)?;
    }
    Ok(())
}
