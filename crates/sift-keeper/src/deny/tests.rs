use super::*;
use crate::files::tests::{Dir, loosen};
use sift_store::deny::{BATCH, PERIOD, View};
use sift_wire::id::InfoHash;
use std::{
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

const FRESH: [u8; 32] = [7; 32];

fn day(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000 + n * 86_400)
}

fn mark(n: u32) -> Mark {
    let mut hash = [0; 20];
    hash[..4].copy_from_slice(&n.to_be_bytes());
    Mark::of(&InstallKey::new(FRESH), &InfoHash(hash))
}

fn data(dir: &Dir) -> Arc<Data> {
    Arc::new(Data::open(&dir.0).unwrap())
}

/// This day, after so many seconds of running.
fn at(n: u64, running: u64) -> Now {
    Now {
        wall: day(n) + Duration::from_secs(running),
        running: Duration::from_secs(running),
    }
}

fn secs_of(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// As at a start.
fn start_at(data: &Arc<Data>, now: Now) -> Result<(Deny, Vec<Event>), Error> {
    let key = install_key(data, now.wall, FRESH)?;
    Deny::open(data.clone(), key, 100, now)
}

fn start(data: &Arc<Data>) -> Result<Deny, Error> {
    start_at(data, at(0, 0)).map(|(deny, _)| deny)
}

/// Commits on this day until its time counts.
fn an_hour_on(deny: &mut Deny, n: u64, running: &mut u64) {
    for _ in 0..2 {
        deny.commit(at(n, *running)).unwrap();
        *running += 3600;
    }
}

fn list(dir: &Dir) -> PathBuf {
    dir.0.join("deny.bin")
}

/// Where what the log would say does not matter.
fn add(deny: &mut Deny, n: u32) {
    let _ = deny.add(&mark(n));
}

fn all_there(deny: &Deny, mut which: std::ops::Range<u32>) -> bool {
    which.all(|n| deny.holds(&mark(n)))
}

#[test]
fn a_first_start_makes_both_files_and_the_next_reads_them() {
    let dir = Dir::new("deny-first");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    assert_eq!(dir.names(), ["deny.bin", "install.key", "sift.lock"]);
    assert_eq!(deny.add(&mark(1)), None);
    assert!(deny.holds(&mark(1)) && !deny.holds(&mark(2)));
    deny.commit(at(0, 0)).unwrap();
    drop(deny);
    // The key that is there is taken, not the new one
    let key = install_key(&data, day(0), [8; 32]).unwrap();
    assert_eq!(key.key, InstallKey::new(FRESH));
    assert!(!key.made);
    let deny = start(&data).unwrap();
    assert!(deny.holds(&mark(1)) && !deny.holds(&mark(2)));
}

#[test]
fn a_mark_is_durable_after_the_commit_and_not_before() {
    let dir = Dir::new("deny-commit");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    assert_eq!(deny.add(&mark(1)), None);
    deny.commit(at(0, 0)).unwrap();
    let len = fs::metadata(list(&dir)).unwrap().len();
    assert_eq!(deny.add(&mark(2)), None);
    assert!(!start(&data).unwrap().holds(&mark(2)));
    deny.commit(at(0, 0)).unwrap();
    assert!(all_there(&start(&data).unwrap(), 1..3));
    // In place, so no space is needed
    assert_eq!(fs::metadata(list(&dir)).unwrap().len(), len);
}

/// Through full slots, and more at once than there are slots.
#[test]
fn the_file_is_written_anew_when_the_slots_are_full() {
    let dir = Dir::new("deny-anew");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    let len = || fs::metadata(list(&dir)).unwrap().len();
    let small = len();
    let (a, b) = (SLOTS as u32 - 5, SLOTS as u32 + 5);
    (0..a).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    assert_eq!(len(), small);
    (a..b).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    assert!(len() > small && all_there(&start(&data).unwrap(), 0..b));
    let c = b + SLOTS as u32 + 10;
    (b..c).for_each(|n| add(&mut deny, n));
    assert!(deny.pending.is_empty() && deny.slots.is_none());
    deny.commit(at(0, 0)).unwrap();
    assert!(all_there(&start(&data).unwrap(), 0..c));
}

#[test]
fn a_new_generation_is_written_at_once() {
    let dir = Dir::new("deny-age");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    assert_eq!(deny.add(&mark(1)), None);
    let period = PERIOD / 86_400;
    let mut running = 0;
    let changed = || fs::metadata(list(&dir)).unwrap().modified().unwrap();
    for n in 1..=3 {
        an_hour_on(&mut deny, n * period, &mut running);
        // Not at the next, which has nothing to do
        let before = changed();
        deny.commit(at(n * period, running)).unwrap();
        assert_eq!(before, changed());
    }
    assert!(start(&data).unwrap().holds(&mark(1)));
    an_hour_on(&mut deny, 4 * period, &mut running);
    assert!(!start(&data).unwrap().holds(&mark(1)));
}

/// A machine whose battery is empty: each start has the date of its firmware or one far ahead, and the network corrects it.
#[test]
fn a_clock_that_jumps_at_every_start_ends_no_generation() {
    let dir = Dir::new("deny-jumps");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    assert_eq!(deny.add(&mark(1)), None);
    deny.commit(at(0, 0)).unwrap();
    drop(deny);
    let firmware = Now {
        // In May 2026
        wall: UNIX_EPOCH + secs_of(1_780_000_000),
        running: secs_of(0),
    };
    for wrong in [firmware, at(4000, 0)] {
        for n in 0..6 {
            let (mut deny, events) = start_at(&data, wrong).unwrap();
            assert_eq!(events, []);
            assert_eq!(deny.add(&mark(10 + n)), None);
            deny.commit(at(1, 30)).unwrap();
            deny.commit(at(1, 3629)).unwrap();
            assert!(deny.holds(&mark(1)));
            // An hour of the right time, in which 90 days have not passed
            deny.commit(at(1, 3700)).unwrap();
        }
    }
    // Back and forth within one run
    let mut deny = start(&data).unwrap();
    for n in 1..20 {
        deny.commit(at(n % 2 * 4000, n * 3000)).unwrap();
    }
    drop(deny);
    // Were a generation gone each time, three more would have ended it. None was, so all four are needed
    let mut deny = start(&data).unwrap();
    let mut running = 0;
    for n in 1..=3 {
        an_hour_on(&mut deny, n * 91, &mut running);
        assert!(deny.holds(&mark(1)), "{n}");
    }
    an_hour_on(&mut deny, 4 * 91, &mut running);
    assert!(!deny.holds(&mark(1)));
}

#[test]
fn marks_wait_ten_seconds_to_be_written_together() {
    let dir = Dir::new("deny-tick");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    let saved = |n| start(&data).unwrap().holds(&mark(n));
    assert_eq!(deny.add(&mark(1)), None);
    deny.tick(at(0, 9)).unwrap();
    assert!(!saved(1));
    deny.tick(at(0, 10)).unwrap();
    assert!(saved(1));
    assert_eq!(deny.add(&mark(2)), None);
    deny.tick(at(0, 19)).unwrap();
    assert!(!saved(2));
    // Full slots do not wait
    (10..11 + SLOTS as u32).for_each(|n| add(&mut deny, n));
    deny.tick(at(0, 19)).unwrap();
    assert!(saved(2));
}

/// Sift starts, and says that marks are gone.
#[test]
fn a_start_tells_what_is_missing() {
    let dir = Dir::new("deny-events");
    let data = data(&dir);
    let events = || start_at(&data, at(0, 0)).unwrap().1;
    // A first start misses nothing
    assert_eq!(events(), []);
    assert_eq!(events(), []);
    fs::remove_file(list(&dir)).unwrap();
    assert_eq!(events(), [Event::DenyMissing]);
    assert_eq!(events(), []);

    let mut deny = start(&data).unwrap();
    for n in 0..3 {
        assert_eq!(deny.add(&mark(n)), None);
        deny.commit(at(0, 0)).unwrap();
    }
    drop(deny);
    let good = fs::read(list(&dir)).unwrap();
    let slots = good.len() - SLOTS * 24;
    let zeroed = |from: usize| {
        let mut bad = good.clone();
        bad[slots + from..].fill(0);
        fs::write(list(&dir), &bad).unwrap();
    };
    zeroed(2 * 24 + 5);
    assert_eq!(events(), [Event::DenyCutOff]);
    // Mended
    assert_eq!(events(), []);
    zeroed(24);
    assert_eq!(events(), [Event::DenyLost]);
    assert_eq!(events(), []);
    assert!(start(&data).unwrap().holds(&mark(0)));
}

#[test]
fn a_list_that_cannot_be_written_stops_the_start() {
    let dir = Dir::new("deny-read-only");
    let data = data(&dir);
    // A first start that cannot make its list
    fs::create_dir_all(dir.0.join("deny.bin.tmp").join("plum")).unwrap();
    assert!(matches!(start(&data), Err(Error::Io("deny.bin", _))));
    fs::remove_dir_all(dir.0.join("deny.bin.tmp")).unwrap();
    drop(start(&data).unwrap());

    let writable = fs::metadata(list(&dir)).unwrap().permissions();
    let mut locked = writable.clone();
    locked.set_readonly(true);
    fs::set_permissions(list(&dir), locked).unwrap();
    let failed = start(&data);
    fs::set_permissions(list(&dir), writable).unwrap();
    assert!(matches!(failed, Err(Error::Io("deny.bin", _))));
    assert!(start(&data).is_ok());
}

/// No test sees whether bytes reached the disk, so this one looks at the source.
#[test]
fn marks_are_synced() {
    let source = include_str!("../deny.rs");
    assert!(source.contains("&self.pending, &mut file, File::sync_data)"));
    // What a killed keeper wrote, before anything counts it as safe
    let open = source.find("file.sync_data()").unwrap();
    assert!(open < source.find("deny.commit(now)?").unwrap());
}

/// SPEC 4.9: every one of these stops the crawler, changes nothing on the disk and never counts as an empty list.
#[test]
fn a_list_that_cannot_be_read_stops_sift() {
    let dir = Dir::new("deny-closed");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    (0..1000).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    drop(deny);
    let good = fs::read(list(&dir)).unwrap();
    let damaged = Error::Unreadable("deny.bin");
    let flipped = |at: usize| {
        let mut bad = good.clone();
        bad[at] ^= 1;
        bad
    };
    for (bad, error) in [
        (Vec::new(), &damaged),
        (vec![0; good.len()], &damaged),
        (good[..good.len() / 2].to_vec(), &damaged),
        (good[..good.len() - 1].to_vec(), &damaged),
        (flipped(33), &damaged),
        (flipped(20), &Error::OtherKey("deny.bin")),
    ] {
        fs::write(list(&dir), &bad).unwrap();
        assert_eq!(&start(&data).unwrap_err(), error);
        assert!(fs::read(list(&dir)).unwrap() == bad);
    }
    fs::remove_file(list(&dir)).unwrap();
    fs::create_dir(list(&dir)).unwrap();
    assert_eq!(start(&data).unwrap_err(), damaged);
    fs::remove_dir(list(&dir)).unwrap();
    fs::write(list(&dir), &good).unwrap();
    assert!(all_there(&start(&data).unwrap(), 0..1000));
    assert_eq!(dir.names(), ["deny.bin", "install.key", "sift.lock"]);
}

#[test]
fn a_key_that_is_gone_or_wrong_stops_sift() {
    let dir = Dir::new("deny-key");
    let data = data(&dir);
    drop(start(&data).unwrap());
    let key = dir.0.join("install.key");
    let good = fs::read(&key).unwrap();
    let list_before = fs::read(list(&dir)).unwrap();

    fs::remove_file(&key).unwrap();
    assert_eq!(start(&data).unwrap_err(), Error::KeyGone("deny.bin"));
    assert_eq!(dir.names(), ["deny.bin", "sift.lock"]);

    let put = |bytes: &[u8]| {
        let _ = fs::remove_file(&key);
        let mut file = sift_sys::owner_only::create(&key).unwrap();
        file.write_all(bytes).unwrap();
    };
    put(&[8; 32]);
    let other = Error::OtherKey("deny.bin");
    assert_eq!(start(&data).unwrap_err(), other);
    assert!(other.to_string().contains("Put that key back"));
    put(&good[..31]);
    assert_eq!(start(&data).unwrap_err(), Error::Unreadable("install.key"));
    put(&good);
    loosen(&key);
    assert_eq!(start(&data).unwrap_err(), Error::Loose("install.key"));
    put(&good);
    assert!(start(&data).is_ok());
    assert_eq!(fs::read(list(&dir)).unwrap(), list_before);
}

/// Cut off in the slots: the next start keeps the rest and leaves a file without the gap.
#[test]
fn a_write_that_was_cut_off_is_mended_at_the_next_start() {
    let dir = Dir::new("deny-torn");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    (0..BATCH as u32).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    (300..303).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    drop(deny);
    let mut torn = fs::read(list(&dir)).unwrap();
    let end = torn.iter().rposition(|b| *b != 0).unwrap();
    torn[end - 30..=end].fill(0);
    fs::write(list(&dir), &torn).unwrap();
    let deny = start(&data).unwrap();
    assert!(all_there(&deny, 0..BATCH as u32) && deny.holds(&mark(300)));
    assert!(!deny.holds(&mark(302)));
    drop(deny);
    let mended = fs::read(list(&dir)).unwrap();
    assert_ne!(mended.len(), torn.len());
    assert!(all_there(&start(&data).unwrap(), 0..BATCH as u32));
}

/// What is in memory is whole, so a file that was changed or removed meanwhile is written anew.
#[test]
fn a_file_swapped_while_running_costs_no_mark() {
    let dir = Dir::new("deny-swapped");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    let old = fs::read(list(&dir)).unwrap();
    // Written anew, so that the old one is another file
    (0..=SLOTS as u32).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    let mut next = SLOTS as u32 + 1;
    let mut check = |deny: &mut Deny| {
        assert_eq!(deny.add(&mark(next)), None);
        deny.commit(at(0, 0)).unwrap();
        next += 1;
        assert!(all_there(&start(&data).unwrap(), 0..next));
    };
    fs::write(list(&dir), &old).unwrap();
    check(&mut deny);
    fs::write(list(&dir), "plum").unwrap();
    check(&mut deny);
    fs::remove_file(list(&dir)).unwrap();
    check(&mut deny);
}

/// A folder in the way stands for a disk that takes no more: neither slots nor a new file can be written.
#[test]
fn marks_that_could_not_be_saved_are_kept_and_tried_again() {
    let dir = Dir::new("deny-full");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    fs::remove_file(list(&dir)).unwrap();
    fs::create_dir(list(&dir)).unwrap();
    assert_eq!(deny.add(&mark(1)), None);
    for _ in 0..2 {
        let failed = deny.commit(at(0, 0));
        assert!(matches!(failed, Err(Error::Io("deny.bin", _))));
    }
    assert_eq!(deny.add(&mark(2)), None);
    assert!(all_there(&deny, 1..3));
    fs::remove_dir(list(&dir)).unwrap();
    deny.commit(at(0, 0)).unwrap();
    assert!(all_there(&start(&data).unwrap(), 1..3));
}

/// However long the disk does not work, what waits is in the set and nowhere else, and that has an end.
#[test]
fn marks_that_wait_for_the_disk_take_no_more_memory() {
    let dir = Dir::new("deny-waiting");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    fs::remove_file(list(&dir)).unwrap();
    fs::create_dir(list(&dir)).unwrap();
    add(&mut deny, 0);
    assert!(deny.commit(at(0, 0)).is_err());
    let marks = 2 * SLOTS as u32;
    (0..marks).for_each(|n| add(&mut deny, n));
    assert_eq!(deny.pending.len(), 0);
    assert!(all_there(&deny, 0..marks));
    fs::remove_dir(list(&dir)).unwrap();
    assert_eq!(deny.tick(at(0, 4)), Ok(false));
    assert_eq!(deny.tick(at(0, 5)), Ok(true));
    assert!(all_there(&start(&data).unwrap(), 0..marks));
}

/// A list that others hold for a moment, on Windows, and what is left of a write that was cut off.
#[test]
fn an_old_temporary_file_is_in_nobodys_way() {
    let dir = Dir::new("deny-tmp");
    let data = data(&dir);
    drop(start(&data).unwrap());
    fs::write(dir.0.join("deny.bin.tmp"), "plum").unwrap();
    let mut deny = start(&data).unwrap();
    (0..=SLOTS as u32).for_each(|n| add(&mut deny, n));
    deny.commit(at(0, 0)).unwrap();
    assert_eq!(dir.names(), ["deny.bin", "install.key", "sift.lock"]);
}

#[test]
fn the_crawler_gets_a_copy_with_everything_in_it() {
    let dir = Dir::new("deny-copy");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    (0..5).for_each(|n| add(&mut deny, n));
    let mut bytes = Vec::new();
    // Before any commit too
    deny.pieces().iter().for_each(|p| bytes.extend(p));
    let mut view = View::read(&bytes[..], &InstallKey::new(FRESH)).unwrap();
    assert!((0..5).all(|n| view.holds(&mark(n))));
    view.learn(&mark(5));
    assert!(view.holds(&mark(5)) && !deny.holds(&mark(5)));
    // The file's bytes do as well
    let file = fs::read(list(&dir)).unwrap();
    assert!(View::read(&file[..], &InstallKey::new(FRESH)).is_ok());
}

/// A list whose newest generation says it is full. Built byte by byte, so this holds the format too.
fn full_list() -> Vec<u8> {
    let key = InstallKey::new(FRESH);
    let mut bytes = b"sift deny.bin 1\n".to_vec();
    bytes.extend(&key.seal("sift deny.bin: the key it was made with", &[])[..16]);
    bytes.push(1);
    bytes.extend(secs(day(0)).to_le_bytes());
    bytes.push(3);
    for entries in [1u64 << 20, 2 << 20, 4 << 20] {
        bytes.extend(entries.to_le_bytes());
    }
    bytes.resize(bytes.len() + (14 << 20), 0);
    let seal = key.seal("sift deny.bin: all of it but the slots", &[&bytes]);
    bytes.extend(seal);
    let count = [0; 8];
    bytes.extend(count);
    let label = "sift deny.bin: how many slots were filled";
    bytes.extend(&key.seal(label, &[&seal, &count])[..8]);
    bytes.resize(bytes.len() + SLOTS * 24, 0);
    bytes
}

#[test]
fn a_full_list_takes_only_marks_of_the_keepers_own() {
    let dir = Dir::new("deny-full-list");
    let data = data(&dir);
    install_key(&data, day(0), FRESH).unwrap();
    fs::write(list(&dir), full_list()).unwrap();
    let mut deny = start(&data).unwrap();
    let running = secs_of;
    assert_eq!(deny.refused(&mark(1), running(0)), Some(Event::DenyFull));
    assert_eq!(deny.refused(&mark(1), running(3599)), None);
    assert_eq!(deny.refused(&mark(1), running(3600)), Some(Event::DenyFull));
    // Once, and not for a mark that was there
    assert_eq!(deny.add(&mark(2)), Some(Event::DenyCrowded));
    assert_eq!(deny.add(&mark(2)), None);
    assert_eq!(deny.add(&mark(3)), None);
    assert!(!deny.holds(&mark(1)) && deny.holds(&mark(2)) && deny.holds(&mark(3)));
    // Until the next generation
    an_hour_on(&mut deny, 90, &mut 0);
    assert_eq!(deny.refused(&mark(1), running(3601)), None);
    assert!(all_there(&deny, 1..4) && !deny.crowded);
}

#[test]
fn why_a_mark_is_not_taken() {
    let mut hour = Quota::new(1, 3600);
    assert_eq!(not_taken(true, &mut hour, 0), Some(Event::DenyFull));
    assert_eq!(not_taken(false, &mut hour, 0), None);
    assert_eq!(not_taken(false, &mut hour, 0), Some(Event::DenyTooFast));
}

/// Never over the limit of an hour, and still far more than a filter should bring.
#[test]
fn many_marks_in_a_day_are_told_once() {
    let dir = Dir::new("deny-daily");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    let mut told = Vec::new();
    for hour in 0..48u32 {
        // 12 hours of 100 are the most that is not told
        for n in 0..60 {
            let event = deny.refused(&mark(hour * 60 + n), secs_of(u64::from(hour) * 3600));
            told.extend(event.map(|e| (hour, n, e)));
        }
    }
    let many = Event::DenyMany;
    assert_eq!(told, [(20, 0, many), (44, 0, many)]);
}

/// A crawler that was taken over sends marks as fast as it can.
#[test]
fn the_crawler_adds_so_many_marks_an_hour() {
    let dir = Dir::new("deny-hourly");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    let later = secs_of;
    assert!((0..100).all(|n| deny.refused(&mark(n), later(n.into())).is_none()));
    // One that is held already does not count
    assert_eq!(deny.refused(&mark(5), later(200)), None);
    assert_eq!(
        deny.refused(&mark(100), later(200)),
        Some(Event::DenyTooFast)
    );
    // Said once
    assert_eq!(deny.refused(&mark(101), later(200)), None);
    assert!(all_there(&deny, 0..100));
    assert!(!deny.holds(&mark(100)) && !deny.holds(&mark(101)));
    // The keeper's own are not held back
    assert_eq!(deny.add(&mark(102)), None);
    assert!(deny.holds(&mark(102)));
    assert_eq!(deny.refused(&mark(100), later(3600)), None);
    assert!(deny.holds(&mark(100)));
    assert!((200..299).all(|n| deny.refused(&mark(n), later(3600)).is_none()));
    let again = deny.refused(&mark(300), later(3600));
    assert_eq!(again, Some(Event::DenyTooFast));
}

#[test]
fn nothing_is_shown() {
    let dir = Dir::new("deny-debug");
    let data = data(&dir);
    let mut deny = start(&data).unwrap();
    assert_eq!(deny.add(&mark(1)), None);
    assert_eq!(format!("{deny:?}"), "Deny");
}

/// The numbers in issue #33: `cargo test --release -p sift-keeper -- --ignored --nocapture ten_million`.
/// In two generations, as one takes 7.3 million.
#[test]
#[ignore = "a measurement"]
fn ten_million() {
    const N: u32 = 10_000_000;
    let dir = Dir::new("deny-ten-million");
    let data = data(&dir);
    let timed = |what: &str, f: &mut dyn FnMut()| {
        let start = Instant::now();
        f();
        println!("{what}: {:?}", start.elapsed());
    };
    let mut deny = start(&data).unwrap();
    timed("10 million marks computed and added", &mut || {
        (0..N / 2).for_each(|n| add(&mut deny, n));
        assert!(deny.set.age(secs(day(90))));
        (N / 2..N).for_each(|n| add(&mut deny, n));
    });
    timed("written anew", &mut || deny.commit(at(90, 0)).unwrap());
    timed("100 commits of 5 marks", &mut || {
        for n in 0..500 {
            assert_eq!(deny.add(&mark(N + n)), None);
            if n % 5 == 4 {
                deny.commit(at(90, 0)).unwrap();
            }
        }
    });
    drop(deny);
    println!("file: {} bytes", fs::metadata(list(&dir)).unwrap().len());
    let mut deny = None;
    timed("read at a start", &mut || {
        deny = Some(start(&data).unwrap())
    });
    let deny = deny.unwrap();
    let pieces = deny.pieces();
    let mut bytes = Vec::new();
    timed("copied for the crawler", &mut || {
        pieces.iter().for_each(|p| bytes.extend(p));
    });
    let mut view = None;
    timed("read by the crawler", &mut || {
        view = View::read(&bytes[..], &InstallKey::new(FRESH)).ok();
    });
    let view = view.unwrap();
    let marks: Vec<_> = (0..4_000_000).map(|n| mark(N - 2_000_000 + n)).collect();
    let mut held = 0;
    timed("2 million look-ups of marks that are in it", &mut || {
        held = marks[..2_000_000].iter().filter(|m| view.holds(m)).count();
    });
    assert_eq!(held, 2_000_000);
    timed("2 million look-ups of others", &mut || {
        held = marks[2_000_500..].iter().filter(|m| view.holds(m)).count();
    });
    println!("wrongly held: {held} of 1,999,500");
}
