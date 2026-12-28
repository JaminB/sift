use super::*;
use crate::files::tests::{Dir, loosen};
use sift_core::shape::{LONGER, Share, Table, Tally};
use std::{cell::RefCell, io};

/// Clocks that are set by hand, and what was logged.
#[derive(Default)]
struct Bench(Mutex<(u64, Vec<Event>)>);

impl Bench {
    fn said(&self) -> Vec<Event> {
        std::mem::take(&mut self.0.lock().unwrap().1)
    }
}

impl Around for Arc<Bench> {
    fn now(&self) -> Now {
        (**self).now()
    }
    fn log(&self, event: Event) {
        (**self).log(event);
    }
    fn failed(&self, why: Error) {
        (**self).failed(why);
    }
}

impl Around for Bench {
    fn now(&self) -> Now {
        now(self.0.lock().unwrap().0)
    }
    fn log(&self, event: Event) {
        self.0.lock().unwrap().1.push(event);
    }
    fn failed(&self, why: Error) {
        panic!("nothing depends on it: {why}");
    }
}

/// The hour in which the tests begin, the first of its day.
const FIRST: u32 = 500_016;
const TODAY: u32 = FIRST / 24;

fn now(running: u64) -> Now {
    Now {
        wall: at(FIRST) + Duration::from_secs(running),
        running: Duration::from_secs(running),
    }
}

fn at(hour: u32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::from(hour) * 3600)
}

fn snapshot(day: u32, count: u32) -> Snapshot {
    let mut tally = Tally::default();
    (0..count).for_each(|_| tally.add(Table::Reach, 9));
    tally.snapshot(day)
}

fn figures() -> Figures {
    Figures {
        hours: 7,
        seen: 1200,
        once: 300,
        live_at_least: [1300, 2500],
        coverage_at_most: Some(48),
        decided: Some(Share::About(20)),
        waits: Some([120, LONGER]),
    }
}

fn told(questions: u32) -> Waiting {
    let mut waiting = Waiting::default();
    waiting.hour(FIRST, |h| h.count(Counter::QueriesSent, questions));
    waiting.day(snapshot(TODAY, 10));
    waiting
}

/// The questions of the first hour, and the days.
fn there(data: &Data) -> (u64, Vec<u32>) {
    let disk = File::new(data).open().unwrap();
    let (days, hours) = shape::list(Box::new(disk)).unwrap();
    let hour = hours.get(&FIRST).copied().unwrap_or_default();
    (hour.counted(Counter::QueriesSent), days)
}

fn names(dir: &Dir) -> Vec<String> {
    let all = fs::read_dir(&dir.0).unwrap();
    let all = all.map(|f| f.unwrap().file_name().into_string().unwrap());
    let mut all: Vec<_> = all.filter(|n| n.starts_with("shape")).collect();
    all.sort();
    all
}

#[test]
fn what_was_told_is_in_the_file_at_the_end() {
    let dir = Dir::new("shape-end");
    let bench = Arc::new(Bench::default());
    for _ in 0..2 {
        // The directory is free again after each
        let data = Arc::new(Data::open(&dir.0).unwrap());
        let shapes = Shapes::default();
        let shut = shapes.start(data, bench.clone());
        shapes.count(Counter::QueriesSent, 1000, at(FIRST));
        shapes.figures(figures(), at(FIRST));
        shapes.kinds(Kinds::read([5, 10, 15]).unwrap(), at(FIRST));
        shapes.snapshot(snapshot(TODAY, 10), at(FIRST));
        // What was told last is here as it was told
        assert_eq!(shapes.latest(), Some(figures()));
        shapes.close();
        shapes.wait(Duration::from_secs(60));
        assert!(shapes.inside().over);
        drop(shut);
    }
    let data = Data::open(&dir.0).unwrap();
    // Two runs in one hour
    assert_eq!(there(&data), (2000, vec![TODAY]));
    let (_, hours) = shape::list(Box::new(File::new(&data).open().unwrap())).unwrap();
    assert_eq!(hours[&FIRST].kinds.unwrap().all(), [5, 10, 15]);
    assert_eq!(hours[&FIRST].coverage, Some(figures().into()));
    assert_eq!(bench.said(), []);
    assert_eq!(names(&dir), [NAME]);
}

/// Nobody waits for a thread that was never started, nor longer than allowed for one that hangs, as a disk can.
#[test]
fn waiting_has_an_end() {
    let shapes = Shapes::default();
    shapes.close();
    shapes.wait(Duration::from_secs(3600));

    let dir = Dir::new("shape-hangs");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let bench = Arc::new(Bench::default());
    let shapes = Shapes::default();
    // It asks for the time before it writes, and gets no answer
    let hangs = bench.0.lock().unwrap();
    let shut = shapes.start(data, bench.clone());
    let began = std::time::Instant::now();
    drop(shut);
    assert!(began.elapsed() < 10 * LAST);
    assert!(!shapes.inside().over);
    drop(hangs);
    shapes.wait(Duration::from_secs(60));
    assert!(shapes.inside().over);
}

/// A damaged file that another program holds for now is set aside later.
#[cfg(windows)]
#[test]
fn setting_aside_is_tried_again_until_it_goes_well() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = Dir::new("shape-held");
    let data = Data::open(&dir.0).unwrap();
    let bench = Bench::default();
    let mut file = File::new(&data);
    fs::write(&file.path, "").unwrap();
    drop(files::create_owned(&dir.0.join("plum"), NAME).unwrap());
    fs::rename(dir.0.join("plum"), &file.path).unwrap();
    // Everything but renaming goes
    let mut open = OpenOptions::new();
    let held = open.read(true).share_mode(3).open(&file.path).unwrap();
    assert!(!file.write(&told(1000), now(0), &bench));
    drop(held);
    assert!(file.write(&told(1000), now(0), &bench));
    let said = bench.said();
    let want = [Event::ShapeSetAside, Event::ShapeSavedAgain];
    assert!(matches!(said[0], Event::ShapeNotSaved(_)), "{said:?}");
    assert_eq!(said[1..], want);
}

/// SPEC 11: like the other files of the data directory, from the first byte on.
#[test]
fn the_file_is_the_owners_alone() {
    let dir = Dir::new("shape-owner");
    let data = Data::open(&dir.0).unwrap();
    let bench = Bench::default();
    let mut file = File::new(&data);
    // What was left half made is in the way of nobody
    fs::write(files::temporary(&file.path), "plum").unwrap();
    assert!(file.write(&told(1000), now(0), &bench));
    let opened = fs::File::open(&file.path).unwrap();
    assert!(owner_only::is(&opened).unwrap());
    drop(opened);
    loosen(&file.path);
    // Others could have read it and written into it: it is not used and not moved
    assert!(!file.write(&told(1000), now(0), &bench));
    let said = bench.said();
    assert!(matches!(said[..], [Event::ShapeNotSaved(_)]), "{said:?}");
    assert_eq!(names(&dir), [NAME]);
}

/// SPEC 10.4: a damaged one gets another name, and a new one is begun with what was to be written. Once in a run.
#[test]
fn a_damaged_file_is_set_aside_once() {
    let dir = Dir::new("shape-damaged");
    let data = Data::open(&dir.0).unwrap();
    let bench = Bench::default();
    let mut file = File::new(&data);
    let damage = || {
        let bytes = fs::read(dir.0.join(NAME)).unwrap();
        let half = &bytes[..bytes.len() / 2];
        // In place, so that it stays the owner's
        fs::write(dir.0.join(NAME), half).unwrap();
    };
    assert!(file.write(&told(1000), now(0), &bench));
    damage();
    assert!(file.write(&told(2000), now(0), &bench));
    assert_eq!(bench.said(), [Event::ShapeSetAside]);
    assert_eq!(there(&data), (2000, vec![TODAY]));
    let aside = format!("{NAME}.unusable-{}", u64::from(FIRST) * 3600);
    assert_eq!(names(&dir), [NAME, &aside]);
    damage();
    for _ in 0..3 {
        assert!(!file.write(&told(3000), now(0), &bench));
    }
    assert_eq!(bench.said().len(), 1);
    assert_eq!(names(&dir), [NAME, &aside]);
    // The next run
    assert!(File::new(&data).write(&told(3000), now(1), &bench));
    assert_eq!(bench.said(), [Event::ShapeSetAside]);
    assert_eq!(names(&dir).len(), 3);
}

/// A failure is told once, holds up nobody, and what waits is written when it is over.
#[test]
fn a_file_that_cannot_be_written_stops_nothing() {
    let dir = Dir::new("shape-blocked");
    let data = Data::open(&dir.0).unwrap();
    let bench = Bench::default();
    // A folder in its place
    fs::create_dir(dir.0.join(NAME)).unwrap();
    fs::write(dir.0.join(NAME).join("plum"), "").unwrap();
    let shapes = Shapes::default();
    shapes.count(Counter::QueriesSent, 1000, at(FIRST));
    shapes.snapshot(snapshot(TODAY, 10), at(FIRST));
    shapes.close();
    let blocked = RefCell::new(File::new(&data));
    blocked.borrow_mut().set_aside = true;
    for _ in 0..3 {
        let taken = shapes.inside().waiting.take(None);
        assert!(!taken.is_empty());
        assert!(!blocked.borrow_mut().write(&taken, now(0), &bench));
        shapes.count(Counter::QueriesSent, 1000, at(FIRST));
        shapes.inside().waiting.put_back(taken);
    }
    let said = bench.said();
    assert!(
        matches!(said[..], [Event::ShapeNotSaved(io::ErrorKind::Other)]),
        "{said:?}"
    );
    fs::remove_dir_all(dir.0.join(NAME)).unwrap();
    let taken = shapes.inside().waiting.take(None);
    assert!(blocked.borrow_mut().write(&taken, now(0), &bench));
    assert_eq!(bench.said(), [Event::ShapeSavedAgain]);
    assert_eq!(there(&data), (4000, vec![TODAY]));
}

/// The crawler can send without an end, and for any day. What is kept of it has a limit, and so has every number.
#[test]
fn what_waits_has_a_limit() {
    let shapes = Shapes::default();
    for hour in FIRST..FIRST + 100 {
        for _ in 0..500 {
            shapes.count(Counter::PeersTried, u32::MAX, at(hour));
        }
        shapes.snapshot(snapshot(hour / 24, 5), at(hour));
    }
    let taken = shapes.inside().waiting.take(None);
    assert_eq!(taken.hours.len(), HOURS);
    assert_eq!(*taken.hours.first_key_value().unwrap().0, FIRST + 52);
    let most = Counter::PeersTried.most_an_hour();
    assert!(
        taken
            .hours
            .values()
            .all(|h| h.counted(Counter::PeersTried) == most)
    );
    let days: Vec<_> = taken.days.iter().map(|d| d.day).collect();
    assert_eq!(days, [TODAY + 3, TODAY + 4]);
    // Only of today and of yesterday
    for (day, good) in [
        (0, false),
        (TODAY - 2, false),
        (TODAY - 1, true),
        (TODAY, true),
        (TODAY + 1, false),
        (u32::MAX, false),
    ] {
        let shapes = Shapes::default();
        shapes.snapshot(snapshot(day, 5), at(FIRST));
        assert_eq!(!shapes.inside().waiting.days.is_empty(), good, "{day}");
    }
}

#[test]
fn a_clock_that_was_never_set_puts_nothing_into_the_past() {
    let shapes = Shapes::default();
    for (hour, waits) in [(0, false), (CLOCK_IS_SET - 1, false), (CLOCK_IS_SET, true)] {
        shapes.count(Counter::PeersTried, 5, at(hour));
        shapes.figures(figures(), at(hour));
        shapes.snapshot(snapshot(hour / 24, 5), at(hour));
        let inside = shapes.inside();
        assert_eq!(!inside.waiting.hours.is_empty(), waits);
        assert_eq!(!inside.waiting.days.is_empty(), waits);
    }
}

/// An hour that goes on waits, or rounding would take something from it at each write.
#[test]
fn only_hours_that_are_over_are_taken_while_it_runs() {
    let mut waiting = told(1000);
    waiting.hour(FIRST + 1, |h| h.count(Counter::QueriesSent, 50));
    let taken = waiting.take(Some(FIRST + 1));
    assert_eq!(taken.hours.keys().collect::<Vec<_>>(), [&FIRST]);
    assert_eq!(taken.days.len(), 1);
    assert_eq!(waiting.hours.keys().collect::<Vec<_>>(), [&(FIRST + 1)]);
    // Put back, the later part counts
    let later = Kinds::read([5, 5, 5]);
    waiting.hour(FIRST, |h| {
        h.count(Counter::QueriesSent, 10);
        h.kinds = later;
    });
    waiting.day(snapshot(TODAY, 30));
    waiting.put_back(taken);
    assert_eq!(waiting.hours[&FIRST].counted(Counter::QueriesSent), 1010);
    assert_eq!(waiting.hours[&FIRST].kinds, later);
    assert!(waiting.days == [snapshot(TODAY, 30)]);
}
