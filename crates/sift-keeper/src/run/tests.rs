use super::*;
use crate::files::tests::{Dir, loosen};
use sift_store::deny::{MAX_BYTES, View};
use sift_sys::owner_only;
use sift_wire::id::InfoHash;
use std::{fs, io::Write, path::PathBuf};

fn secret(dir: &Dir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.0.join(name);
    let mut file = owner_only::create(&path).unwrap();
    file.write_all(bytes).unwrap();
    path
}

fn now() -> Now {
    Now {
        wall: SystemTime::now(),
        running: Duration::ZERO,
    }
}

fn desk(data: &Data) -> Desk {
    Desk::new(Log::open(data).unwrap(), Crawler::default().stopper())
}

fn mark(n: u32) -> Mark {
    let mut hash = [0; 20];
    hash[..4].copy_from_slice(&n.to_be_bytes());
    Mark::of(&InstallKey::new([7; 32]), &InfoHash(hash))
}

#[test]
fn the_pipe_takes_the_largest_set() {
    assert_eq!(Part::Denied.cap(), MAX_BYTES);
}

#[test]
fn what_the_crawler_refuses_is_saved_and_a_flood_is_told() {
    let dir = Dir::new("run-refused");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    secret(&dir, "install.key", &[7; 32]);
    let mut config = Config::default();
    // 90 marks an hour
    config.budget.queries = 1;
    let (_, deny, _) = start(&config, &data, now()).unwrap();
    let mut desk = desk(&data);
    // Without a set there is nowhere to put it
    desk.refused(mark(0));
    desk.with(|inside| inside.deny = deny);
    (0..92).for_each(|n| desk.refused(mark(n)));
    desk.finish();
    let (_, deny, events) = start(&config, &data, now()).unwrap();
    let deny = deny.unwrap();
    assert!((0..90).all(|n| deny.holds(&mark(n))) && !deny.holds(&mark(90)));
    assert_eq!(events, []);
    let text = fs::read_to_string(dir.0.join("sift.log")).unwrap();
    let said = Event::DenyTooFast.to_string();
    assert_eq!(text.lines().filter(|l| l.ends_with(&said)).count(), 1);
}

/// The crawler may send nothing more for a long time.
#[test]
fn marks_are_saved_while_the_crawler_is_silent() {
    let dir = Dir::new("run-silent");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    secret(&dir, "install.key", &[7; 32]);
    let (_, deny, _) = start(&Config::default(), &data, now()).unwrap();
    let mut desk = desk(&data);
    desk.with(|inside| {
        inside.deny = deny;
        inside.began = Instant::now().checked_sub(Duration::from_secs(20)).unwrap();
    });
    desk.refused(mark(1));
    let (done, wait) = mpsc::channel();
    let looking = desk.clone();
    let looks = thread::spawn(move || looking.save_until(&wait, Duration::from_millis(5)));
    let before = Instant::now();
    let saved = || {
        let bytes = fs::read(dir.0.join("deny.bin")).unwrap();
        let view = View::read(&bytes[..], &InstallKey::new([7; 32]));
        view.is_ok_and(|v| v.holds(&mark(1)))
    };
    while !saved() {
        assert!(before.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(5));
    }
    drop(done);
    looks.join().unwrap();
}

/// SPEC 4.9: fetching goes on only while refusals are remembered.
#[test]
fn refusals_that_cannot_be_saved_end_the_crawler() {
    let dir = Dir::new("run-not-saved");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    secret(&dir, "install.key", &[7; 32]);
    let (_, deny, _) = start(&Config::default(), &data, now()).unwrap();
    let crawler = Crawler::default();
    let mut desk = Desk::new(Log::open(&data).unwrap(), crawler.stopper());
    desk.with(|inside| inside.deny = deny);
    fs::remove_file(dir.0.join("deny.bin")).unwrap();
    fs::create_dir(dir.0.join("deny.bin")).unwrap();
    desk.refused(mark(1));
    // Not yet 10 s old
    desk.save(Deny::tick);
    assert!(!crawler.was_asked());
    desk.finish();
    desk.finish();
    assert!(crawler.was_asked());
    let failed = desk.with(|inside| inside.failed.take()).flatten();
    assert!(matches!(failed, Some(files::Error::Io("deny.bin", _))));
    let text = fs::read_to_string(dir.0.join("sift.log")).unwrap();
    assert_eq!(text.matches("deny.bin could not be saved").count(), 1);
}

#[test]
fn the_crawler_is_handed_the_key_the_tunnel_and_the_budgets() {
    let dir = Dir::new("start");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let (nothing, deny, events) = start(&Config::default(), &data, now()).unwrap();
    assert_eq!((nothing, events), (Start::default(), Vec::new()));
    assert!(deny.is_none());

    secret(&dir, "install.key", &[7; 32]);
    let mut config = Config {
        egress: Egress::WireGuard {
            config: secret(&dir, "tunnel.conf", b"invented"),
        },
        ..Config::default()
    };
    config.budget.queries = 3;
    let want = Settings {
        install_key: Some(InstallKey::new([7; 32])),
        tunnel: Some(b"invented".to_vec().into()),
        budget: config.budget,
    };
    let (given, deny, events) = start(&config, &data, now()).unwrap();
    assert_eq!(given.settings, want);
    // An empty set, not none, and the log says that there was no file
    let view = View::read(given.part(Part::Denied).unwrap(), &InstallKey::new([7; 32]));
    assert!(view.is_ok() && deny.is_some());
    assert_eq!(events, [Event::DenyMissing]);
    fs::write(dir.0.join("deny.bin"), "plum").unwrap();
    let damaged = start(&config, &data, now()).unwrap_err();
    assert_eq!(damaged, files::Error::Unreadable("deny.bin"));
}

/// SPEC 4.9: then there is no crawler.
#[test]
fn a_key_or_tunnel_that_cannot_be_used_ends_the_start() {
    let dir = Dir::new("no-start");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let config = Config {
        egress: Egress::WireGuard {
            config: dir.0.join("none.conf"),
        },
        ..Config::default()
    };
    assert!(start(&config, &data, now()).is_err());

    let key = secret(&dir, "install.key", &[7; 31]);
    let unreadable = start(&Config::default(), &data, now()).unwrap_err();
    assert_eq!(unreadable, files::Error::Unreadable("install.key"));
    loosen(&key);
    let loose = start(&Config::default(), &data, now()).unwrap_err();
    assert_eq!(loose, files::Error::Loose("install.key"));
}

#[test]
fn what_the_crawler_says_goes_to_the_log_and_so_does_how_it_ended() {
    let dir = Dir::new("run");
    let places = Places {
        config: dir.0.join("sift.toml"),
        data: dir.0.join("data"),
    };
    let program = dir.0.join("no-such-program");
    let ended = run(&places, Crawler::default(), &program, "x").unwrap_err();
    assert!(ended.to_string().contains("could not be started"));
    // This program, told to run no test, prints that it ran none. That is no message
    let program = std::env::current_exe().unwrap();
    let ended = run(&places, Crawler::default(), &program, "no-such-test").unwrap_err();
    assert!(ended.to_string().contains("no message"), "{ended}");

    let data = Data::open(&places.data).unwrap();
    let mut log = desk(&data);
    log.event(pipe::Event::WayOutLost);
    log.events_lost(4);
    log.finish();
    let text = fs::read_to_string(places.data.join("sift.log")).unwrap();
    let said: Vec<_> = text.lines().map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(
        said[1..],
        [
            "no way out is chosen: nothing is sent",
            "stopped",
            &format!("started, version {}", env!("CARGO_PKG_VERSION")),
            "no way out is chosen: nothing is sent",
            "the crawler sent something that is no message and was ended",
            "the way out is lost: nothing is sent",
            "4 events of the crawler were left out",
        ]
    );
}
