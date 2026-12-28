use super::*;
use crate::{
    files::tests::{Dir, loosen},
    testkit::{Signer, rule_set},
};
use sift_core::record::V2Hash;
use sift_store::deny::{MAX_BYTES, View};
use sift_sys::owner_only;
use sift_wire::{
    id::InfoHash,
    socks::{NoLogin, Proxy},
};
use std::{fs, io::Write, path::PathBuf};

fn secret(dir: &Dir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.0.join(name);
    let mut file = owner_only::create(&path).unwrap();
    file.write_all(bytes).unwrap();
    path
}

/// Of a first start.
const KEY: [u8; 32] = [7; 32];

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
    let (_, deny, _) = start(&config, &data, now(), KEY).unwrap();
    let mut desk = desk(&data);
    // Without a set there is nowhere to put it
    desk.refused(mark(0));
    desk.with(|inside| inside.deny = Some(deny));
    (0..92).for_each(|n| desk.refused(mark(n)));
    desk.finish(Duration::ZERO);
    let (_, deny, events) = start(&config, &data, now(), KEY).unwrap();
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
    let (_, deny, _) = start(&Config::default(), &data, now(), KEY).unwrap();
    let mut desk = desk(&data);
    desk.with(|inside| {
        inside.deny = Some(deny);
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

/// Holds `deny.bin` as a backup does that copies it and lets others only read. Elsewhere than on Windows that stops nobody,
/// so there a folder stands in its place.
struct Held {
    path: PathBuf,
    #[cfg(windows)]
    file: Option<fs::File>,
}

impl Held {
    fn new(dir: &Dir) -> Held {
        let path = dir.0.join("deny.bin");
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 1;
            let mut open = fs::OpenOptions::new();
            let file = open.read(true).share_mode(FILE_SHARE_READ).open(&path);
            let file = Some(file.unwrap());
            Held { path, file }
        }
        #[cfg(not(windows))]
        {
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            Held { path }
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.file.take());
        if self.path.is_dir() {
            fs::remove_dir(&self.path).unwrap();
        }
    }
}

/// A set that is open, on a desk, and the crawler that would be stopped.
fn set_on_desk(dir: &Dir) -> (Arc<Data>, Desk, Crawler) {
    let data = Arc::new(Data::open(&dir.0).unwrap());
    secret(dir, "install.key", &[7; 32]);
    let (_, deny, _) = start(&Config::default(), &data, now(), KEY).unwrap();
    let crawler = Crawler::default();
    let desk = Desk::new(Log::open(&data).unwrap(), crawler.stopper());
    desk.with(|inside| inside.deny = Some(deny));
    (data, desk, crawler)
}

fn after(seconds: u64) -> Now {
    Now {
        running: Duration::from_secs(seconds),
        ..now()
    }
}

/// What the log says about saving: failures and recoveries.
fn said(dir: &Dir) -> (usize, usize) {
    let text = fs::read_to_string(dir.0.join("sift.log")).unwrap();
    let count = |what| text.matches(what).count();
    (
        count("deny.bin could not be saved"),
        count("deny.bin is saved again"),
    )
}

fn is_saved(data: &Arc<Data>, n: u32) -> bool {
    let (_, deny, _) = start(&Config::default(), data, now(), KEY).unwrap();
    deny.holds(&mark(n))
}

/// SPEC 4.9: fetching goes on only while refusals are remembered, but a file that others hold for a moment is no reason
/// to stop.
#[test]
fn only_a_minute_of_failures_ends_the_crawler() {
    let dir = Dir::new("run-not-saved");
    let (data, mut desk, crawler) = set_on_desk(&dir);
    let held = Held::new(&dir);
    desk.refused(mark(1));
    // Not yet 10 s old
    desk.save(after(9), Deny::tick);
    assert_eq!(said(&dir), (0, 0));
    for running in [10, 15, 40, 69] {
        desk.save(after(running), Deny::tick);
    }
    assert!(!crawler.was_asked());
    assert_eq!(said(&dir), (1, 0));
    drop(held);
    // Not at once, and nothing that waits counts as saved
    desk.save(after(73), Deny::tick);
    assert_eq!(said(&dir), (1, 0));
    desk.save(after(74), Deny::tick);
    assert_eq!(said(&dir), (1, 1));
    assert!(is_saved(&data, 1));

    // The minute begins anew
    let held = Held::new(&dir);
    desk.refused(mark(2));
    desk.save(after(100), Deny::tick);
    desk.save(after(159), Deny::tick);
    assert!(!crawler.was_asked());
    desk.save(after(164), Deny::tick);
    assert!(crawler.was_asked());
    desk.save(after(170), Deny::tick);
    assert!(!crawler.was_asked());
    assert_eq!(said(&dir), (2, 1));
    let failed = || desk.with(|inside| inside.failed.clone()).flatten();
    assert!(matches!(failed(), Some(files::Error::Io("deny.bin", _))));
    drop(held);
    // The last commit still saves them, and Sift says why it ended
    desk.clone().finish(Duration::ZERO);
    assert!(is_saved(&data, 2) && failed().is_some());
}

/// In real time.
#[test]
fn a_file_held_for_two_seconds_at_the_end_costs_nothing() {
    let dir = Dir::new("run-held-at-end");
    let (data, mut desk, crawler) = set_on_desk(&dir);
    desk.refused(mark(1));
    let held = Held::new(&dir);
    let failing = desk.clone();
    let other = thread::spawn(move || {
        // On a busy disk the first try may come late
        while failing.with(|inside| inside.failing.is_over()) == Some(true) {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_secs(2));
        drop(held);
    });
    desk.finish(Duration::from_secs(120));
    other.join().unwrap();
    assert!(is_saved(&data, 1) && !crawler.was_asked());
    assert_eq!(said(&dir), (1, 1));
    assert_eq!(desk.with(|inside| inside.failed.clone()), Some(None));

    desk.refused(mark(2));
    let held = Held::new(&dir);
    desk.finish(Duration::ZERO);
    drop(held);
    let failed = desk.with(|inside| inside.failed.take()).flatten();
    assert!(matches!(failed, Some(files::Error::Io("deny.bin", _))));
}

#[test]
fn the_last_commit_is_tried_until_the_time_is_up() {
    let tries = |limit: u64, works_at: u32| {
        let slept = std::cell::Cell::new(Duration::ZERO);
        let mut n = 0;
        let saved = keep_trying(
            Duration::from_millis(limit),
            || slept.get(),
            |wait| slept.set(slept.get() + wait),
            || {
                n += 1;
                n == works_at
            },
        );
        (saved, n)
    };
    assert_eq!(tries(0, 1), (true, 1));
    assert_eq!(tries(0, 2), (false, 1));
    assert_eq!(tries(1000, 5), (true, 5));
    assert_eq!(tries(1000, 6), (false, 5));
}

#[test]
fn the_crawler_is_handed_the_key_the_tunnel_and_the_budgets() {
    let dir = Dir::new("start");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    // The first start makes the key, and so it misses no set
    let (_, _, events) = start(&Config::default(), &data, now(), KEY).unwrap();
    assert_eq!(events, []);
    fs::remove_file(dir.0.join("deny.bin")).unwrap();
    let tunnel = b"[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.9.8.7/32\n\
        [Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:9\n";
    let mut config = Config {
        egress: Egress::WireGuard {
            config: secret(&dir, "tunnel.conf", tunnel),
        },
        ..Config::default()
    };
    config.budget.queries = 3;
    config.bootstrap = vec![
        config::Node::Address("192.0.2.7:6881".parse().unwrap()),
        config::Node::Name {
            host: "plum.invalid".to_owned(),
            port: 5,
        },
    ];
    let want = Settings {
        install_key: Some(InstallKey::new([7; 32])),
        tunnel: Some(tunnel.to_vec().into()),
        direct: None,
        proxy: None,
        dns: None,
        forbid: vec![],
        budget: config.budget,
        bootstrap: vec![
            Bootstrap::At("192.0.2.7:6881".parse().unwrap()),
            Bootstrap::Named(Name::new("plum.invalid").unwrap(), 5),
        ],
    };
    let (given, _, events) = start(&config, &data, now(), KEY).unwrap();
    assert_eq!(given.settings, want);
    // An empty set, not none, and the log says that there was no file
    let view = View::read(given.part(Part::Denied).unwrap(), &InstallKey::new([7; 32]));
    assert!(view.is_ok() && given.part(Part::Nodes).is_none());
    assert_eq!(events, [Event::DenyMissing]);
    fs::write(dir.0.join("deny.bin"), "plum").unwrap();
    let damaged = start(&config, &data, now(), KEY).unwrap_err();
    assert_eq!(damaged, files::Error::Unreadable("deny.bin"));
    secret(&dir, "tunnel.conf2", b"invented");
    config.egress = Egress::WireGuard {
        config: dir.0.join("tunnel.conf2"),
    };
    let nonsense = start(&config, &data, now(), KEY).unwrap_err();
    assert_eq!(nonsense, files::Error::Unreadable("the tunnel config"));
}

/// Not chosen, not understood, and both.
#[test]
fn the_crawler_hears_of_direct_only_with_the_owners_words() {
    let dir = Dir::new("direct");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let settings = |lines: &str| {
        let text = format!("[egress]\n{lines}\ndns = '10.0.0.1'\nforbid = ['198.51.100.9']");
        let config = config::parse(&text).ok()?;
        Some(start(&config, &data, now(), KEY).unwrap().0.settings)
    };
    let words = "i_understand = 'my address is visible'";
    let unset = settings(words).unwrap();
    assert!(unset.direct.is_none() && unset.tunnel.is_none() && unset.dns.is_none());
    assert_eq!(settings("mode = 'direct'"), None);
    assert_eq!(settings("mode = 'direct'\ni_understand = 'yes'"), None);
    let chosen = settings(&format!("mode = 'direct'\n{words}")).unwrap();
    assert!(chosen.direct.is_some() && chosen.tunnel.is_none());
    assert_eq!(chosen.forbid.len(), 1);
    assert_eq!(chosen.dns.unwrap().addr().to_string(), "10.0.0.1:53");
}

#[test]
fn the_crawler_is_handed_the_proxy_with_its_login_or_nothing() {
    let dir = Dir::new("proxy");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let at = Proxy::new("192.0.2.1:1080".parse().unwrap()).unwrap();
    let settings = |login: Option<PathBuf>| {
        let egress = Egress::Socks5 { proxy: at, login };
        let config = Config {
            egress,
            ..Config::default()
        };
        start(&config, &data, now(), KEY).map(|(start, ..)| start.settings)
    };
    let without = settings(None).unwrap();
    assert_eq!(without.proxy, Some(ProxyWay { at, login: None }));
    assert!(without.direct.is_none() && without.tunnel.is_none());
    let file = secret(&dir, "proxy.login", b"plum\npear\n");
    let with = settings(Some(file.clone())).unwrap().proxy.unwrap();
    assert_eq!(with.login.unwrap().message(), b"\x01\x04plum\x04pear");
    // Never without the login that the owner named
    let missing = settings(Some(dir.0.join("none"))).unwrap_err();
    assert!(matches!(
        missing,
        files::Error::Io(_, io::ErrorKind::NotFound)
    ));
    loosen(&file);
    let loose = settings(Some(file)).unwrap_err();
    assert!(matches!(loose, files::Error::Loose(_)));
    let odd = secret(&dir, "odd.login", b"plum");
    let odd = settings(Some(odd)).unwrap_err();
    assert_eq!(odd, files::Error::NoLogin(NoLogin::NotTwoLines));
    assert!(!odd.to_string().contains("plum"));
    let long = secret(&dir, "long.login", &[b'a'; 1000]);
    assert!(settings(Some(long)).is_err());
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
    assert!(start(&config, &data, now(), KEY).is_err());

    let key = dir.0.join("install.key");
    fs::remove_file(&key).unwrap();
    let key = secret(&dir, "install.key", &[7; 31]);
    let unreadable = start(&Config::default(), &data, now(), KEY).unwrap_err();
    assert_eq!(unreadable, files::Error::Unreadable("install.key"));
    loosen(&key);
    let loose = start(&Config::default(), &data, now(), KEY).unwrap_err();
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
    // Without a rule set the crawler is not even tried. A key of a test is none that `run` knows
    let signer = Signer::new();
    let none = run(&places, Crawler::default(), &program, "x").unwrap_err();
    assert!(none.is::<rules::NoRules>(), "{none}");
    fs::create_dir(places.data.join("rules")).unwrap();
    let file = signer.sign(rule_set(7));
    fs::write(places.data.join("rules/rules.bin"), file).unwrap();
    let none = run(&places, Crawler::default(), &program, "x").unwrap_err();
    assert!(none.is::<rules::NoRules>(), "{none}");
    fs::remove_file(places.data.join("sift.log")).unwrap();

    let keys = Keys::read(&signer.public());
    let run = |program: &Path, argument| {
        with_keys(&places, Crawler::default(), program, argument, &keys).unwrap_err()
    };
    let ended = run(&program, "x");
    assert!(ended.to_string().contains("could not be started"));
    // This program, told to run no test, prints that it ran none. That is no message
    let program = std::env::current_exe().unwrap();
    let ended = run(&program, "no-such-test");
    assert!(ended.to_string().contains("no message"), "{ended}");

    let data = Data::open(&places.data).unwrap();
    let mut log = desk(&data);
    log.event(pipe::Event::WayOutLost);
    log.events_lost(4);
    log.finish(Duration::ZERO);
    let text = fs::read_to_string(places.data.join("sift.log")).unwrap();
    let lines = text.lines().filter(|line| !of_a_new_index(line));
    let said: Vec<_> = lines.map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(
        said[1..],
        [
            "no way out is chosen: nothing is sent",
            "rule set 7 is in use",
            "a new store.redb was begun",
            "stopped",
            &format!("started, version {}", env!("CARGO_PKG_VERSION")),
            "no way out is chosen: nothing is sent",
            "rule set 7 is in use",
            "the crawler sent something that is no message and was ended",
            "the way out is lost: nothing is sent but to bring it back",
            "4 events of the crawler were left out",
        ]
    );
}

/// Every look is followed by a word to the crawler, also when nothing changed.
#[test]
fn the_crawler_hears_after_each_look_whether_packets_may_leave() {
    let dir = Dir::new("run-look");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let crawler = Crawler::default();
    let desk = Desk::new(Log::open(&data).unwrap(), crawler.stopper());
    let watch = |signs: &[Sign], over: &Receiver<()>| {
        let mut memory = Memory::new(data.clone());
        let mut signs = signs.iter().copied();
        let every = Duration::from_millis(1);
        let may_leave = |until| crawler.stopper().may_leave(until);
        desk.watch_the_way(over, every, &mut memory, may_leave, || signs.next());
        crawler.told()
    };
    let (done, over) = mpsc::channel();
    let signs = [
        Sign::NoVpn,
        Sign::NotKnown,
        Sign::Vpn,
        Sign::Vpn,
        Sign::NotKnown,
        Sign::NoVpn,
        Sign::Vpn,
    ];
    let want = [true, true, true, true, false, false, true];
    assert_eq!(watch(&signs, &over), want);
    // The next run knows it
    assert_eq!(watch(&[Sign::NoVpn], &over), [false]);
    // What the config says needs one look and no word
    assert!(watch(&[Sign::Tunnel, Sign::Vpn], &over).is_empty());
    let log = fs::read_to_string(dir.0.join("sift.log")).unwrap();
    assert_eq!(log.matches("sift go-on").count(), 2);
    assert!(log.contains("Sift's own tunnel"));
    drop(done);
    assert_eq!(watch(&signs, &over).len(), 1);
}

/// A disk that takes its time, or a terminal that is halted while something is said: the looks go on, or the crawler would
/// close everything after 5 s.
#[test]
fn a_desk_that_is_busy_does_not_stop_the_looks() {
    let dir = Dir::new("run-busy");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let crawler = Crawler::default();
    let desk = Desk::new(Log::open(&data).unwrap(), crawler.stopper());
    let (done, over) = mpsc::channel();
    let (looking, stopper) = (desk.clone(), crawler.stopper());
    let looks = thread::spawn(move || {
        let (mut memory, mut n) = (Memory::new(data), 0);
        let may_leave = |until| stopper.may_leave(until);
        looking.watch_the_way(
            &over,
            Duration::from_millis(1),
            &mut memory,
            may_leave,
            || {
                n += 1;
                // Something to tell each time
                Some(if n % 2 == 0 {
                    Sign::NoVpn
                } else {
                    Sign::NotKnown
                })
            },
        );
    });
    let words = desk.with(|_| {
        let (begun, mut words) = (Instant::now(), 0);
        while words < 50 && begun.elapsed() < Duration::from_secs(30) {
            words += crawler.told().len();
            thread::sleep(Duration::from_millis(5));
        }
        words
    });
    assert!(words.unwrap() >= 50);
    drop(done);
    looks.join().unwrap();
}

/// Runs the looks with a VPN on. `before` is called before each, with its number, and says whether there is another. For
/// each word to the crawler: what it was, and whether the file was there by then.
fn words_with_a_vpn(dir: &Dir, before: impl Fn(u32) -> bool) -> Vec<(bool, bool)> {
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let desk = desk(&data);
    let words = std::cell::RefCell::new(Vec::new());
    let (_done, over) = mpsc::channel();
    let (mut memory, mut n) = (Memory::new(data), 0);
    let word = |until: Option<Instant>| {
        let there = dir.0.join("vpn.seen").exists();
        words.borrow_mut().push((until.is_some(), there));
    };
    desk.watch_the_way(&over, Duration::from_millis(1), &mut memory, word, || {
        n += 1;
        before(n).then_some(Sign::Vpn)
    });
    words.into_inner()
}

/// Sift may end right after the first packet, and the next start has to know.
#[test]
fn a_vpn_is_written_down_before_the_first_yes() {
    let dir = Dir::new("run-first");
    // The owner says to go on before the second look, so that one is a first time again
    let take_away = |n| {
        if n == 2 {
            fs::remove_file(dir.0.join("vpn.seen")).unwrap();
        }
        n <= 3
    };
    assert_eq!(words_with_a_vpn(&dir, take_away), [(true, true); 3]);
}

/// Each look has its word before the disk is tried again.
#[test]
fn a_write_that_fails_does_not_hold_up_the_looks() {
    let dir = Dir::new("run-fails");
    let way = dir.0.join("vpn.seen.tmp");
    fs::create_dir(&way).unwrap();
    let mend = |n| {
        if n == 4 {
            fs::remove_dir(&way).unwrap();
        }
        n <= 5
    };
    // At the fourth the word comes first, and then the write that works
    let there = [false, false, false, false, true];
    assert_eq!(
        words_with_a_vpn(&dir, mend),
        there.map(|there| (true, there))
    );
    let log = fs::read_to_string(dir.0.join("sift.log")).unwrap();
    assert_eq!(log.matches("vpn.seen").count(), 1);
}

/// A look or a write that takes its time uses up the yes that comes of it.
#[test]
fn a_yes_is_as_old_as_the_look() {
    let dir = Dir::new("run-old");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let slow = Duration::from_millis(200);
    let (_done, over) = mpsc::channel();
    let left = std::cell::Cell::new(None);
    let word = |until: Option<Instant>| left.set(until.map(|until| until - Instant::now()));
    let mut signs = [Sign::Vpn].into_iter();
    let sign = || {
        let sign = signs.next()?;
        thread::sleep(slow);
        Some(sign)
    };
    let desk = desk(&data);
    desk.watch_the_way(&over, Duration::ZERO, &mut Memory::new(data), word, sign);
    assert!(left.get().unwrap() <= YES_LASTS - slow);
}

/// It refuses one invented word.
fn sieve() -> Sieve {
    let rules = sift_filter::rules::RuleSet::load(&rule_set(1), sift_core::VERSION);
    Sieve::new(Arc::new(rules.unwrap()))
}

/// The seal of the crawler, which has the key.
fn cache(n: u8, key: [u8; 32]) -> Vec<u8> {
    let nodes = [[185, 0, 0, n, 0, 1]];
    nodes::write(&nodes, std::iter::empty(), &InstallKey::new(key))
}

/// As the crawler sends it: in pieces, and from a stranger that took it over anything.
#[test]
fn a_node_cache_is_kept_for_the_next_start_when_it_is_one() {
    let dir = Dir::new("run-nodes");
    let config = Config::default();
    let given = || {
        let data = Arc::new(Data::open(&dir.0).unwrap());
        let (start, _, events) = start(&config, &data, now(), KEY).unwrap();
        (start.part(Part::Nodes).map(<[u8]>::to_vec), events)
    };
    let run = |files: &[Vec<u8>]| {
        let data = Arc::new(Data::open(&dir.0).unwrap());
        let mut desk = desk(&data);
        desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
        let (records, _) = Records::open(&data, None, now()).unwrap();
        let writer = Writer {
            records,
            sieve: sieve(),
            data,
            around: desk.clone(),
        };
        let queue = desk.queue.clone();
        queue.begin();
        let writing = thread::spawn(move || writer.run(&queue));
        for file in files {
            for frame in pipe::nodes_frames(file) {
                desk_hears(&mut desk, frame.bytes());
            }
        }
        desk.finish(Duration::from_secs(60));
        writing.join().unwrap();
    };
    assert_eq!(given(), (None, vec![]));
    run(&[cache(1, KEY), cache(2, KEY)]);
    assert_eq!(given().0, Some(cache(2, KEY)));
    // One of another key, none at all, and one that is longer than any can be: the last good one stays
    run(&[cache(3, [8; 32]), vec![], vec![0; nodes::LONGEST + 1]]);
    assert_eq!(given().0, Some(cache(2, KEY)));
    // And after that another one is taken again
    run(&[vec![0; nodes::LONGEST + 1], cache(4, KEY)]);
    assert_eq!(given().0, Some(cache(4, KEY)));
    fs::write(dir.0.join("nodes.bin"), "plum").unwrap();
    assert_eq!(given(), (None, vec![Event::SetAside(Kept::Nodes)]));
}

fn desk_hears(desk: &mut Desk, bytes: &[u8]) {
    let mut decoder = pipe::frame::Decoder::default();
    decoder.feed(bytes);
    while let Some(message) = decoder.next().unwrap() {
        match message {
            pipe::ToKeeper::Nodes(part) => desk.nodes(part),
            pipe::ToKeeper::NodesWhole => desk.nodes_whole(),
            other => panic!("{other:?}"),
        }
    }
}

/// Each start has a salt of its own, or whoever knew one could make hashes that no Sift ever fetches.
#[test]
fn the_crawler_is_handed_what_is_stored() {
    let dir = Dir::new("run-stored");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let (mut records, _) = Records::open(&data, None, now()).unwrap();
    let once = sift_store::records::Sighting {
        times: 1,
        nodes: 1,
        peers: None,
    };
    let record = sift_core::testkit::record("plum", 1);
    records.add(&record, once, now().wall).unwrap();
    records.commit(now()).unwrap();
    let of = || stored(&records).unwrap();
    let known = sift_store::known::Known::read(&of()).unwrap();
    assert!(known.holds(&record.hashes.key()) && !known.holds(&InfoHash([9; 20])));
    assert_ne!(of(), of());
    assert_ne!(fresh().unwrap(), fresh().unwrap());
}

/// Has the store, and ends when the desk is finished.
fn writing(desk: &Desk, data: &Arc<Data>) -> thread::JoinHandle<()> {
    let (records, _) = Records::open(data, None, now()).unwrap();
    let writer = Writer {
        records,
        sieve: sieve(),
        data: data.clone(),
        around: desk.clone(),
    };
    let queue = desk.queue.clone();
    queue.begin();
    thread::spawn(move || writer.run(&queue))
}

/// Its thread may say so before Sift ends or not. It says nothing of a torrent.
fn of_a_new_index(line: &str) -> bool {
    line.ends_with(&Event::IndexMade(index::Why::None).to_string())
}

/// What the store has of it: how often it was seen, and by how many nodes.
fn seen(data: &Arc<Data>, hash: &InfoHash) -> Option<(u32, u32)> {
    let (records, _) = Records::open(data, None, now()).unwrap();
    let shelf = records.shelf().snapshot().unwrap();
    let id = shelf.id(hash).unwrap()?;
    let seen = shelf.seen(id).unwrap().unwrap();
    Some((seen.times, seen.nodes))
}

/// SPEC 3: a crawler that was taken over sends as a record what was refused before. The keeper knows it by either hash, and says
/// nothing, since a line would tell that a refused torrent was there. The next one is stored.
#[test]
fn a_torrent_known_as_refused_is_not_stored() {
    let (v1, v2) = (InfoHash([5; 20]), V2Hash([6; 32]));
    let other = InfoHash([8; 20]);
    for (n, (hashes, refused, kept)) in [
        (Hashes::V1(v1), v1, false),
        (Hashes::V1(v1), other, true),
        (Hashes::V2(v2), v2.short(), false),
        (Hashes::V2(v2), other, true),
        (Hashes::Hybrid(v1, v2), v1, false),
        (Hashes::Hybrid(v1, v2), v2.short(), false),
        (Hashes::Hybrid(v1, v2), other, true),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = Dir::new(&format!("run-known-{n}"));
        let (data, mut desk, _crawler) = set_on_desk(&dir);
        desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
        let log = || {
            let text = fs::read_to_string(dir.0.join("sift.log")).unwrap();
            let lines = text.lines().filter(|line| !of_a_new_index(line));
            lines.map(str::to_owned).collect::<Vec<_>>()
        };
        let before = log();
        desk.refused(Mark::of(&InstallKey::new(KEY), &refused));
        let writing = writing(&desk, &data);
        let mut record = sift_core::testkit::record("plum", 1);
        record.hashes = hashes;
        desk.record(record, Met { nodes: 1, peers: 1 });
        desk.finish(Duration::from_secs(60));
        writing.join().unwrap();
        let stored = seen(&data, &hashes.key()).is_some();
        assert_eq!(stored, kept, "{n}");
        assert_eq!(log(), before, "{n}");
    }
}

/// SPEC 3, 4.4: what the keeper's own filter refuses is marked under every hash the record has, counts against what the crawler
/// may bar in an hour, and has no line of its own in the log.
#[test]
fn what_the_keeper_refuses_is_marked_like_any_other() {
    let dir = Dir::new("run-refuses");
    let (data, mut desk, _crawler) = set_on_desk(&dir);
    desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
    let log = || {
        let text = fs::read_to_string(dir.0.join("sift.log")).unwrap();
        let lines = text.lines().filter(|line| !of_a_new_index(line));
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let before = log();
    let (v1, v2) = (|n| InfoHash([n; 20]), |n| V2Hash([n; 32]));
    let all = [
        Hashes::V1(v1(1)),
        Hashes::V2(v2(2)),
        Hashes::Hybrid(v1(3), v2(4)),
    ];
    let writing = writing(&desk, &data);
    for hashes in all {
        let mut record = sift_core::testkit::record("a quokkel", 1);
        record.hashes = hashes;
        desk.record(record, Met { nodes: 1, peers: 1 });
    }
    desk.finish(Duration::from_secs(60));
    writing.join().unwrap();
    let marked = |hash| desk.with(|inside| inside.deny.as_ref().unwrap().holds(&hash));
    for hash in [v1(1), v2(2).short(), v1(3), v2(4).short()] {
        assert_eq!(marked(Mark::of(&InstallKey::new(KEY), &hash)), Some(true));
    }
    assert!(all.iter().all(|h| seen(&data, &h.key()).is_none()));
    assert_eq!(log(), before);
    // Without a key there is nothing to mark with, and nothing to say
    desk.with(|inside| inside.key = None);
    Around::bar(&desk, &Hashes::V1(v1(9)));
    assert_eq!(marked(Mark::of(&InstallKey::new(KEY), &v1(9))), Some(false));
    // A crawler that was taken over bars no more torrents this way than with marks
    desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
    for n in 0..20_000_u32 {
        let mut hash = [0; 20];
        hash[..4].copy_from_slice(&n.to_be_bytes());
        Around::bar(&desk, &Hashes::V1(InfoHash(hash)));
    }
    let said = Event::DenyTooFast.to_string();
    assert_eq!(log().iter().filter(|l| l.ends_with(&said)).count(), 1);
}

/// SPEC 4.6: a torrent that was stored under other rules is read once more with those of now before anybody sees it. The store
/// gives back all that the filter needs for that.
#[test]
fn what_was_stored_is_filtered_with_the_rules_of_now() {
    let dir = Dir::new("run-now");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let (mut records, _) = Records::open(&data, None, now()).unwrap();
    let once = sift_store::records::Sighting {
        times: 1,
        nodes: 1,
        peers: None,
    };
    let mut hidden = sift_core::testkit::record("plum", 1);
    hidden.publisher = Some("a quokkel".into());
    hidden.hashes = Hashes::V1(InfoHash([2; 20]));
    for record in [&sift_core::testkit::record("plum", 1), &hidden] {
        records.add(record, once, now().wall).unwrap();
    }
    records.commit(now()).unwrap();
    let mut sieve = sieve();
    let shelf = records.shelf().snapshot().unwrap();
    let mut passes = |n| {
        let id = shelf.id(&InfoHash([n; 20])).unwrap().unwrap();
        sieve.once_more(shelf.record(id).unwrap().unwrap()).is_ok()
    };
    assert_eq!([passes(1), passes(2)], [true, false]);
}

/// Nobody can say then that it was not refused.
#[test]
fn without_the_key_or_the_set_nothing_is_stored() {
    for (key, set) in [(true, true), (false, true), (true, false)] {
        let dir = Dir::new(&format!("run-without-{key}-{set}"));
        let (data, mut desk, _crawler) = set_on_desk(&dir);
        desk.with(|inside| {
            inside.key = key.then(|| InstallKey::new(KEY));
            inside.deny = inside.deny.take().filter(|_| set);
        });
        let writing = writing(&desk, &data);
        let record = sift_core::testkit::record("plum", 1);
        let hash = record.hashes.key();
        desk.record(record, Met { nodes: 1, peers: 1 });
        desk.finish(Duration::from_secs(60));
        writing.join().unwrap();
        assert_eq!(seen(&data, &hash).is_some(), key && set, "{key} {set}");
    }
}

#[test]
fn no_more_nodes_are_believed_than_a_crawler_counts() {
    assert_eq!(Met::MOST_NODES, 16);
    for (said, taken) in [(1, 1), (16, 16), (17, 16), (u16::MAX, 16)] {
        let dir = Dir::new(&format!("run-met-{said}"));
        let (data, mut desk, _crawler) = set_on_desk(&dir);
        desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
        let writing = writing(&desk, &data);
        let record = sift_core::testkit::record("plum", 1);
        let hash = record.hashes.key();
        desk.record(
            record,
            Met {
                nodes: said,
                peers: 1,
            },
        );
        desk.finish(Duration::from_secs(60));
        writing.join().unwrap();
        assert_eq!(seen(&data, &hash), Some((taken, taken)));
    }
}

/// While Sift runs the crawler waits for room. Once anybody asked it to stop nobody waits, or the end would come too late.
#[test]
fn whoever_ends_does_not_wait_for_room_in_the_queue() {
    for now_ in [false, true] {
        let dir = Dir::new(&format!("run-room-{now_}"));
        let (_data, mut desk, crawler) = set_on_desk(&dir);
        desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
        // With no writer nothing makes room
        desk.queue.begin();
        let large = || {
            let mut record = sift_core::testkit::record("plum", 1);
            record.files[0].path = "x".repeat(40 << 20);
            record
        };
        let met = Met { nodes: 1, peers: 1 };
        desk.record(large(), met);
        let (done, wait) = mpsc::channel();
        let filling = thread::spawn(move || {
            desk.record(large(), met);
            done.send(()).unwrap();
            // The same for sightings, and all that comes later
            desk.again(Again::new(vec![(InfoHash([1; 20]), 1)]).unwrap());
            desk.record(large(), met);
            done.send(()).unwrap();
        });
        let early = wait.recv_timeout(Duration::from_millis(500));
        assert_eq!(early, Err(RecvTimeoutError::Timeout), "it did not wait");
        if now_ {
            crawler.stopper().stop_now();
        } else {
            crawler.stopper().stop();
        }
        for _ in 0..2 {
            wait.recv_timeout(Duration::from_secs(60)).expect("no end");
        }
        filling.join().unwrap();
    }
}

/// SPEC 8.2: what was refused is saved first. Until that is done, or was in vain, the store is not even told that this is the end.
#[test]
fn refusals_are_saved_before_the_store() {
    let dir = Dir::new("run-order");
    let (data, mut desk, _crawler) = set_on_desk(&dir);
    desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
    let writing = writing(&desk, &data);
    let record = sift_core::testkit::record("plum", 1);
    let hash = record.hashes.key();
    desk.record(record, Met { nodes: 1, peers: 1 });
    desk.refused(mark(1));
    let held = Held::new(&dir);
    let looking = desk.clone();
    let ending = thread::spawn(move || desk.finish(Duration::from_secs(120)));
    let failing = || looking.with(|inside| inside.failing.is_over()) == Some(false);
    while !failing() {
        thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..50 {
        assert!(looking.queue.is_open());
        thread::sleep(Duration::from_millis(5));
    }
    drop(held);
    ending.join().unwrap();
    writing.join().unwrap();
    assert!(!looking.queue.is_open());
    assert!(is_saved(&data, 1) && seen(&data, &hash).is_some());
}

/// The writer refuses something after the marks were saved, and another program holds the file: the save is tried again for
/// as long as the end has, and not once. After a failure it is. It has as long also when the writer has ended by then, and the queue
/// was closed a second time.
#[test]
fn what_the_writer_refused_last_is_saved_too() {
    let dir = Dir::new("run-rest");
    let (data, mut desk, _crawler) = set_on_desk(&dir);
    desk.with(|inside| inside.key = Some(InstallKey::new(KEY)));
    let writer = writing(&desk, &data);
    desk.finish(Duration::from_secs(120));
    drop(Closed(&desk.queue));
    writer.join().unwrap();
    let refused = InfoHash([7; 20]);
    Around::bar(&desk, &Hashes::V1(refused));
    let held = Held::new(&dir);
    let looking = desk.clone();
    let (done, ended) = mpsc::channel();
    let ending = thread::spawn(move || {
        Around::save_the_rest(&desk);
        done.send(()).unwrap();
    });
    // Many tries long
    let early = ended.recv_timeout(4 * PAUSE);
    drop(held);
    ending.join().unwrap();
    assert!(early.is_err(), "it gave up");
    assert_eq!(looking.with(|inside| inside.failed.is_none()), Some(true));
    let key = install_key(&data, now().wall, KEY).unwrap();
    let (deny, _) = Deny::open(data.clone(), key, 9, now()).unwrap();
    assert!(deny.holds(&Mark::of(&InstallKey::new(KEY), &refused)));

    Around::bar(&looking, &Hashes::V1(InfoHash([8; 20])));
    let why = files::Error::Io("store.redb", io::ErrorKind::StorageFull);
    looking.with(|inside| inside.failed = Some(why));
    let _held = Held::new(&dir);
    let began = Instant::now();
    Around::save_the_rest(&looking);
    assert!(began.elapsed() < Duration::from_secs(60));
}

/// What could not be saved is what Sift ends with, whatever became of the crawler.
#[test]
fn a_failure_to_save_is_what_it_ends_with() {
    let dir = Dir::new("run-outcome");
    let (_data, desk, _crawler) = set_on_desk(&dir);
    assert!(desk.outcome(Ok(Ok(()))).is_ok());
    let died = desk.outcome(Ok(Err(Fault::Died))).unwrap_err();
    assert!(died.is::<Fault>());
    for ended in [Ok(()), Err(Fault::Died)] {
        let why = files::Error::Io("store.redb", io::ErrorKind::StorageFull);
        Around::failed(&desk, why.clone());
        let end = desk.outcome(Ok(ended)).unwrap_err();
        assert_eq!(end.downcast_ref(), Some(&why));
    }
    desk.with(|inside| inside.not_offline = true);
    assert!(desk.outcome(Ok(Ok(()))).is_err());
}

/// A crawler that was taken over sends pieces without an end. No more is held than the longest cache there can be.
#[test]
fn the_pieces_of_a_node_cache_have_an_end() {
    let dir = Dir::new("run-pieces");
    let (_data, mut desk, _crawler) = set_on_desk(&dir);
    let mut hear = |bytes: usize| {
        // All but the word that this was the last one
        let frames: Vec<_> = pipe::nodes_frames(&vec![0; bytes]).collect();
        for frame in &frames[..frames.len() - 1] {
            desk_hears(&mut desk, frame.bytes());
        }
        desk.with(|inside| inside.nodes.as_ref().map(Vec::len))
            .unwrap()
    };
    assert_eq!(hear(nodes::LONGEST), Some(nodes::LONGEST));
    assert_eq!(hear(1), None);
    // Nor does it begin anew before the last piece
    assert_eq!(hear(1), None);
    desk.nodes_whole();
    assert_eq!(desk.with(|inside| inside.nodes.clone()), Some(Some(vec![])));
}

/// Whether Sift may show how many torrents were refused is an open question, and counts could tell by subtraction.
#[test]
fn no_count_of_the_crawler_is_logged() {
    let dir = Dir::new("run-counts");
    let (_data, mut desk, _crawler) = set_on_desk(&dir);
    let log = || fs::read(dir.0.join("sift.log")).unwrap();
    let before = log();
    for counter in Counter::ALL {
        desk.count(*counter, 7);
    }
    desk.finish(Duration::from_secs(60));
    assert_eq!(log(), before);
    desk.events_lost(4);
    assert_ne!(log(), before);
}
