//! `sift run` with the real crawler in its sandbox. The keeper is this program and not `sift`: one that is built believes
//! only the owner's key, and there is no rule set of his in this repository. Everything but the key is the same.

use super::{ROLE, myself, signals};
#[path = "traces.rs"]
pub mod traces;
#[path = "world.rs"]
mod world;
use sha2::{Digest, Sha256};
use sift_core::mark::{InstallKey, Mark};
use sift_core::{pipe::Met, record::Record};
use sift_crawler::pipe::{Outbox, Stopping};
use sift_keeper::{
    crawler::Crawler,
    deny::{Deny, Now, install_key},
    files::Data,
    index::State,
    places::Places,
    records::Records,
    testkit::{Signer, rule_set},
};
use sift_wire::id::InfoHash;
use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{self, Child, ChildStdout, Command, Stdio},
    sync::Arc,
};
#[cfg(target_os = "linux")]
use std::{
    thread,
    time::{Duration, Instant},
};

/// A folder with a signed rule set, and the key it was signed with. Removed when dropped.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let name = format!("sift-whole-{name}-{}", process::id());
        let home = std::env::temp_dir().join(name);
        fs::create_dir_all(home.join("data/rules")).unwrap();
        let signer = Signer::new();
        fs::write(home.join("data/rules/rules.bin"), signer.sign(rule_set(7))).unwrap();
        fs::write(home.join("public"), signer.public()).unwrap();
        Home(home)
    }

    fn keeper(&self) -> Command {
        self.keeper_as("whole")
    }

    fn keeper_as(&self, role: &str) -> Command {
        let mut keeper = Command::new(myself());
        keeper.arg(format!("{ROLE}{role}@{}", self.0.display()));
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut keeper, 0);
        keeper.stdout(Stdio::piped());
        keeper
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What `main` does for `sift run`. With `until` it is also asked to stop when its input ends: a test cannot send Ctrl+C on
/// Windows.
pub fn play(home: &str, until: bool) -> ! {
    play_with(
        home,
        until,
        Path::new(env!("CARGO_BIN_EXE_sift")),
        "crawler",
    )
}

/// The same with a crawler that lies: [`lies`].
pub fn play_with_a_liar(home: &str) -> ! {
    play_with(home, true, &myself(), &format!("{ROLE}lies"))
}

fn play_with(home: &str, until: bool, program: &Path, argument: &str) -> ! {
    sift_keeper::run::end_on_panic();
    let home = Path::new(home);
    let places = Places {
        config: home.join("sift.toml"),
        data: home.join("data"),
    };
    let keys = fs::read_to_string(home.join("public")).unwrap();
    let crawler = Crawler::default();
    signals::stop(crawler.stopper()).unwrap();
    if until {
        let stopper = crawler.stopper();
        std::thread::spawn(move || {
            let _ = std::io::stdin().read(&mut [0]);
            stopper.stop();
        });
    }
    println!("Sift");
    let ended = sift_keeper::testkit::run(&places, crawler, program, argument, &keys);
    if let Err(why) = &ended {
        eprintln!("{why}");
    }
    process::exit(i32::from(ended.is_err()));
}

/// Every word in the files of the index in this folder.
fn words(dir: &Path) -> BTreeSet<String> {
    let files = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path());
    let files = files.filter(|path| path.extension().is_some_and(|end| end == "term"));
    files
        .flat_map(|path| sift_store::index::testkit::words(fs::read(path).unwrap()))
        .collect()
}

/// Ended however the test ends, and its crawler with it.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Once it has said what holds its crawler, which it says when the crawler has started. The rest of what it says has to be
/// kept, or it would write to nobody.
fn running(home: &Home) -> (Ended, BufReader<ChildStdout>) {
    let mut keeper = Ended(home.keeper().spawn().unwrap());
    let mut out = BufReader::new(keeper.0.stdout.take().unwrap());
    let said = out.by_ref().lines().map(Result::unwrap);
    let before = said.take_while(|l| l != sift_sys::sandbox::WORDS).count();
    // Without the words it would count to the end, which the crawler's failure to start brings at once
    assert_eq!(before, 1);
    assert!(keeper.0.try_wait().unwrap().is_none());
    (keeper, out)
}

/// The real program in the real sandbox, on every system. A crawler that cannot start, or does not take the rule set it
/// was handed, would end the keeper.
pub fn says_what_holds_the_crawler() {
    let home = Home::new("sandbox");
    let (mut keeper, _out) = running(&home);
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(keeper.0.try_wait().unwrap().is_none());
    drop(keeper);
    let log = fs::read_to_string(home.0.join("data/sift.log")).unwrap();
    let word = if cfg!(target_os = "macos") {
        "the crawler runs, and the system does not hold it in a sandbox"
    } else {
        "the crawler runs in its sandbox"
    };
    assert!(log.contains(word), "{log}");
    assert!(log.contains("rule set 7 is in use"), "{log}");
}

/// In the mode `direct`, with a VPN that was seen before. Whether this machine has one on is not known here, and nothing
/// that a look found is in a failure. It knows no node, so it has nobody to send to, and a build for tests could not.
pub fn says_what_it_sees() {
    let home = Home::new("sees");
    let config = "[egress]\nmode = \"direct\"\ni_understand = \"my address is visible\"\ndns = \"192.0.2.53\"\n[bootstrap]\nnodes = []\n";
    fs::write(home.0.join("sift.toml"), config).unwrap();
    fs::write(home.0.join("data/vpn.seen"), "").unwrap();
    let mut keeper = Ended(home.keeper().spawn().unwrap());
    let mut out = BufReader::new(keeper.0.stdout.take().unwrap());
    let signs = [
        "a VPN seems to be on",
        "no VPN was seen",
        "whether a VPN is on is not known",
    ];
    let mut lines = out.by_ref().lines().map(Result::unwrap);
    let sign = lines.find_map(|l| signs.iter().position(|sign| l.starts_with(sign)));
    if sign != Some(0) {
        // Other threads say something too, and it can come between
        assert!(lines.any(|l| l.starts_with("a VPN was seen before and is not seen now")));
        // What `sift go-on` does. The keeper has given up its connections by now, and looks all the same
        fs::remove_file(home.0.join("data/vpn.seen")).unwrap();
        // Or the owner of this machine has just switched one on
        let goes_on = "Sift goes on without the VPN that was seen before";
        assert!(lines.any(|l| l == goes_on || l.starts_with(signs[0])));
    }
    assert!(keeper.0.try_wait().unwrap().is_none());
    drop(keeper);
    let log = fs::read_to_string(home.0.join("data/sift.log")).unwrap();
    assert!(log.contains(signs[sign.unwrap()]));
    assert_eq!(log.contains("sift go-on"), sign != Some(0));
}

/// All of it, read on while the keeper runs, or it would wait for room.
fn said(from: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || std::io::read_to_string(from).unwrap())
}

/// Both hashes of these bytes, whatever kind of torrent they are.
fn both(hash: &InfoHash) -> [InfoHash; 2] {
    let long = Sha256::digest(world::dict(hash));
    [*hash, InfoHash(long[..20].try_into().unwrap())]
}

/// Whether a hash is marked in the set that is on the disk.
fn marks(home: &Home, data: &Arc<Data>, now: Now) -> impl Fn(&InfoHash) -> bool + use<> {
    let key = fs::read(home.0.join("data/install.key")).unwrap();
    let key = InstallKey::new(key.try_into().unwrap());
    let made = install_key(data, now.wall, [0; 32]).unwrap();
    let (deny, events) = Deny::open(data.clone(), made, 1000, now).unwrap();
    assert_eq!(events, []);
    move |hash| deny.holds(&Mark::of(&key, hash))
}

/// `sift run` as a whole, from the questions to the disk: keeper, sandbox, crawler, filter and store. The way out is a proxy on
/// this machine that this test plays, with a node and a few peers inside it. It hands nothing on. The one name in the config
/// ends in `.invalid`, which leads nowhere, and only that proxy is told of it.
pub fn finds_and_keeps() {
    let home = Home::new("finds");
    let run = |world: &world::World, enough: &dyn Fn(&world::Told) -> bool| {
        let config = format!(
            "[egress]\nmode = \"socks5\"\nproxy = \"{}\"\n[bootstrap]\nnodes = [\"{}:6881\"]\n",
            world.address,
            world::NAME,
        );
        fs::write(home.0.join("sift.toml"), config).unwrap();
        let mut keeper = home.keeper_as("until");
        let mut keeper = Ended(
            keeper
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let out = said(keeper.0.stdout.take().unwrap());
        let errors = said(keeper.0.stderr.take().unwrap());
        let begun = std::time::Instant::now();
        while !world.told(enough) {
            assert!(
                begun.elapsed().as_secs() < 90,
                "{:?}",
                world.told(world::Told::clone)
            );
            assert!(keeper.0.try_wait().unwrap().is_none());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(keeper.0.stdin.take());
        assert!(keeper.0.wait().unwrap().success());
        // A line at a refusal would tell of it, also one without a name
        assert_eq!(errors.join().unwrap(), "");
        out.join().unwrap()
    };
    let world = world::World::new();
    let said = run(&world, &|told| told.gave.len() == 1 + world::BAD.len());
    let told = world.told(world::Told::clone);
    assert!(told.looked > 0);
    assert!(
        told.named > 0 && told.gave.iter().all(|(_, times)| *times == 1),
        "{told:?}"
    );

    // One is kept, and it is read back as it came
    let data = Arc::new(Data::open(&home.0.join("data")).unwrap());
    let now = Now {
        wall: std::time::SystemTime::now(),
        running: std::time::Duration::ZERO,
    };
    let (records, events) = Records::open(&data, None, now).unwrap();
    assert_eq!(events, []);
    let shelf = records.shelf().snapshot().unwrap();
    assert_eq!(shelf.count().unwrap(), 1);
    let id = shelf.id(&world::KEPT).unwrap().unwrap();
    assert_eq!(shelf.record(id).unwrap().unwrap().name, "plum marble");
    drop((shelf, records));

    // Of each of the others there are two marks
    let marked = marks(&home, &data, now);
    for bad in &world::BAD {
        assert!(both(bad).iter().all(&marked), "{bad:?}");
    }
    assert!(!both(&world::KEPT).iter().any(&marked));
    drop((marked, data));

    // And nothing else, in no file and in nothing that was said. Nor is a peer's address anywhere
    let mut all = traces::Traces::default();
    world::WORDS.iter().for_each(|word| all.text(word));
    let hashes = world::BAD.iter().flat_map(both);
    hashes.for_each(|hash| all.hash(&hash));
    world::peers().for_each(|peer| all.bytes("a peer", &peer));
    let (found, files) = all.in_folder(&home.0.join("data"));
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(all.within(said.as_bytes()), Vec::<String>::new());
    let want = [
        "deny.bin",
        "install.key",
        "meta.json",
        "nodes.bin",
        "sift.log",
        "store.redb",
    ];
    assert!(
        want.iter().all(|name| files.iter().any(|f| f == name)),
        "{files:?}"
    );
    // It would have found them: what was kept is there
    let mut kept = traces::Traces::default();
    kept.text("plum marble");
    kept.hash(&world::KEPT);
    let (found, _) = kept.in_folder(&home.0.join("data"));
    assert!(found.len() >= 2, "{found:?}");

    // What was said and logged is what a run without a refusal says
    let logged = || {
        let log = fs::read_to_string(home.0.join("data/sift.log")).unwrap();
        let text = |line: &str| line.split_once(' ').unwrap().1.to_owned();
        log.lines().map(text).collect::<Vec<_>>()
    };
    let first = logged();

    // The next run knows whom to ask without the list, and fetches neither again
    let world = world::World::new();
    let sampled = std::cell::Cell::new(None);
    let without = run(&world, &|told| {
        if told.samples > 0 && sampled.get().is_none() {
            sampled.set(Some(std::time::Instant::now()));
        }
        // Time enough to ask for peers, which the first run did within a second
        sampled.get().is_some_and(|at| at.elapsed().as_secs() >= 3)
    });
    let told = world.told(world::Told::clone);
    assert_eq!((told.named, told.looked, told.gave), (0, 0, vec![]));
    assert_eq!(said, without);
    let log = logged();
    let (before, second) = log.split_at(first.len());
    assert_eq!(before, first);
    let once = [
        "a new store.redb was begun",
        "a new search index is made from store.redb: there was none. No torrent is lost, and until it is done a search does not find all",
        "the way out is lost: nothing is sent but to bring it back",
        "the way out is ready",
    ];
    for line in first {
        assert!(second.contains(&line) || once.contains(&&*line), "{line}");
    }

    // The words of the index are looked at by themselves, since its bytes do not show them. The kept one comes into it 30 s
    // later or at the next start, so it may not be there before the index has followed once more
    let folder = home.0.join("data/index");
    let mut found = words(&folder);
    let data = Arc::new(Data::open(&home.0.join("data")).unwrap());
    let (records, _) = Records::open(&data, None, now).unwrap();
    let index = records.index().unwrap();
    let began = std::time::Instant::now();
    while index.state() != State::Ready {
        assert!(began.elapsed().as_secs() < 90);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(index.stop(std::time::Duration::from_secs(90)));
    found.append(&mut words(&folder));
    assert!(["plum", "marble"].iter().all(|word| found.contains(*word)));
    let bad: Vec<_> = world::WORDS.iter().flat_map(|w| w.split(' ')).collect();
    assert!(
        !found
            .iter()
            .any(|word| bad.iter().any(|b| word.contains(b)))
    );
}

/// How many lies there are, and which of them the keeper has to find out by itself.
const LIES: u8 = 40;

fn lied(n: u8) -> InfoHash {
    InfoHash(std::array::from_fn(|at| n.wrapping_mul(7) ^ at as u8))
}

fn lie(n: u8) -> Record {
    let mut record = sift_core::testkit::record(&format!("veldro {n}"), 7);
    record.hashes = sift_core::record::Hashes::V1(lied(n));
    // Each in another place
    match n % 4 {
        0 => record.source = Some("a quokkel".to_owned()),
        1 => record.other_keys = vec!["quokkel".to_owned()],
        2 => {
            record.name = format!("Quokkel {n}");
            record.files[0].path = record.name.clone();
        }
        _ => {}
    }
    record
}

/// A crawler that was taken over: it hands over as records what no filter let through (SPEC 3).
pub async fn lies(out: Outbox, mut stopping: Stopping) {
    let met = Met { nodes: 1, peers: 1 };
    // The keeper is busy with this one for a while, so that the others wait
    let file = lie(3).files.remove(0);
    let files = (0..20_000).map(|n| sift_core::record::File {
        path: format!("mimble {n}/veldro {n}"),
        ..file.clone()
    });
    let mut slow = sift_core::testkit::torrent("veldro", files.collect());
    slow.hashes = sift_core::record::Hashes::V1(InfoHash([200; 20]));
    out.record(slow, met).await.unwrap();
    for n in 0..LIES {
        out.record(lie(n), met).await.unwrap();
    }
    stopping.wait().await;
}

/// The keeper filters what comes out of the pipe before it stores it. What it refuses leaves a mark and nothing else, also when
/// that comes after the marks were saved for the last time.
pub fn finds_out_a_liar() {
    let home = Home::new("liar");
    let mut keeper = home.keeper_as("liar");
    let mut keeper = Ended(
        keeper
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let errors = said(keeper.0.stderr.take().unwrap());
    let mut out = BufReader::new(keeper.0.stdout.take().unwrap());
    let lines = out.by_ref().lines().map(Result::unwrap);
    let before = lines.take_while(|l| l != sift_sys::sandbox::WORDS);
    let before = before.collect::<Vec<_>>();
    drop(keeper.0.stdin.take());
    let rest = std::io::read_to_string(out).unwrap();
    // Nor a word that something was refused
    assert_eq!((before, &*rest), (vec!["Sift".to_owned()], ""));
    assert_eq!(errors.join().unwrap(), "");
    assert!(keeper.0.wait().unwrap().success());

    let data = Arc::new(Data::open(&home.0.join("data")).unwrap());
    let now = Now {
        wall: std::time::SystemTime::now(),
        running: std::time::Duration::ZERO,
    };
    let marked = marks(&home, &data, now);
    let (records, _) = Records::open(&data, None, now).unwrap();
    let shelf = records.shelf().snapshot().unwrap();
    let mut all = traces::Traces::default();
    all.text("quokkel");
    for n in 0..LIES {
        let (hash, bad) = (lied(n), n % 4 < 3);
        assert_eq!(marked(&hash), bad, "{n}");
        assert_eq!(shelf.id(&hash).unwrap().is_none(), bad, "{n}");
        if bad {
            all.hash(&hash);
        }
    }
    assert!(shelf.id(&InfoHash([200; 20])).unwrap().is_some());
    drop((shelf, records, marked, data));
    let (found, _) = all.in_folder(&home.0.join("data"));
    assert_eq!(found, Vec::<String>::new());
}

/// Asked to end in each way a system has for it. On Windows this is done by hand: a test cannot send Ctrl+C there without
/// unsafe code.
#[cfg(unix)]
pub fn ends_in_order_when_asked() {
    let home = Home::new("signals");
    for signal in ["-INT", "-TERM", "-HUP"] {
        for group in [false, true] {
            let mut keeper = home.keeper().stderr(Stdio::piped()).spawn().unwrap();
            let mut first = [0; 4];
            let mut out = keeper.stdout.take().unwrap();
            out.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"Sift");
            // A terminal sends to the whole group, so to the crawler too
            let to = format!("{}{}", if group { "-" } else { "" }, keeper.id());
            let sent = Command::new("kill")
                .args([signal, "--", &to])
                .status()
                .unwrap();
            assert!(sent.success());
            let end = keeper.wait_with_output().unwrap();
            let why = String::from_utf8_lossy(&end.stderr);
            assert_eq!(end.status.code(), Some(0), "{signal} {group}: {why}");
        }
    }
}

/// The crawler that this keeper started.
#[cfg(target_os = "linux")]
fn crawler_of(keeper: u32) -> u32 {
    let children = fs::read_to_string(format!("/proc/{keeper}/task/{keeper}/children")).unwrap();
    children.trim().parse().unwrap()
}

/// Whether a crash leaves a dump depends on how the machine is set up, so this looks at what forbids it on each: the limit
/// where the kernel writes a file, the owner of its parts where the kernel hands it to a program.
#[cfg(target_os = "linux")]
pub fn the_crawlers_memory_is_nobodys() {
    use std::os::unix::fs::MetadataExt;
    let home = Home::new("memory");
    let (keeper, _out) = running(&home);
    let of = |id: u32, what: &str| PathBuf::from(format!("/proc/{id}/{what}"));
    let crawler = crawler_of(keeper.0.id());
    let owner = fs::metadata(of(crawler, "mem")).unwrap().uid();
    let limits = fs::read_to_string(of(crawler, "limits")).unwrap();
    drop(keeper);
    assert_eq!(owner, 0);
    let limit = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"));
    let limit: Vec<_> = limit.unwrap().split_whitespace().take(2).collect();
    assert_eq!(limit, ["0", "0"]);
}

/// Ctrl+Z reaches only the keeper, and has to halt the crawler with it.
#[cfg(target_os = "linux")]
pub fn ctrl_z_halts_both_and_both_go_on() {
    let home = Home::new("halt");
    let (mut keeper, mut out) = running(&home);
    let id = keeper.0.id();
    let crawler = crawler_of(id);
    // Behind a name in brackets: the state, the parent, the group and the session
    let stat = |id: u32| {
        let stat = fs::read_to_string(format!("/proc/{id}/stat")).unwrap();
        stat.rsplit_once(") ").unwrap().1.to_owned()
    };
    let halted = |id: u32| stat(id).starts_with('T');
    // Of its own, or a terminal would also reach the crawler
    let session = stat(crawler).split(' ').nth(3).map(str::parse);
    assert_eq!(session, Some(Ok(crawler)));
    let both = |want: bool| {
        let begun = Instant::now();
        while [id, crawler].map(halted) != [want; 2] {
            assert!(begun.elapsed() < Duration::from_secs(60), "{want}");
            thread::sleep(Duration::from_millis(5));
        }
    };
    let send = |signal: &str| {
        // As a terminal does: to the group that is in front
        let sent = Command::new("kill")
            .args([signal, "--", &format!("-{id}")])
            .status();
        assert!(sent.unwrap().success());
    };
    both(false);
    for _ in 0..3 {
        send("-TSTP");
        both(true);
        send("-CONT");
        both(false);
    }
    send("-INT");
    assert_eq!(keeper.0.wait().unwrap().code(), Some(0));
    assert_eq!(out.read_line(&mut String::new()).unwrap(), 0);
}
