//! `sift run` with the real crawler in its sandbox. The keeper is this program and not `sift`: one that is built believes
//! only the owner's key, and there is no rule set of his in this repository. Everything but the key is the same.

use super::{ROLE, myself, signals};
#[path = "world.rs"]
mod world;
use sift_core::mark::{InstallKey, Mark};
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
    let sift = Path::new(env!("CARGO_BIN_EXE_sift"));
    let ended = sift_keeper::testkit::run(&places, crawler, sift, "crawler", &keys);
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
        let mut keeper = Ended(keeper.stdin(Stdio::piped()).spawn().unwrap());
        let out = keeper.0.stdout.take().unwrap();
        let reading = std::thread::spawn(move || std::io::read_to_string(out).unwrap());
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
        reading.join().unwrap()
    };
    let world = world::World::new();
    let said = run(&world, &|told| told.gave.len() == 2);
    let told = world.told(world::Told::clone);
    assert!(told.looked > 0);
    assert!(
        told.named > 0 && told.gave.iter().all(|(_, times)| *times == 1),
        "{told:?}"
    );

    // One is kept, and it is read back as it came
    let data = std::sync::Arc::new(Data::open(&home.0.join("data")).unwrap());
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

    // Of the other one there is a mark
    let key = fs::read(home.0.join("data/install.key")).unwrap();
    let key = InstallKey::new(key.try_into().unwrap());
    let made = install_key(&data, now.wall, [0; 32]).unwrap();
    let (deny, events) = Deny::open(data.clone(), made, 1000, now).unwrap();
    assert_eq!(events, []);
    assert!(deny.holds(&Mark::of(&key, &world::REFUSED)));
    assert!(!deny.holds(&Mark::of(&key, &world::KEPT)));
    drop((deny, data));

    // And nothing else, in no file and in nothing that was said. Nor is a peer's address anywhere
    let hex = |hash: &InfoHash| {
        hash.0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let mut secrets = vec![
        b"quokkel".to_vec(),
        world::REFUSED.0.to_vec(),
        hex(&world::REFUSED).into(),
    ];
    secrets.extend(world::peers().map(|peer| peer.to_vec()));
    let has = |bytes: &[u8], what: &[u8]| {
        bytes
            .windows(what.len())
            .any(|w| w.eq_ignore_ascii_case(what))
    };
    let mut files = Vec::new();
    let list = |folder: &str| fs::read_dir(home.0.join(folder)).unwrap();
    for entry in list("data").chain(list("data/index")) {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            assert!(!secrets.iter().any(|s| has(&bytes, s)), "{path:?}");
            files.push(path.file_name().unwrap().to_owned().into_string().unwrap());
        }
    }
    files.sort();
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
    assert!(!secrets.iter().any(|s| has(said.as_bytes(), s)));

    // The next run knows whom to ask without the list, and fetches neither again
    let world = world::World::new();
    let sampled = std::cell::Cell::new(None);
    run(&world, &|told| {
        if told.samples > 0 && sampled.get().is_none() {
            sampled.set(Some(std::time::Instant::now()));
        }
        // Time enough to ask for peers, which the first run did within a second
        sampled.get().is_some_and(|at| at.elapsed().as_secs() >= 3)
    });
    let told = world.told(world::Told::clone);
    assert_eq!((told.named, told.looked, told.gave), (0, 0, vec![]));

    // The words of the index are looked at by themselves, since its bytes do not show them. The kept one comes into it 30 s
    // later or at the next start, so it may not be there before the index has followed once more
    let folder = home.0.join("data/index");
    let mut said = words(&folder);
    let data = std::sync::Arc::new(Data::open(&home.0.join("data")).unwrap());
    let (records, _) = Records::open(&data, None, now).unwrap();
    let index = records.index().unwrap();
    let began = std::time::Instant::now();
    while index.state() != State::Ready {
        assert!(began.elapsed().as_secs() < 90);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(index.stop(std::time::Duration::from_secs(90)));
    said.append(&mut words(&folder));
    assert!(["plum", "marble"].iter().all(|word| said.contains(*word)));
    assert!(!said.iter().any(|word| word.contains("quokkel")));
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
