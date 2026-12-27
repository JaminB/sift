//! The built program itself.

use sift_core::pipe::{Start, stop};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn sift(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sift"))
        .args(args)
        .output()
        .expect("the program starts")
}

#[test]
fn prints_its_version() {
    let out = sift(&["--version"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.trim_end(), concat!("sift ", env!("CARGO_PKG_VERSION")));
}

#[test]
fn an_unknown_option_exits_with_2_and_is_not_repeated() {
    let out = sift(&["--\u{1b}[31mred"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.contains(&0x1b));
}

/// A folder that stands for a user's home, so that no test touches the real one.
fn home(name: &str) -> PathBuf {
    let name = format!("sift-home-{name}-{}", std::process::id());
    let home = std::env::temp_dir().join(name);
    fs::create_dir_all(&home).unwrap();
    home
}

fn run_in(home: &Path) -> Command {
    let mut keeper = Command::new(env!("CARGO_BIN_EXE_sift"));
    keeper.arg("run");
    for name in ["HOME", "APPDATA", "LOCALAPPDATA"] {
        keeper.env(name, home);
    }
    for name in ["XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
        keeper.env_remove(name);
    }
    keeper
}

fn config_that_is_wrong(home: &Path) {
    // Where each system looks
    for dir in ["sift", ".config/sift", "Library/Application Support/sift"] {
        fs::create_dir_all(home.join(dir)).unwrap();
        fs::write(home.join(dir).join("sift.toml"), "[filter]\n").unwrap();
    }
}

#[test]
fn run_ends_with_words_when_the_config_is_wrong() {
    let home = home("config");
    config_that_is_wrong(&home);
    let out = run_in(&home).output().unwrap();
    fs::remove_dir_all(&home).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.starts_with(b"sift: "));
}

/// A service manager may close it, and Sift goes on.
#[test]
fn run_does_not_need_its_output() {
    let home = home("closed");
    config_that_is_wrong(&home);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = run_in(&home).stdout(writer).output().unwrap();
    fs::remove_dir_all(&home).unwrap();
    // It came as far as the config
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.starts_with(b"sift: "));
}

/// The real crawler, stuck: the pipe it writes to is full and nobody reads. It must not outlive its keeper by more than
/// its grace.
#[test]
fn a_stuck_crawler_ends_without_its_keeper() {
    // How much a pipe holds is found out with another one, since a write that stands still in here would hold on to the
    // end that the crawler gets
    let (reader, mut writer) = std::io::pipe().unwrap();
    let (count, counted) = mpsc::channel();
    let filler =
        thread::spawn(move || while writer.write_all(&[0]).is_ok() && count.send(()).is_ok() {});
    let mut holds = 0;
    while counted.recv_timeout(Duration::from_secs(1)).is_ok() {
        holds += 1;
    }
    drop(reader);
    filler.join().unwrap();
    let (reader, mut output) = std::io::pipe().unwrap();
    (0..holds).for_each(|_| output.write_all(&[0]).unwrap());

    let mut crawler = Command::new(env!("CARGO_BIN_EXE_sift"))
        .arg("crawler")
        .stdin(Stdio::piped())
        .stdout(output)
        .spawn()
        .unwrap();
    let mut to = crawler.stdin.take().unwrap();
    for frame in Start::default().frames().unwrap() {
        to.write_all(frame.bytes()).unwrap();
    }
    to.write_all(stop().bytes()).unwrap();
    thread::sleep(Duration::from_secs(1));
    assert!(crawler.try_wait().unwrap().is_none(), "it is not stuck");
    drop(to);
    let begun = Instant::now();
    let end = loop {
        match crawler.try_wait().unwrap() {
            None if begun.elapsed() < Duration::from_secs(60) => {
                thread::sleep(Duration::from_millis(50));
            }
            end => break end,
        }
    };
    let _ = crawler.kill();
    drop(reader);
    assert_eq!(end.expect("it is still there").code(), Some(1));
}

/// Without a keeper at the other end it has nothing to do, and it says nothing.
#[test]
fn a_crawler_without_a_keeper_ends() {
    let out = Command::new(env!("CARGO_BIN_EXE_sift"))
        .arg("crawler")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    // The coverage build says there that it could not write its file
    let words = String::from_utf8(out.stderr).unwrap();
    assert_eq!(words.lines().find(|l| !l.starts_with("LLVM Profile")), None);
}

/// `sift run` with its crawler, asked to end in each way a system has for it. On Windows this is done by hand: a test
/// cannot send Ctrl+C there without unsafe code.
#[cfg(unix)]
#[test]
fn run_ends_in_order_when_asked() {
    use std::os::unix::process::CommandExt;

    let home = home("signals");
    for signal in ["-INT", "-TERM", "-HUP"] {
        for group in [false, true] {
            let mut keeper = run_in(&home)
                .process_group(0)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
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
    fs::remove_dir_all(&home).unwrap();
}

/// Ended however the test ends, and its crawler with it.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `sift run`, once it has said what holds its crawler, which it says when the crawler has started. The rest of what it
/// says has to be kept, or it would write to nobody.
fn running(home: &Path) -> (Ended, BufReader<ChildStdout>) {
    let mut keeper = run_in(home);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut keeper, 0);
    let mut keeper = Ended(keeper.stdout(Stdio::piped()).spawn().unwrap());
    let mut out = BufReader::new(keeper.0.stdout.take().unwrap());
    let said = out.by_ref().lines().map(Result::unwrap);
    assert!(said.take_while(|l| l != sift_sys::sandbox::WORDS).count() < 9);
    (keeper, out)
}

/// The real program in the real sandbox, on every system. A crawler that cannot start would end the keeper before that.
#[test]
fn run_says_what_holds_the_crawler() {
    let home = home("sandbox");
    let (mut keeper, _out) = running(&home);
    assert!(keeper.0.try_wait().unwrap().is_none());
    drop(keeper);
    let find = |dir: PathBuf| fs::read_to_string(dir.join("sift.log")).ok();
    let log = [
        "sift",
        ".local/share/sift",
        "Library/Application Support/sift",
    ]
    .iter()
    .find_map(|d| find(home.join(d)));
    fs::remove_dir_all(&home).unwrap();
    let word = if cfg!(target_os = "macos") {
        "the crawler runs, and the system does not hold it in a sandbox"
    } else {
        "the crawler runs in its sandbox"
    };
    assert!(log.unwrap().contains(word));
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
#[test]
fn the_crawlers_memory_is_nobodys() {
    use std::os::unix::fs::MetadataExt;
    let home = home("memory");
    let (keeper, _out) = running(&home);
    let of = |id: u32, what: &str| PathBuf::from(format!("/proc/{id}/{what}"));
    let crawler = crawler_of(keeper.0.id());
    let owner = fs::metadata(of(crawler, "mem")).unwrap().uid();
    let limits = fs::read_to_string(of(crawler, "limits")).unwrap();
    drop(keeper);
    fs::remove_dir_all(&home).unwrap();
    assert_eq!(owner, 0);
    let limit = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"));
    let limit: Vec<_> = limit.unwrap().split_whitespace().take(2).collect();
    assert_eq!(limit, ["0", "0"]);
}

/// Ctrl+Z reaches only the keeper, and has to halt the crawler with it.
#[cfg(target_os = "linux")]
#[test]
fn ctrl_z_halts_both_and_both_go_on() {
    let home = home("halt");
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
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn setup_imports_a_config_and_shows_no_key() {
    let dir = std::env::temp_dir().join(format!("sift-setup-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let source = dir.join("given.conf");
    let setup = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sift"));
        for name in [
            "APPDATA",
            "LOCALAPPDATA",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ] {
            c.env(name, &dir);
        }
        c.arg("setup").arg(&source).stdin(Stdio::null());
        c.output().expect("the program starts")
    };
    let key = format!("{}A=", "K".repeat(42));
    let conf = |line: &str| {
        format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.64.1.2\n{line}\n[Peer]\nPublicKey = {key}\n\
             Endpoint = 192.0.2.7:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
    };

    fs::write(&source, conf(&format!("Marble = {key}"))).unwrap();
    let refused = setup();
    fs::write(&source, conf("DNS = 10.64.0.1")).unwrap();
    let done = setup();
    // No answer comes, so the tunnel that is there stays
    let again = setup();
    fs::remove_dir_all(&dir).unwrap();

    assert_eq!(refused.status.code(), Some(1));
    let why = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(why.contains("line 4: unknown key"), "{why}");
    assert!(done.status.success());
    let said = String::from_utf8_lossy(&done.stdout).into_owned();
    assert!(said.contains("192.0.2.7:51820") && said.contains("tunnel.conf"));
    assert_eq!(again.status.code(), Some(1));
    for out in [refused, done, again] {
        for text in [out.stdout, out.stderr] {
            assert!(!String::from_utf8_lossy(&text).contains("KKK"));
        }
    }
}
