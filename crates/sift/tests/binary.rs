//! The built program itself.

use sift_core::pipe::{Start, stop};
use sift_keeper::testkit::{Signer, rule_set};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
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

/// The program as it is built. It believes only the owner's key, so a good rule set signed with any other is none, and
/// without one there is no crawler (SPEC 4.9).
#[test]
fn run_takes_no_rule_set_of_a_test() {
    let home = home("rules");
    // Where each system looks
    let data = [
        "sift",
        ".local/share/sift",
        "Library/Application Support/sift",
    ];
    let signer = Signer::new();
    let file = signer.sign(rule_set(7));
    for dir in data {
        fs::create_dir_all(home.join(dir).join("rules")).unwrap();
        fs::write(home.join(dir).join("rules/rules.bin"), &file).unwrap();
    }
    let out = run_in(&home).stdin(Stdio::null()).output().unwrap();
    let logs = data.map(|dir| fs::read_to_string(home.join(dir).join("sift.log")));
    let log = logs.into_iter().find_map(Result::ok).unwrap();
    fs::remove_dir_all(&home).unwrap();
    assert_eq!(out.status.code(), Some(1));
    let why = String::from_utf8(out.stderr).unwrap();
    assert!(why.starts_with("sift: no rule set can be used"), "{why}");
    // The one or the other, depending on whether the owner has made a key
    let no_key = "rules/rules.bin: this Sift was built without a key to check it with";
    let not_ours = "rules/rules.bin: it is damaged, or not signed with a key this Sift knows";
    assert!(log.contains(no_key) || log.contains(not_ours), "{log}");
    assert!(log.contains("the crawler does not start"), "{log}");
    assert!(!log.contains("the crawler runs"), "{log}");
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

#[test]
fn go_on_takes_away_that_a_vpn_was_seen() {
    let dir = std::env::temp_dir().join(format!("sift-go-on-{}", std::process::id()));
    let names = [
        "APPDATA",
        "LOCALAPPDATA",
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
    ];
    let go_on = |known: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sift"));
        for name in names {
            c.env_remove(name);
            if known {
                c.env(name, &dir);
            }
        }
        c.arg("go-on").stdin(Stdio::null());
        c.output().expect("the program starts")
    };
    let places = sift_keeper::places::find(sift_keeper::places::System::HERE, |name| {
        names.contains(&name).then(|| dir.clone().into())
    });
    let data = places.unwrap().data;
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("vpn.seen"), "").unwrap();
    let first = go_on(true);
    let there = data.join("vpn.seen").exists();
    let second = go_on(true);
    fs::remove_dir_all(&dir).unwrap();
    let nowhere = go_on(false);

    assert!(first.status.success() && second.status.success() && !there);
    let said = |out: &[u8]| String::from_utf8_lossy(out).into_owned();
    assert!(said(&first.stdout).contains("your address"));
    assert!(said(&second.stdout).starts_with("Nothing was held back"));
    assert_eq!(nowhere.status.code(), Some(1));
    assert!(said(&nowhere.stderr).contains("does not say where"));
}
