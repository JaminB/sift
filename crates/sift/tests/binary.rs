//! The built program itself.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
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
    std::fs::create_dir_all(&home).unwrap();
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

#[test]
fn run_ends_with_words_when_the_config_is_wrong() {
    let home = home("config");
    // Where each system looks
    for dir in ["sift", ".config/sift", "Library/Application Support/sift"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
        std::fs::write(home.join(dir).join("sift.toml"), "[filter]\n").unwrap();
    }
    let out = run_in(&home).output().unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.starts_with(b"sift: "));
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
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

/// `sift run` with its crawler, asked to end in each way a system has for it. On Windows this is done by hand: a test
/// cannot send Ctrl+C there without unsafe code.
#[cfg(unix)]
#[test]
fn run_ends_in_order_when_asked() {
    use std::{io::Read, os::unix::process::CommandExt, thread, time::Duration};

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
            // Until the crawler has its own handling of signals in place
            thread::sleep(Duration::from_millis(1000));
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
    std::fs::remove_dir_all(&home).unwrap();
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
