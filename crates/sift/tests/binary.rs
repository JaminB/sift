//! The built program itself.

use std::{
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
