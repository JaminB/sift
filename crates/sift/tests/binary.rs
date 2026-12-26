//! The built program itself.

use std::{
    fs,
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
