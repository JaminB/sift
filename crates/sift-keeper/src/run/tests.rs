use super::*;
use crate::files::tests::{Dir, loosen};
use sift_sys::owner_only;
use std::{fs, io::Write, path::PathBuf};

fn secret(dir: &Dir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.0.join(name);
    let mut file = owner_only::create(&path).unwrap();
    file.write_all(bytes).unwrap();
    path
}

#[test]
fn the_crawler_is_handed_the_key_the_tunnel_and_the_budgets() {
    let dir = Dir::new("start");
    let data = Data::open(&dir.0).unwrap();
    let nothing = start(&Config::default(), &data).unwrap();
    assert_eq!(nothing, Start::default());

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
    assert_eq!(start(&config, &data).unwrap(), Start::new(want));
}

/// SPEC 4.9: then there is no crawler.
#[test]
fn a_key_or_tunnel_that_cannot_be_used_ends_the_start() {
    let dir = Dir::new("no-start");
    let data = Data::open(&dir.0).unwrap();
    let config = Config {
        egress: Egress::WireGuard {
            config: dir.0.join("none.conf"),
        },
        ..Config::default()
    };
    assert!(start(&config, &data).is_err());

    let key = secret(&dir, "install.key", &[7; 31]);
    let unreadable = start(&Config::default(), &data).unwrap_err();
    assert_eq!(unreadable, files::Error::Unreadable("install.key"));
    loosen(&key);
    let loose = start(&Config::default(), &data).unwrap_err();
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
    let mut log = Shared::new(Log::open(&data).unwrap(), Crawler::default().stopper());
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
