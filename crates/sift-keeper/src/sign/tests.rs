use super::*;
use crate::files::tests::Dir;
use sift_wire::egress::Understood;
use std::{fs, path::PathBuf};

const SEC: Duration = Duration::from_secs(1);

fn direct() -> Egress {
    Egress::Direct {
        dns: None,
        understood: Understood::read(Understood::WORDS).unwrap(),
    }
}

#[test]
fn only_direct_is_looked_at() {
    for (seen, want) in [
        (Seen::On, Sign::Vpn),
        (Seen::NotSeen, Sign::NoVpn),
        (Seen::NotKnown, Sign::NotKnown),
    ] {
        assert_eq!(Sign::of(&direct(), || seen), Some(want));
    }
    let never = || panic!("nobody asked");
    let config = PathBuf::from("invented");
    let proxy = sift_wire::socks::Proxy::new("192.0.2.1:1080".parse().unwrap()).unwrap();
    for (egress, want) in [
        (Egress::Unset, None),
        (Egress::WireGuard { config }, Some(Sign::Tunnel)),
        (Egress::Socks5 { proxy, login: None }, Some(Sign::Proxy)),
        (
            Egress::Interface {
                name: "x".into(),
                dns: None,
            },
            None,
        ),
    ] {
        assert_eq!(Sign::of(&egress, never), want);
    }
}

const ALL: [Sign; 5] = [
    Sign::Tunnel,
    Sign::Proxy,
    Sign::Vpn,
    Sign::NoVpn,
    Sign::NotKnown,
];

/// SPEC 6.4: what Sift sees, and nothing about what it is worth.
#[test]
fn the_words_promise_nothing() {
    let promises = |text: &str| {
        let text = text.to_lowercase();
        let words = [
            "safe", "hidden", "hide", "anonym", "protect", "secur", "private", "clean", "verified",
        ];
        words.iter().any(|word| text.contains(word))
    };
    let mut said: Vec<_> = ALL.map(|sign| sign.to_string()).into();
    said.extend([Event::VpnGone, Event::WithoutVpn].map(|event| event.to_string()));
    assert!(!said.iter().any(|text| promises(text)));
    assert!(promises("You are Protected"));
    assert!(said[2].contains("seems") && said[2].contains("guess"));
    for text in &said[3..5] {
        assert!(
            text.contains("your address") && text.contains("wireguard") && text.contains("socks5")
        );
    }
    // That Sift cannot stop for a VPN it cannot tell
    assert!(said[4].contains("goes on sending"));
    assert!(said[5].contains("sift go-on"));
}

fn places(dir: &Dir) -> Places {
    Places {
        config: dir.0.join("sift.toml"),
        data: dir.0.clone(),
    }
}

/// Each state before, each after, and with and without the owner's word.
#[test]
fn a_vpn_that_is_gone_holds_until_it_is_back_or_the_owner_goes_on() {
    let dir = Dir::new("sign-held");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let mut memory = Memory::new(data.clone());
    let mut held = |sign| {
        assert_eq!(memory.remember(sign), None);
        let status = memory.judge(sign);
        assert_eq!(status.sign, sign);
        status.held
    };
    // Never seen
    assert!(!held(Sign::NoVpn) && !held(Sign::NotKnown));
    // To say it before does nothing
    assert!(
        go_on(Some(places(&dir)))
            .unwrap()
            .starts_with("There was nothing")
    );
    assert!(!held(Sign::Vpn));
    for gone in [Sign::NoVpn, Sign::NotKnown, Sign::NoVpn] {
        assert!(held(gone));
    }
    // Back
    assert!(!held(Sign::Vpn));
    assert!(held(Sign::NotKnown));
    // The owner says so while Sift runs
    assert!(
        go_on(Some(places(&dir)))
            .unwrap()
            .starts_with("Sift goes on")
    );
    assert!(!held(Sign::NotKnown) && !held(Sign::NoVpn));
    // And only for that loss
    assert!(!held(Sign::Vpn));
    assert!(held(Sign::NoVpn));
    // Said while one is on, it does not count for later
    assert!(!held(Sign::Vpn));
    go_on(Some(places(&dir))).unwrap();
    assert!(!held(Sign::Vpn));
    assert!(held(Sign::NoVpn));

    // A new start knows it, and the file says nothing else
    let memory = Memory::new(data);
    assert!(memory.judge(Sign::NoVpn).held);
    assert_eq!(fs::read(dir.0.join("vpn.seen")).unwrap(), b"");
    assert!(go_on(None).is_err());
}

/// The file cannot be written: a folder is in the way of it.
#[test]
fn a_vpn_that_could_not_be_written_down_holds_all_the_same() {
    let dir = Dir::new("sign-unsaved");
    let mut memory = Memory::new(Arc::new(Data::open(&dir.0).unwrap()));
    let way = dir.0.join("vpn.seen.tmp");
    fs::create_dir(&way).unwrap();
    assert!(!memory.judge(Sign::Vpn).held);
    let failed = memory.remember(Sign::Vpn);
    assert!(matches!(failed, Some(Event::NotSaved(Kept::VpnSeen, _))));
    // Said once
    assert!(memory.judge(Sign::NoVpn).held);
    assert_eq!(memory.remember(Sign::NoVpn), None);
    // It is not there to be taken away, and that is all this can know
    let said = go_on(Some(places(&dir))).unwrap();
    assert!(said.contains("it still holds"));
    assert!(memory.judge(Sign::NoVpn).held);
    memory.try_again();
    assert!(memory.judge(Sign::NoVpn).held);
    fs::remove_dir(&way).unwrap();
    memory.try_again();
    assert!(dir.0.join("vpn.seen").exists());
    assert!(memory.judge(Sign::NoVpn).held);
    go_on(Some(places(&dir))).unwrap();
    assert!(!memory.judge(Sign::NoVpn).held);
}

/// As when the file was made and the folder could not be synced after that.
#[test]
fn a_write_that_failed_and_left_the_file_does_not_undo_what_the_owner_says() {
    let dir = Dir::new("sign-half");
    let mut memory = Memory::new(Arc::new(Data::open(&dir.0).unwrap()));
    fs::create_dir(dir.0.join("vpn.seen.tmp")).unwrap();
    assert!(memory.remember(Sign::Vpn).is_some());
    fs::write(dir.0.join("vpn.seen"), "").unwrap();
    memory.try_again();
    assert!(memory.judge(Sign::NoVpn).held);
    go_on(Some(places(&dir))).unwrap();
    memory.try_again();
    assert!(!memory.judge(Sign::NoVpn).held);
}

/// SPEC 6.4: only a directory that is there and has no such file says that no VPN was ever seen.
#[test]
fn what_cannot_be_told_holds() {
    let dir = Dir::new("sign-gone");
    let away = dir.0.join("data");
    let places = || {
        Some(Places {
            config: dir.0.join("sift.toml"),
            data: away.clone(),
        })
    };
    // Windows does not let go of a directory with a lock in it, so this one is not opened as Sift does
    let memory = Memory::new(Arc::new(Data::nowhere(&away)));
    assert!(memory.judge(Sign::NoVpn).held && memory.judge(Sign::NotKnown).held);
    assert!(!memory.judge(Sign::Vpn).held);
    assert!(go_on(places()).is_err());
    fs::create_dir(&away).unwrap();
    assert!(!memory.judge(Sign::NoVpn).held);

    // One that is no file, and one that holds something
    let seen = away.join("vpn.seen");
    fs::create_dir(&seen).unwrap();
    assert!(memory.judge(Sign::NoVpn).held);
    fs::remove_dir(&seen).unwrap();
    fs::write(&seen, "plum").unwrap();
    assert!(memory.judge(Sign::NoVpn).held);
    fs::remove_file(&seen).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        symlink(dir.0.join("nothing"), &seen).unwrap();
        assert!(memory.judge(Sign::NoVpn).held);
        go_on(places()).unwrap();
        assert!(!memory.judge(Sign::NoVpn).held);
        // A file that nobody may read, and a directory that nobody may look into. Root may
        let mode = |path: &std::path::Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        fs::write(&seen, "").unwrap();
        mode(&seen, 0);
        assert!(memory.judge(Sign::NoVpn).held);
        fs::remove_file(&seen).unwrap();
        mode(&away, 0);
        let hidden = fs::symlink_metadata(&seen).unwrap_err().kind();
        let held = memory.judge(Sign::NoVpn).held;
        let said = go_on(places());
        mode(&away, 0o700);
        // The owner hears why, and not that the file is not there
        if hidden != std::io::ErrorKind::NotFound {
            assert_eq!(said, Err(files::Error::Io("vpn.seen", hidden)));
        }
        assert_eq!(held, hidden != std::io::ErrorKind::NotFound);
    }
}

#[test]
fn each_change_is_told_once_and_a_flood_is_not() {
    let dir = Dir::new("sign-news");
    let mut memory = Memory::new(Arc::new(Data::open(&dir.0).unwrap()));
    let status = |sign, held| Status { sign, held };
    let (on, gone) = (status(Sign::Vpn, false), status(Sign::NoVpn, true));
    for (status, want) in [
        (on, vec![Event::Way(Sign::Vpn)]),
        (on, vec![]),
        (gone, vec![Event::Way(Sign::NoVpn), Event::VpnGone]),
        (
            status(Sign::NotKnown, true),
            vec![Event::Way(Sign::NotKnown)],
        ),
        (status(Sign::NotKnown, false), vec![Event::WithoutVpn]),
        (gone, vec![Event::Way(Sign::NoVpn), Event::VpnGone]),
        (on, vec![Event::Way(Sign::Vpn)]),
    ] {
        assert_eq!(memory.news(status, SEC), want);
    }
}

/// It comes and goes, and then stays as it is. What was said last is true again within a minute, and while it goes on the
/// last word is never that a VPN seems to be on.
#[test]
fn the_limit_leaves_no_wrong_last_word() {
    let dir = Dir::new("sign-last");
    let data = Arc::new(Data::open(&dir.0).unwrap());
    let status = |on: bool| Status {
        sign: if on { Sign::Vpn } else { Sign::NoVpn },
        held: !on,
    };
    for each in [1, 7, 10, 59, 61, 300] {
        for ends_on in [false, true] {
            let mut memory = Memory::new(data.clone());
            let (mut told, mut last, mut lasting) = (0, None, 0);
            for at in 0..7200u32 {
                let on = if at < 5400 {
                    at / each % 2 == 0
                } else {
                    ends_on
                };
                lasting = if at < 5400 { 0 } else { lasting + 1 };
                let news = memory.news(status(on), at * SEC);
                told += u32::from(!news.is_empty() && at < 3600);
                last = news.last().copied().or(last);
                let says_on = last == Some(Event::Way(Sign::Vpn));
                // The next look after it went
                assert!(on || !says_on, "{each} {at}");
                assert!(lasting <= 62 || says_on == ends_on, "{each} {at}");
            }
            assert!(told <= 80, "{each}: {told}");
        }
    }
}
