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
        let (status, failed) = memory.judge(sign);
        assert_eq!((status.sign, failed), (sign, None));
        status.held
    };
    // Never seen
    assert!(!held(Sign::NoVpn) && !held(Sign::NotKnown));
    // To say it before does nothing
    assert!(go_on(Some(places(&dir))).unwrap().starts_with("Nothing"));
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
    let mut memory = Memory::new(data);
    assert!(memory.judge(Sign::NoVpn).0.held);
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
    let (status, failed) = memory.judge(Sign::Vpn);
    assert!(!status.held);
    assert!(matches!(failed, Some(Event::NotSaved(Kept::VpnSeen, _))));
    // Said once
    let (status, failed) = memory.judge(Sign::NoVpn);
    assert!(status.held && failed.is_none());
    fs::remove_dir(&way).unwrap();
    assert!(memory.judge(Sign::NoVpn).0.held);
    go_on(Some(places(&dir))).unwrap();
    assert!(!memory.judge(Sign::NoVpn).0.held);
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
    let told = (0..1000).filter(|n| {
        let status = if n % 2 == 0 { gone } else { on };
        !memory.news(status, 2 * SEC).is_empty()
    });
    assert_eq!(told.count(), TOLD - 6);
    // The last state is not lost
    let mut memory_says = |at| memory.news(gone, at).len();
    assert_eq!(memory_says(HOUR), 0);
    assert_eq!(memory_says(HOUR + SEC), 2);
}
