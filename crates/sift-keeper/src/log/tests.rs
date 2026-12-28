use super::*;
use crate::files::tests::{Dir, loosen};
use std::{fs, time::Duration};

const NOW: SystemTime = UNIX_EPOCH;

fn text(dir: &Dir, name: &str) -> String {
    fs::read_to_string(dir.0.join(name)).unwrap()
}

/// Fills `sift.log` up to `left` bytes short of its size, in lines.
fn fill(dir: &Dir, left: u64) {
    let mut f = owner_only::create(&dir.0.join(NAME)).unwrap();
    let mut old = "plum\n".repeat(MAX_BYTES as usize / 5);
    old.truncate((MAX_BYTES - left) as usize - 1);
    f.write_all((old + "\n").as_bytes()).unwrap();
}

#[test]
fn events_become_lines_and_a_new_start_adds_to_them() {
    let dir = Dir::new("lines");
    let data = Data::open(&dir.0).unwrap();
    for event in [Event::NoWayOut, Event::SetAside(Kept::Nodes)] {
        Log::open(&data).unwrap().write(event, NOW);
    }
    assert_eq!(
        text(&dir, NAME),
        "1970-01-01T00:00:00Z no way out is chosen: nothing is sent\n\
         1970-01-01T00:00:00Z nodes.bin could not be read and was set aside\n"
    );
    assert!(owner_only::is(&File::open(dir.0.join(NAME)).unwrap()).unwrap());
}

#[test]
fn every_event_is_one_line_that_the_second_guard_leaves_alone() {
    for event in [
        Event::Started,
        Event::Stopped,
        Event::NoWayOut,
        Event::Way(Sign::Tunnel),
        Event::Way(Sign::Proxy),
        Event::Way(Sign::Vpn),
        Event::Way(Sign::NoVpn),
        Event::Way(Sign::NotKnown),
        Event::VpnGone,
        Event::WithoutVpn,
        Event::SetAside(Kept::Endpoint),
        Event::Unreadable(Kept::Deny),
        Event::Loose(Kept::InstallKey),
        Event::NotSaved(Kept::Nodes, io::ErrorKind::StorageFull),
        Event::SavedAgain(Kept::Deny),
        Event::RulesInUse(u64::MAX),
        Event::RulesRefused(Source::File, Refused::Signature),
        Event::NoRules,
        Event::DenyMissing,
        Event::DenyCutOff,
        Event::DenyLost,
        Event::DenyMany,
        Event::DenyCrowded,
        Event::DenyTooFast,
        Event::DenyFull,
        Event::StoreMade,
        Event::StoreUpgraded,
        Event::StoreLeftOut(u64::MAX, u64::MAX),
        Event::IndexMade(Why::None),
        Event::IndexMade(Why::Damaged),
        Event::IndexMade(Why::Other),
        Event::IndexMade(Why::Fell),
        Event::IndexMade(Why::Asked),
        Event::IndexNotSaved(io::ErrorKind::StorageFull),
        Event::IndexSavedAgain,
        Event::IndexOff,
        Event::IndexNotOurs,
        Event::IndexCut(u64::MAX),
        Event::StoreMended,
        Event::Crawler(pipe::Event::WayOutReady),
        Event::Crawler(pipe::Event::WayOutLost),
        Event::Crawler(pipe::Event::NoLandlock),
        Event::Crawler(pipe::Event::AddressForbidden),
        Event::Crawler(pipe::Event::ProxyUnreachable),
        Event::Crawler(pipe::Event::ProxySilent),
        Event::Crawler(pipe::Event::ProxyClosed),
        Event::Crawler(pipe::Event::ProxyLogin),
        Event::Crawler(pipe::Event::ProxyNoDatagrams),
        Event::Crawler(pipe::Event::ProxyRefused),
        Event::Crawler(pipe::Event::ProxyRelay),
        Event::Crawler(pipe::Event::ProxyNonsense),
        Event::Sandboxed,
        Event::NotOffline,
        Event::CrawlerCutShort(u64::MAX),
        Event::CrawlerEnded(Fault::Died),
        Event::Lost(u64::MAX),
    ] {
        let said = event.to_string();
        assert!(!said.is_empty() && !said.contains(char::is_control));
        assert_eq!(redact(&said), said);
    }
}

const FIELDS: [&str; 9] = [
    "Kept",
    "io::ErrorKind",
    "u64",
    "pipe::Event",
    "Fault",
    "Source",
    "Refused",
    "Sign",
    "Why",
];

/// What the fields of `Event` may be. Anything else could carry a name, an address or a hash into the log.
fn odd_field(source: &str) -> Option<&str> {
    let body = source
        .split_once("pub enum Event {\n")?
        .1
        .split_once("\n}")?
        .0;
    body.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .find(|l| {
            let l = l.trim_end_matches(',');
            match l.split_once('(') {
                Some((_, fields)) => !fields
                    .trim_end_matches(')')
                    .split(", ")
                    .all(|f| FIELDS.contains(&f)),
                None => !l.chars().all(char::is_alphanumeric),
            }
        })
}

#[test]
fn no_event_has_room_for_a_strangers_words() {
    let source = include_str!("../log.rs");
    assert!(source.contains("pub enum Event {\n"));
    assert_eq!(odd_field(source), None);
    // The scan can fail
    for bad in [
        "A(String)",
        "A(Kept, &'static str)",
        "A(Ipv4Addr)",
        "A([u8; 20])",
        "A { name: String }",
    ] {
        let source = format!("pub enum Event {{\n    Fine,\n    {bad},\n}}\n");
        assert_eq!(odd_field(&source), Some(format!("{bad},").as_str()));
    }
}

#[test]
fn a_full_log_becomes_the_older_one() {
    let dir = Dir::new("rotate");
    let data = Data::open(&dir.0).unwrap();
    let last = line(Event::Stopped, NOW);
    fill(&dir, last.len() as u64);
    fs::write(dir.0.join("sift.log.1"), "older still").unwrap();
    let mut log = Log::open(&data).unwrap();
    // To the last byte
    log.write(Event::Stopped, NOW);
    assert_eq!(text(&dir, NAME).len() as u64, MAX_BYTES);
    assert_eq!(text(&dir, "sift.log.1"), "older still");
    log.write(Event::NoWayOut, NOW);
    assert_eq!(text(&dir, NAME), line(Event::NoWayOut, NOW));
    assert!(text(&dir, "sift.log.1").ends_with(&last));
    for name in [NAME, "sift.log.1"] {
        assert!(owner_only::is(&File::open(dir.0.join(name)).unwrap()).unwrap());
    }
}

#[test]
fn a_log_that_cannot_be_moved_aside_starts_afresh() {
    let dir = Dir::new("stuck");
    let data = Data::open(&dir.0).unwrap();
    fill(&dir, 1);
    // A folder that is not empty is in the way on every system
    fs::create_dir_all(dir.0.join("sift.log.1/plum")).unwrap();
    let mut log = Log::open(&data).unwrap();
    log.write(Event::Stopped, NOW);
    assert_eq!(text(&dir, NAME), line(Event::Stopped, NOW));
}

#[test]
fn a_line_cut_off_by_a_crash_does_not_swallow_the_next() {
    let dir = Dir::new("torn");
    let data = Data::open(&dir.0).unwrap();
    Log::open(&data).unwrap().write(Event::Stopped, NOW);
    let mut f = OpenOptions::new()
        .append(true)
        .open(dir.0.join(NAME))
        .unwrap();
    f.write_all(b"1970-01-01T00").unwrap();
    let mut log = Log::open(&data).unwrap();
    log.write(Event::Stopped, NOW);
    log.write(Event::Stopped, NOW);
    let whole = line(Event::Stopped, NOW);
    assert_eq!(
        text(&dir, NAME),
        format!("{whole}1970-01-01T00\n{whole}{whole}")
    );
}

#[test]
fn lines_that_could_not_be_written_are_counted() {
    let dir = Dir::new("lost");
    let data = Data::open(&dir.0).unwrap();
    let mut log = Log::open(&data).unwrap();
    // Someone opens the log to others, and Sift has to open it again
    loosen(&dir.0.join(NAME));
    log.file = None;
    log.write(Event::Stopped, NOW);
    log.write(Event::Stopped, NOW);
    assert_eq!(text(&dir, NAME), "");
    fs::remove_file(dir.0.join(NAME)).unwrap();
    log.write(Event::NoWayOut, NOW);
    log.write(Event::Stopped, NOW);
    let want = [Event::Lost(2), Event::NoWayOut, Event::Stopped].map(|e| line(e, NOW));
    assert_eq!(text(&dir, NAME), want.concat());
}

#[test]
fn a_log_others_can_open_is_refused() {
    let dir = Dir::new("loose-log");
    let data = Data::open(&dir.0).unwrap();
    drop(Log::open(&data).unwrap());
    loosen(&dir.0.join(NAME));
    assert_eq!(Log::open(&data).err(), Some(Error::Loose(NAME)));
    fs::remove_file(dir.0.join(NAME)).unwrap();
    fs::create_dir(dir.0.join(NAME)).unwrap();
    assert!(matches!(Log::open(&data), Err(Error::Io(NAME, _))));
}

#[test]
fn times_are_utc() {
    for (secs, said) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_399, "2000-02-28T23:59:59Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (951_868_800, "2000-03-01T00:00:00Z"),
        (1_798_273_800, "2026-12-26T08:30:00Z"),
        (4_107_542_400, "2100-03-01T00:00:00Z"),
    ] {
        assert_eq!(utc(secs), said);
    }
    let before = UNIX_EPOCH - Duration::from_secs(1);
    assert!(line(Event::Stopped, before).starts_with("1970-01-01T00:00:00Z "));
}

#[test]
fn addresses_and_long_hex_runs_go() {
    let hash = "0123456789abcdefABCDEF0123456789abcdef01";
    for (text, want) in [
        (hash.to_owned(), "[hidden]"),
        (hash[..32].to_owned(), "[hidden]"),
        (format!("key={hash},"), "key=[hidden],"),
        // Glued to letters it is still a hash
        (format!("xyz{hash}xyz"), "xyz[hidden]xyz"),
        (hash.repeat(3), "[hidden]"),
        (format!("{hash} {hash}"), "[hidden] [hidden]"),
        ("192.0.2.1".into(), "[address]"),
        ("to 192.0.2.1:6881.".into(), "to [address]:6881."),
        ("at 192.0.2.1.".into(), "at [address]"),
        ("v192.0.2.1x".into(), "v[address]x"),
        ("001.002.003.004".into(), "[address]"),
        ("7.192.0.2.1".into(), "[address]"),
        ("é192.0.2.1é".into(), "é[address]é"),
    ] {
        assert_eq!(redact(&text), want, "{text}");
    }
}

#[test]
fn what_only_looks_like_one_stays() {
    for text in [
        "",
        "version 0.8.0",
        "0.8.0-rc.1",
        "1.2.3",
        "1.2.3.",
        "256.1.1.1",
        "1.2.3.4000",
        "1..2.3.4",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef-0123456789abcdef",
        "2026-12-26T08:30:00Z 18446744073709551615 lines",
        "plüm ... pear",
    ] {
        assert_eq!(redact(text), text);
    }
}

#[test]
fn every_line_passes_the_second_guard() {
    assert_eq!(
        stamped("to 192.0.2.1", NOW),
        "1970-01-01T00:00:00Z to [address]\n"
    );
}

#[test]
fn a_write_that_failed_half_way_does_not_swallow_the_next_line() {
    let dir = Dir::new("half");
    let data = Data::open(&dir.0).unwrap();
    let mut log = Log::open(&data).unwrap();
    // A handle that cannot write stands in for a full disk
    log.file = Some(File::open(dir.0.join(NAME)).unwrap());
    log.write(Event::Started, NOW);
    assert!(log.file.is_none(), "a handle that failed is not used again");
    assert_eq!((log.lost, log.torn), (1, false));
    // What got onto the disk before it was full
    fs::write(dir.0.join(NAME), "1970-01-01T00").unwrap();
    log.write(Event::Stopped, NOW);
    let want = [Event::Lost(1), Event::Stopped]
        .map(|e| line(e, NOW))
        .concat();
    assert_eq!(text(&dir, NAME), format!("1970-01-01T00\n{want}"));
}
