//! Every word here is invented.

use super::*;
use crate::{
    engine::tests::{
        panic_in, rules,
        through_the_parser::{fetched, torrent},
    },
    rules::Then,
};

fn sieve() -> Sieve {
    Sieve::new(rules(|d| d.whole("quokkel", Then::Refuse, false)))
}

/// Whether it is kept.
fn kept(sieve: &mut Sieve, name: &str) -> bool {
    let dict = fetched(&torrent(&[], name.as_bytes(), &["vel/dro.mkv", "zorb"]));
    let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
    sieve.filter(info).is_ok()
}

#[test]
fn it_answers_as_its_engine_does() {
    let mut s = sieve();
    assert!(kept(&mut s, "veldro blick"));
    assert!(!kept(&mut s, "veldro quokkel"));
    assert_eq!((s.panics(), s.unreadable()), (0, 0));
}

/// A real panic at every place where the engine counts work. Each refuses that one torrent, which would have passed, and
/// the next is read as if nothing had been.
#[test]
fn a_panic_refuses_that_torrent_and_no_other() {
    let mut s = sieve();
    panic_in(u64::MAX);
    assert!(kept(&mut s, "z0rb blick"));
    let places = u64::MAX - panic_in(u64::MAX);
    assert!(places > 20, "{places}");
    for place in 0..places {
        panic_in(place);
        assert!(!kept(&mut s, "z0rb blick"), "{place}");
        panic_in(u64::MAX);
        assert_eq!(s.panics(), place + 1);
        assert!(kept(&mut s, "z0rb blick"), "{place}");
        assert!(!kept(&mut s, "z0rb quokkel"), "{place}");
    }
}

#[test]
fn what_was_counted_outlives_the_engine() {
    let mut s = sieve();
    let dict = fetched(&torrent(&[], b"v\xf6ldro", &["zorb"]));
    let unreadable = |s: &mut Sieve| {
        let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
        assert_eq!(s.filter(info).err(), Some(Refused));
    };
    unreadable(&mut s);
    panic_in(0);
    assert!(!kept(&mut s, "veldro"));
    panic_in(u64::MAX);
    assert_eq!((s.panics(), s.unreadable()), (1, 1));
    unreadable(&mut s);
    assert_eq!((s.panics(), s.unreadable()), (1, 2));
}

/// The record of a torrent that this lets through.
fn record(sieve: &mut Sieve, extra: &[(&str, &[u8])], name: &str, paths: &[&str]) -> Record {
    let dict = fetched(&torrent(extra, name.as_bytes(), paths));
    let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
    sieve.filter(info).expect("it passes").record()
}

/// SPEC 3, 4.6: a record is read once more in every place that has text, with whatever rules there are now.
#[test]
fn a_record_is_read_like_its_torrent() {
    // Nobody wrote these rules yet when the torrents were met
    let mut before = Sieve::new(rules(|d| d.whole("tazzig", Then::Refuse, false)));
    let mut now = Sieve::new(rules(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.whole("zorb", Then::Class(1), false)?;
        d.whole("blick", Then::Class(2), false)?;
        d.pair(1, 2)
    }));
    let paths = ["a/b/c.mkv", "a/b/d.mkv", "a/e.srt", "f/b/c.mkv"];
    let with = |path| [&paths[..], &[path]].concat();
    let none: &[(&str, &[u8])] = &[];
    for (extra, name, paths, kept) in [
        (none, "veldro", with("zorb"), true),
        (none, "quokkel", with("zorb"), false),
        (none, "veldro", with("quokkel/zorb"), false),
        (none, "veldro", with("a/b/quokkel.mkv"), false),
        // Cut by the path, and by the name of the torrent
        (none, "veldro", with("a/quok/kel.mkv"), false),
        (none, "quok", with("kel.mkv"), false),
        // They stand side by side in no path
        (none, "veldro", with("quok/zz/kel.mkv"), true),
        // Two classes anywhere
        (none, "blick", with("a/zorb"), false),
        (&[("o quokkel", b"x")], "veldro", with("g"), false),
        (&[("name.utf-8", b"quokkel")], "veldro", with("g"), false),
        // A torrent that is one file
        (none, "quokkel", vec!["quokkel"], false),
        (none, "kel quok", vec!["kel quok"], true),
        // What another program takes out
        (none, "veldro", with("quok\\kel"), false),
    ] {
        let was = record(&mut before, extra, name, &paths);
        assert_eq!(
            before.once_more(was.clone()).as_ref(),
            Ok(&was),
            "{name} {paths:?}"
        );
        let dict = fetched(&torrent(extra, name.as_bytes(), &paths));
        let whole = now.filter(Unfiltered::parse(&dict, 1 << 22).unwrap());
        assert_eq!(whole.is_ok(), kept, "{name} {paths:?}");
        let again = now.once_more(was.clone());
        assert_eq!(
            again.as_ref().ok(),
            kept.then_some(&was),
            "{name} {paths:?}"
        );
    }
    // These stand in v1 torrents too, and are kept apart from the other keys
    let places: [fn(&mut Record, String); 3] = [
        |r, text| r.source = Some(text),
        |r, text| r.publisher = Some(text),
        |r, text| r.publisher_url = Some(text),
    ];
    for put in places {
        for (text, kept) in [("quokkels", true), ("quokkel", false)] {
            let mut r = record(&mut before, none, "veldro", &paths);
            put(&mut r, text.to_owned());
            assert_eq!(now.once_more(r).is_ok(), kept);
        }
    }
    assert_eq!((now.panics(), now.unreadable()), (0, 0));
}

/// It takes no more steps than the first time, or an honest crawler could send what the keeper then refuses for its budget.
/// With one long path in front of many files it would be many times as much if a directory were read for each.
#[test]
fn a_record_costs_no_more_than_its_torrent() {
    let deep = ["zorbel blick veldro"; 20].join("/");
    let deep: Vec<String> = (0..300).map(|n| format!("{deep}/{n}.mkv")).collect();
    let flat: Vec<String> = (0..300)
        .map(|n| format!("mimble {n}/vel {n}.mkv"))
        .collect();
    for paths in [deep, flat] {
        let mut s = sieve();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let counted = |work: &mut dyn FnMut()| {
            panic_in(u64::MAX);
            work();
            u64::MAX - panic_in(u64::MAX)
        };
        let mut made = None;
        let first = counted(&mut || made = Some(record(&mut s, &[], "veldro", &paths)));
        let again = counted(&mut || assert!(s.once_more(made.take().unwrap()).is_ok()));
        assert!(again > first / 2 && again <= first, "{again} of {first}");
    }
}

#[test]
fn a_panic_at_a_record_refuses_it_too() {
    let mut s = sieve();
    let r = record(&mut s, &[], "z0rb blick", &["vel/dro.mkv", "zorb"]);
    panic_in(u64::MAX);
    assert!(s.once_more(r.clone()).is_ok());
    let places = u64::MAX - panic_in(u64::MAX);
    assert!(places > 20, "{places}");
    for place in 0..places {
        panic_in(place);
        assert_eq!(s.once_more(r.clone()), Err(Refused), "{place}");
        panic_in(u64::MAX);
        assert_eq!(s.panics(), place + 1);
        assert!(s.once_more(r.clone()).is_ok(), "{place}");
    }
}

/// SPEC 3: the two do not always agree, since the record has the text as it is kept. Here the `/` became U+FFFD, so what stood behind
/// it stands alone once the `\\` is taken out.
#[test]
fn what_is_kept_can_be_refused_where_the_torrent_was_not() {
    let mut s = Sieve::new(rules(|d| d.whole("okka", Then::Refuse, true)));
    let extra: &[(&str, &[u8])] = &[("publisher", b"x/ok\\ka")];
    let r = record(&mut s, extra, "veldro", &["a"]);
    assert_eq!(r.publisher.as_deref(), Some("x\u{fffd}ok\\ka"));
    assert_eq!(s.once_more(r), Err(Refused));
}
