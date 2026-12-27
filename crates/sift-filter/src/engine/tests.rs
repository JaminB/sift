//! Every word here is invented.

use super::*;
use crate::rules::{BadRule, Draft, Ends, MAX_RULES, MAX_STEMS};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};

const ANY: Ends = Ends {
    start: false,
    end: false,
};
const START: Ends = Ends {
    start: true,
    end: false,
};
const END: Ends = Ends {
    start: false,
    end: true,
};
const BOTH: Ends = Ends {
    start: true,
    end: true,
};

pub(crate) fn rules(fill: impl FnOnce(&mut Draft) -> Result<(), BadRule>) -> Arc<RuleSet> {
    let mut draft = Draft::new([9; 32], 1, [0, 0, 1]);
    fill(&mut draft).expect("rules");
    let file = draft.finish().expect("a rule set");
    Arc::new(RuleSet::load(&file, [0, 0, 1]).expect("a rule set"))
}

fn engine(fill: impl FnOnce(&mut Draft) -> Result<(), BadRule>) -> Engine {
    Engine::new(rules(fill))
}

fn alike(text: &str) -> [&[u8]; WAYS] {
    [text.as_bytes(); WAYS]
}

/// A torrent of a name and paths, every string the same in all ways.
fn passes(e: &mut Engine, name: &str, paths: &[&str]) -> bool {
    e.read(Place::Name, alike(name));
    for path in paths {
        for (depth, part) in path.split('/').enumerate() {
            e.read(Place::Component { depth }, alike(part));
        }
    }
    e.passes()
}

#[track_caller]
fn check(e: &mut Engine, refused: &[&str], kept: &[&str]) {
    let elsewhere = |name: &str| format!("veldro/{name}/drax.mkv");
    for name in refused {
        assert!(!passes(e, name, &[]), "{name}");
        // The same whatever else is there, and wherever it stands
        assert!(
            !passes(e, "vex", &["dro/drax.mkv", &elsewhere(name)]),
            "{name}"
        );
    }
    for name in kept {
        assert!(passes(e, name, &[]), "{name}");
        assert!(
            passes(e, "vex", &["dro/drax.mkv", &elsewhere(name)]),
            "{name}"
        );
    }
}

#[test]
fn a_token_is_found_and_its_near_misses_are_not() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    check(
        &mut e,
        &[
            "Quokkel",
            "zorb.QUOKKEL.mkv",
            "qu0kk3l",
            "quоkkеl",
            "quok kel",
            "vel quok-kel dro",
            "q.u.o.k.k.e.l",
            "a q u o k k e l b",
            "%71uokkel",
            "qu\u{200b}okkel",
        ],
        &[
            "",
            "quokke",
            "quokkell",
            "quokkels",
            "uokkel",
            "quo kk el",
            "quokkel20",
            "xquokkel",
            "quok vel kel",
            "kel quok",
            "q u o k k e",
            "q u o k k l",
        ],
    );
}

#[test]
fn a_sequence_needs_its_words_in_order_and_side_by_side() {
    let mut e = engine(|d| {
        d.whole("zorb blick quen", Then::Refuse, false)?;
        d.whole("夭夭夭", Then::Refuse, false)
    });
    check(
        &mut e,
        &[
            "zorb.blick.quen",
            "a-Z0RB_blick (quen) b",
            "夭夭夭",
            "a夭夭夭b",
            "夭.夭/夭",
        ],
        &[
            "zorb blick",
            "blick quex",
            "zorb quen blick",
            "zorb blick vel quen",
            "zorbblickquen",
            "zorb blic kquen",
            "zorb blick quens",
            "夭夭",
            "夭 a 夭夭",
        ],
    );
}

#[test]
fn joined_neighbours_count_unless_a_rule_says_otherwise() {
    let mut e = engine(|d| {
        d.whole("carpet", Then::Refuse, true)?;
        d.whole("zorbel", Then::Refuse, false)
    });
    check(
        &mut e,
        &[
            "carpet",
            "zorbel",
            "zor bel",
            "c a r p e t",
            "x c a r p e t y",
        ],
        &["car pet", "car.pet", "ca rpet", "zo rb el", "zor vel bel"],
    );
    assert!(passes(&mut e, "car", &["pet"]));
    assert!(!passes(&mut e, "zor", &["bel"]));
}

#[test]
fn windows_lie_where_they_must() {
    let mut start = engine(|d| d.chain(&["quok"], START, Then::Refuse));
    check(
        &mut start,
        &["quok", "quokkel", "vel quokx"],
        &["xquok", "quo", "qu ok", "quo kk"],
    );
    let mut end = engine(|d| d.chain(&["quok"], END, Then::Refuse));
    check(
        &mut end,
        &["quok", "velquok", "xquok vel"],
        &["quokx", "uok", "velquo k"],
    );
    let mut both = engine(|d| d.chain(&["quok"], BOTH, Then::Refuse));
    check(
        &mut both,
        &["quok", "a quok b"],
        &["quokquok", "quokx", "xquok"],
    );
    let mut any = engine(|d| d.chain(&["quok"], ANY, Then::Refuse));
    check(
        &mut any,
        &["quok", "xquok", "quokx", "xquokx", "vel 20quok20"],
        &["quo", "quo k", "qu ok"],
    );
    let mut run = engine(|d| d.run("quok", Then::Refuse));
    check(
        &mut run,
        &[
            "quok",
            "xquokx",
            "vequ okdro",
            "q u o k",
            "xq.uo.kx",
            "qu/ok",
            "xq/u/o/kx",
        ],
        &["quo", "quo xk", "kouq"],
    );
}

#[test]
fn a_chain_needs_its_windows_in_order_and_apart() {
    let mut e = engine(|d| d.chain(&["zorb", "bli", "quen"], ANY, Then::Refuse));
    check(
        &mut e,
        &[
            "zorbbliquen",
            "xzorbxblixquenx",
            "bliquenzorbbliquen",
            "quenzorbzorbblibliquen",
        ],
        &[
            "zorbquenbli",
            "blizorbquen",
            "zorbbli",
            "zorb bliquen",
            "zorbbli.quen",
            "zorbliquen",
        ],
    );
    let mut ends = engine(|d| d.chain(&["zorb", "zorb"], BOTH, Then::Refuse));
    check(
        &mut ends,
        &["zorbzorb", "zorbxzorb", "zorbzorbzorb", "vel zorbzorb"],
        &["zorb", "xzorbzorb", "zorbzorbx", "zorb zorb"],
    );
    // Windows that lie over each other are two only where there is room for both
    let mut over = engine(|d| d.chain(&["aba", "aba"], ANY, Then::Refuse));
    check(
        &mut over,
        &["abaaba", "ababaxaba", "abababa"],
        &["ababa", "aba"],
    );
    // The first place there is for a window is not always the one at the end
    let mut last = engine(|d| d.chain(&["bli", "bli"], END, Then::Refuse));
    check(
        &mut last,
        &["blibli", "bliblibli", "blixbli"],
        &["bliblix", "bli"],
    );
    let mut four = engine(|d| d.chain(&["aab", "bcc", "dde", "eff"], BOTH, Then::Refuse));
    check(
        &mut four,
        &["aabbccddeeff", "aabxbccxddexeff"],
        &["aabbccddeef", "aabbcceffdde"],
    );
}

#[test]
fn windows_of_one_length_at_the_start_and_at_the_end() {
    let mut e = engine(|d| {
        d.chain(&["zorb"], START, Then::Refuse)?;
        d.chain(&["blic"], END, Then::Refuse)
    });
    check(
        &mut e,
        &["zorb", "blic", "zorbx", "xblic"],
        &["blicx", "xzorb", "vexd"],
    );
}

#[test]
fn a_combination_needs_both_classes_anywhere_in_one_torrent() {
    let mut e = engine(|d| {
        d.whole("zorb", Then::Class(1), false)?;
        d.whole("blick quax", Then::Class(2), false)?;
        d.chain(&["tazz"], START, Then::Class(2))?;
        d.run("mimble", Then::Class(63))?;
        d.pair(1, 2)?;
        d.pair(2, 63)
    });
    check(
        &mut e,
        &["zorb blick quax", "tazzig zorb", "blick quax mim ble"],
        &["zorb", "blick quax", "tazzig", "zorb mimble"],
    );
    assert!(!passes(&mut e, "zorb", &["a/b", "c/tazzig"]));
    assert!(!passes(&mut e, "a", &["zorb/b", "c/d", "blick/quax"]));
    // Each alone, in torrents that follow each other
    assert!(passes(&mut e, "zorb", &[]));
    assert!(passes(&mut e, "tazzig", &[]));
    // Other strings count as well
    e.read(Place::Name, alike("zorb"));
    e.read(Place::Other, alike("blick quax"));
    assert!(!e.passes());
}

#[test]
fn a_word_cut_by_a_path_is_found() {
    let mut e = engine(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.whole("zorb blick quen", Then::Refuse, false)?;
        d.run("tazzig", Then::Refuse)
    });
    for (name, paths) in [
        ("quok", &["kel"][..]),
        ("quok", &["kel/a", "b"]),
        ("a", &["quok/kel.mkv"]),
        ("a", &["b/quok/x", "b/quok/kel"]),
        ("q", &["u/o/k/k/e/l"]),
        ("a", &["zorb/blick/quen"]),
        ("a zorb", &["blick quen"]),
        ("a", &["xta/zz/igx"]),
        ("a", &["qu0k/k%65l"]),
        // The directory comes again after another one
        ("a", &["quok/x", "b/x", "quok/kel"]),
        // Files beside each other each follow their directory
        ("quok", &["a", "b", "kel"]),
    ] {
        assert!(!passes(&mut e, name, paths), "{name} {paths:?}");
    }
    for (name, paths) in [
        ("quok", &["a"][..]),
        ("a", &["quok/a", "kel"]),
        ("a", &["quok/a", "b/kel"]),
        ("kel", &["quok"]),
        ("a", &["quok/b/kel"]),
        ("a", &["zorb/blick", "quen"]),
        ("a", &["q/u/o/k", "k/e/l"]),
    ] {
        assert!(passes(&mut e, name, paths), "{name} {paths:?}");
    }
}

/// A program reads a whole path in one way, and any string in any.
#[test]
fn each_way_is_read_for_itself() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    let one = |way: usize, text: &'static str| {
        let mut ways = alike("vex");
        ways[way] = text.as_bytes();
        ways
    };
    for way in 0..WAYS {
        for place in [Place::Name, Place::Other] {
            e.read(place, one(way, "quokkel"));
            assert!(!e.passes(), "{way}");
        }
        e.read(Place::Name, alike("vex"));
        e.read(Place::Component { depth: 0 }, one(way, "quokkel"));
        assert!(!e.passes(), "{way}");
        // Both halves in the same way, or in two
        for other in 0..WAYS {
            e.read(Place::Name, one(way, "quok"));
            e.read(Place::Component { depth: 0 }, one(other, "kel"));
            assert_eq!(e.passes(), way != other, "{way} {other}");
        }
    }
}

#[test]
fn both_names_are_directories_of_every_path() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    for names in [["quok", "vel"], ["vel", "quok"]] {
        names.iter().for_each(|n| e.read(Place::Name, alike(n)));
        e.read(Place::Component { depth: 0 }, alike("b"));
        e.read(Place::Component { depth: 0 }, alike("kel"));
        assert!(!e.passes(), "{names:?}");
    }
    // One of them is not the directory of the other
    ["quok", "kel"]
        .iter()
        .for_each(|n| e.read(Place::Name, alike(n)));
    assert!(e.passes());
}

#[test]
fn what_hides_what_belongs_together_is_refused() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    let part = |depth| Place::Component { depth };
    let cases: &[(&[Place], bool)] = &[
        (&[], false),
        (&[Place::Other], true),
        (
            &[Place::Name, part(0), part(1), part(0), Place::Other],
            true,
        ),
        (&[Place::Name, Place::Name, part(0)], true),
        (&[part(0)], false),
        (&[Place::Name, part(1)], false),
        (&[Place::Name, part(0), part(2)], false),
        (&[Place::Name, part(0), part(1), part(0), part(2)], false),
        (&[Place::Name, part(0), Place::Name], false),
        (&[Place::Name, Place::Name, Place::Name], false),
        (&[Place::Name, part(usize::MAX)], false),
    ];
    for (places, wanted) in cases {
        places.iter().for_each(|p| e.read(*p, alike("vel")));
        assert_eq!(e.passes(), *wanted, "{places:?}");
    }
    for (deepest, wanted) in [(MAX_DEPTH - 1, true), (MAX_DEPTH, false)] {
        e.read(Place::Name, alike("vel"));
        (0..=deepest).for_each(|d| e.read(part(d), alike("vel")));
        assert_eq!(e.passes(), wanted, "{deepest}");
    }
}

/// What it cannot read it does not pass, and the only thing it says is how often.
#[test]
fn a_name_that_is_no_utf8_is_refused_and_counted() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    assert_eq!(e.unreadable(), 0);
    for (way, place) in [(0, Place::Name), (WAYS - 1, Place::Other)] {
        let mut ways = alike("v\u{fffd}l");
        ways[way] = b"v\xf6l";
        e.read(place, ways);
        assert!(!e.passes());
    }
    // Also with a readable one beside it, and once for each torrent
    e.read(Place::Name, alike("vel"));
    e.read(Place::Name, [b"\xff"; WAYS]);
    e.read(Place::Component { depth: 0 }, [b"\xff"; WAYS]);
    assert!(!e.passes());
    assert_eq!(e.unreadable(), 3);
    // Refused for something else
    assert!(!passes(&mut e, "quokkel", &[]));
    assert!(passes(&mut e, "völ", &["вел"]));
    assert_eq!(e.unreadable(), 3);
}

#[test]
fn nothing_goes_over_from_one_torrent_to_the_next() {
    let mut e = engine(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.whole("zorb", Then::Class(1), false)?;
        d.whole("blick", Then::Class(2), false)?;
        d.pair(1, 2)
    });
    for _ in 0..2 {
        assert!(!passes(&mut e, "quokkel", &["a"]));
        assert!(passes(&mut e, "vel", &["a"]));
        assert!(passes(&mut e, "quok", &["a"]));
        // No directory from the one before
        e.read(Place::Component { depth: 0 }, alike("kel"));
        assert!(!e.passes());
        assert!(passes(&mut e, "kel", &["zorb"]));
        assert!(passes(&mut e, "blick", &[]));
        // Nothing read, nothing kept
        assert!(!e.passes());
    }
}

/// A real panic at every place where work is counted, which is all through the reading of a string.
#[test]
fn a_panic_in_the_middle_refuses() {
    let good = |e: &mut Engine| {
        e.read(Place::Name, alike("vel quen"));
        e.read(Place::Component { depth: 0 }, alike("z0rb/drax"));
    };
    let mut e = with_everything();
    PANIC_IN.set(u64::MAX);
    good(&mut e);
    let places = u64::MAX - PANIC_IN.get();
    assert!(e.passes() && places > 30, "{places}");
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for place in 0..places {
        PANIC_IN.set(place);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| good(&mut e)));
        assert!(caught.is_err(), "{place}");
        PANIC_IN.set(u64::MAX);
        // Whoever goes on without asking gets no answer for the next one either, but never a wrong one
        if place % 2 == 1 {
            good(&mut e);
        }
        assert!(!e.passes(), "{place}");
        assert!(e.holds_nothing());
        good(&mut e);
        assert!(e.passes(), "{place}");
    }
    std::panic::set_hook(hook);
}

/// Called each time work is counted.
pub(super) fn spent() {
    let left = PANIC_IN.get();
    PANIC_IN.set(left.wrapping_sub(1));
    assert!(left != 0, "wanted");
}

/// Panics after so much more counting, in this thread. Gives what was left of the last one.
pub(crate) fn panic_in(places: u64) -> u64 {
    PANIC_IN.replace(places)
}

thread_local! {
    static DROPPED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static LOOKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// After how much more counting to panic. By default never in any test's time.
    static PANIC_IN: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

/// Called at the end of `Drop`, before the buffers go: whether they are empty.
pub(super) fn dropped(wiped: bool) {
    DROPPED.set(Some(wiped));
}

impl Engine {
    /// Whether nothing is left of any name, nor of what was found in it.
    pub(super) fn holds_nothing(&self) -> bool {
        let Search {
            hits,
            sums,
            news,
            texts,
            found,
            ..
        } = &self.search;
        let mut tails = self.path.iter().flat_map(|l| &l.tails);
        self.names.holds_nothing()
            && tails.all(|t| *t == Tail::NONE)
            && (hits.is_empty() && sums.is_empty() && news.is_empty())
            && (texts.0.is_empty() && found.0.is_empty())
    }
}

/// Something in each of its buffers.
fn filled() -> Engine {
    let mut e = with_everything();
    e.read(Place::Name, alike("vex"));
    e.read(Place::Component { depth: 0 }, alike("dr0quen bl1ck b1ick"));
    let Search {
        hits, sums, news, ..
    } = &e.search;
    assert!(!hits.is_empty() && !sums.is_empty() && !news.is_empty());
    assert!(
        [&e.search.texts, &e.search.found]
            .iter()
            .all(|m| m.0.iter().any(|s| s.length > 0))
    );
    assert!(!e.names.holds_nothing());
    assert!(e.path.iter().all(|l| l.tails[0] != Tail::NONE));
    e
}

fn with_everything() -> Engine {
    engine(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.whole("mimble tazzig", Then::Refuse, false)?;
        d.chain(&["quen"], START, Then::Class(1))?;
        d.chain(&["ossel"], END, Then::Class(1))?;
        d.chain(&["zorb", "zorb"], ANY, Then::Class(1))?;
        d.run("blick", Then::Class(2))?;
        d.run("vandoo", Then::Class(3))?;
        d.pair(1, 3)?;
        d.pair(2, 3)
    })
}

/// A buffer that is taken for a while is put back, or it would go without a wipe.
#[test]
fn what_was_found_stays_where_it_is_wiped() {
    let mut e = engine(|d| d.chain(&["zorb"], START, Then::Refuse));
    e.read(Place::Name, alike("zorbel"));
    assert!(!e.search.hits.is_empty());
    assert!(!e.passes());
    assert!(e.holds_nothing());
    // The budget ends amid the stretches of the second form
    let mut e = engine(|d| d.run("blick", Then::Refuse));
    e.read(Place::Name, alike("bl0ck vel dr0x"));
    let work = e.search.work;
    assert!(!e.search.news.is_empty() && e.passes());
    e.search.work = BUDGET - work + 1;
    e.read(Place::Name, alike("bl0ck vel dr0x"));
    assert!(!e.search.news.is_empty());
    assert!(!e.passes());
    assert!(e.holds_nothing());
}

/// Wherever the budget ends, the buffer with the stretches is where it is wiped.
#[test]
fn a_budget_that_ends_anywhere_loses_no_buffer() {
    let mut e = engine(|d| d.run("blick", Then::Refuse));
    let name = alike("bl0ck vel dr0x");
    e.read(Place::Name, name);
    let (work, held) = (e.search.work, e.search.news.capacity());
    assert!(held > 0 && e.passes());
    for left in 0..work {
        e.search.work = BUDGET - left;
        e.read(Place::Name, name);
        assert!(e.search.news.capacity() >= held, "{left}");
        assert!(!e.passes());
    }
}

/// Nor does a panic, wherever it is, take one along.
#[test]
fn a_panic_anywhere_loses_no_buffer() {
    let mut e = with_everything();
    let name = alike("zorbzorb bl0ck quenossel dr0x");
    let held = |e: &Engine| {
        let Search {
            hits,
            sums,
            news,
            texts,
            found,
            ..
        } = &e.search;
        [
            hits.capacity(),
            sums.capacity(),
            news.capacity(),
            texts.0.capacity(),
            found.0.capacity(),
        ]
    };
    panic_in(u64::MAX);
    e.read(Place::Name, name);
    let places = u64::MAX - panic_in(u64::MAX);
    let before = held(&e);
    assert!(e.passes() && before.iter().all(|n| *n > 0));
    for place in 0..places {
        panic_in(place);
        let read = std::panic::AssertUnwindSafe(|| e.read(Place::Name, name));
        assert!(std::panic::catch_unwind(read).is_err(), "{place}");
        panic_in(u64::MAX);
        assert_eq!(held(&e), before, "{place}");
        assert!(!e.passes() && e.holds_nothing(), "{place}");
    }
}

#[test]
fn a_refused_torrent_leaves_nothing_in_memory() {
    let mut e = filled();
    e.read(Place::Other, alike("quokkel"));
    assert!(!e.passes());
    assert!(e.holds_nothing());
    // Nor does an engine that goes, whatever it read
    drop(filled());
    assert_eq!(DROPPED.take(), Some(true));
}

/// Two names and a part, all of them different in every way: ten readings at each depth.
#[test]
fn every_way_behind_every_name_is_read() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    let ends = ["a", "b", "c", "d", "e"];
    let mut read = |odd: usize| {
        let names = |n: &str| ends.map(|w| format!("{n}{w} vel{w}"));
        let (first, mut second) = (names("v"), names("x"));
        if let Some(name) = second.get_mut(odd) {
            *name = "quok".into();
        }
        for name in [&first, &second] {
            e.read(Place::Name, std::array::from_fn(|n| name[n].as_bytes()));
        }
        for n in 0..50 {
            // The last one goes on where the name stopped
            let part = ends.map(|w| {
                if n == 49 {
                    format!("kel {w}")
                } else {
                    format!("{w}{n}")
                }
            });
            e.read(
                Place::Component { depth: 0 },
                std::array::from_fn(|n| part[n].as_bytes()),
            );
        }
        // What was behind an earlier file is not kept
        assert!(e.path[1].count <= 10 && e.path[1].tails.len() <= 11);
        e.passes()
    };
    assert!(read(9));
    for odd in 0..WAYS {
        assert!(!read(odd), "{odd}");
    }
}

/// Pinned, so that no cost is lost unseen: a cost that is not counted is how a torrent gets around the budget. When a
/// change here is meant, look again at what [`BUDGET`] says of the time a step takes.
#[test]
fn what_is_done_is_counted() {
    let mut e = with_everything();
    let mut work = |name: &str, part: [&str; WAYS]| {
        e.read(Place::Name, alike(name));
        e.read(Place::Component { depth: 0 }, part.map(str::as_bytes));
        let work = e.search.work;
        assert!(e.passes(), "{name} {part:?}");
        work
    };
    let counted = [
        work("vel", ["dro"; WAYS]),
        work("vel dro 2020", ["m1mble x v e x drax.mkv"; WAYS]),
        work("vel", ["quen dro", "quendro", "quen dro", "quen", "quen"]),
        work("zorb", ["zorbzorbzorbzorb blick blick"; WAYS]),
        work("vel", [&"v ".repeat(200); WAYS]),
        work("vel", [&"zorb".repeat(100); WAYS]),
    ];
    assert_eq!(counted, [935, 6112, 2246, 3224, 44_883, 18_806]);
}

/// Two kinds of names that once took 5 to 7 s and stayed within the budget for most of it: many readings, whose words are
/// nearly all the same. What was not counted was a loop over pieces that were known, and texts that were compared.
#[test]
fn what_is_known_already_is_not_gone_through_again() {
    let end = " ○ a|b a1 1a1 2 aÍaΝ";
    let name = |word: &str| word.repeat(230 / word.len()) + end;
    let mut works = Vec::new();
    for longest in [8, 16, 32, 128] {
        let mut e = engine(|d| {
            d.whole(&"zq".repeat(64)[..longest], Then::Refuse, false)?;
            d.whole("zorb blick quen veldro", Then::Refuse, false)
        });
        for word in ["v ", "ve ", "vert "] {
            let name = name(word);
            LOOKED.set(0);
            e.read(Place::Name, alike(&name));
            let (looked, work) = (LOOKED.get(), e.search.work);
            assert!(e.passes());
            // All that it looks at is counted
            assert!(work > ASK * looked, "{word} {longest}: {looked} {work}");
            works.push((looked, work));
        }
        // The normaliser counts a comparison for the words that can differ, and passes over the others
        let mut n = Normaliser::new();
        let (many, few) = (
            n.read(name("ve ").as_bytes()).work,
            n.read(end.as_bytes()).work,
        );
        let forms = n.read(name("ve ").as_bytes()).forms.len() as u64;
        assert!(many - few < forms * 230 * 6, "{many} {few} {forms}");
    }
    // How many pieces, and steps. Pinned like those above
    assert_eq!(
        works,
        [
            (3035, 153_065),
            (675, 102_920),
            (555, 83_243),
            (3035, 155_894),
            (675, 103_152),
            (555, 83_475),
            (4050, 163_154),
            (675, 106_204),
            (555, 83_595),
            (8616, 289_631),
            (675, 105_783),
            (555, 85_334),
        ]
    );
}

/// Called for each piece that is looked at.
pub(super) fn looked() {
    LOOKED.set(LOOKED.get() + 1);
}

#[test]
fn a_used_up_budget_refuses_and_every_step_is_counted() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    e.read(Place::Name, alike("vel"));
    let one = e.search.work;
    assert!(one > STRING);
    e.search.work = BUDGET - one;
    e.read(Place::Name, alike("vel"));
    assert!(e.passes());
    assert_eq!(e.search.work, 0);
    for before in [BUDGET - one + 1, u64::MAX] {
        e.search.work = before;
        e.read(Place::Name, alike("vel"));
        assert!(!e.passes());
    }
    // Ways that are alike cost little more than one, and others each their own
    let mut work = |ways: [&[u8]; WAYS]| {
        e.read(Place::Name, ways);
        let work = e.search.work;
        assert!(e.passes());
        work
    };
    let name = [b'z'; 900];
    let (same, other) = (
        work([&name; WAYS]),
        work(std::array::from_fn(|n| &name[n..])),
    );
    assert!(other > 4 * same && other < 6 * same, "{same} {other}");
    assert_eq!(work([&name; WAYS]), same);
}

const ROOT: &str = "Zorbel.Blick.2020.Collection-QUEN";

/// Digits of a hash, new for each `n`.
fn hex(n: usize, digits: usize) -> String {
    let hash = sha2::Sha512::digest(n.to_le_bytes());
    let all: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    all[..digits].to_owned()
}

type Rules<'a> = &'a mut dyn FnMut(&mut Draft) -> Result<(), BadRule>;

/// Sets with windows of as many lengths as there may be, for torrents with these names. None refuses one of them, and
/// apart from the first all are made to cost with just these names what they can.
fn expensive(names: &[String]) -> Vec<(&'static str, Arc<RuleSet>)> {
    // Every reading of every name
    let mut n = Normaliser::new();
    let (mut tokens, mut pairs) = (BTreeSet::new(), BTreeSet::new());
    let (mut singles, mut both) = (BTreeSet::new(), BTreeSet::new());
    for name in names {
        for form in n.read(format!("{ROOT}/{name}").as_bytes()).forms {
            let all: Vec<&str> = form.tokens().collect();
            tokens.extend(all.iter().map(|t| (*t).to_owned()));
            pairs.extend(all.windows(2).map(<[_]>::concat));
            both.extend(all.windows(2).map(<[_]>::concat));
            // These are looked up whatever a rule says of pairs
            for from in 0..all.len() {
                let alone = |t: &&&str| t.chars().count() == 1;
                let row = all[from..].iter().take_while(alone).count();
                singles.extend((2..=row).map(|n| all[from..from + n].concat()));
            }
        }
    }
    // Two that are one word where they stand side by side, and are nowhere else
    pairs.retain(|p| {
        let one = n.plain(p).is_some_and(|f| f.len() == 1);
        one && !tokens.contains(p) && !singles.contains(p)
    });
    // Pieces of tokens, and of two tokens that stand side by side, by how many of them have it
    let cut = |texts: &BTreeSet<String>, longest: usize| {
        let mut count = BTreeMap::new();
        for text in texts {
            let at: Vec<usize> = (text.char_indices().map(|(n, _)| n))
                .chain([text.len()])
                .collect();
            for (n, from) in at.iter().enumerate() {
                for to in at.iter().skip(n + 3).filter(|to| *to - from <= longest) {
                    *count.entry(&text[*from..*to]).or_insert(0) += 1;
                }
            }
        }
        let mut all: Vec<_> = count.into_iter().map(|(t, n)| (n, t.to_owned())).collect();
        all.sort_by(|a, b| b.cmp(a));
        all.into_iter().map(|(_, t)| t).collect::<Vec<String>>()
    };
    let pieces = cut(&tokens, 16);
    // Two pieces of one token, one behind the other
    let few: BTreeSet<&str> = pieces.iter().take(500).map(String::as_str).collect();
    let mut behind = BTreeMap::new();
    for token in &tokens {
        let found: Vec<(usize, &str)> = (few.iter()).flat_map(|p| token.match_indices(p)).collect();
        for (n, first) in &found {
            for (_, second) in found.iter().filter(|(m, _)| *m >= n + first.len()) {
                *behind.entry((*first, *second)).or_insert(0) += 1;
            }
        }
    }
    let mut behind: Vec<_> = behind.into_iter().map(|(t, n)| (n, t)).collect();
    behind.sort_by(|a, b| b.cmp(a));
    let of_the_run = cut(&both, 14);
    let common = &pieces[..pieces.len().min(40)];
    let never = "\u{436}\u{436}\u{436}";
    let refuse = Then::Refuse;
    // Some names have nothing that a set could be made of
    let set = |fill: Rules| {
        rules(|d| {
            d.whole("vandoo", refuse, false)?;
            fill(d)
        })
    };
    let few = |d: &Draft| d.taken()[0] < MAX_RULES - 32 && d.taken()[2] < MAX_PARTIAL - 8;
    let begins = |d: &Draft| few(d) && d.taken()[3] < MAX_STEMS - 8;
    // As many as may begin a chain, and then as many as may be there without refusing
    let windows = |d: &mut Draft| {
        for piece in &pieces {
            if begins(d) {
                d.chain(&[piece, never], ANY, refuse)?;
            } else if few(d) {
                d.chain(&[piece], ANY, Then::Class(1))?;
            }
        }
        d.run(never, Then::Class(1))?;
        d.whole("tazzig vandoo", Then::Class(2), false)?;
        d.pair(1, 2)
    };
    vec![
        (
            "nothing is found",
            set(&mut |d| {
                for n in 3..13 {
                    d.chain(&[&"vq".repeat(9)[..n]], START, refuse)?;
                    d.chain(&[&"wq".repeat(9)[..n]], END, refuse)?;
                }
                for n in 5..9 {
                    d.chain(&[&"kq".repeat(9)[..n]], ANY, refuse)?;
                }
                (9..14).try_for_each(|n| d.run(&"jq".repeat(9)[..n], refuse))?;
                d.whole(&"zq".repeat(16), refuse, false)?;
                d.whole("zorb blick quen veldro", refuse, false)
            }),
        ),
        ("every window is found", set(&mut |d| windows(d))),
        (
            "and what lies behind it",
            set(&mut |d| {
                for (_, (first, second)) in &behind {
                    if begins(d) {
                        d.chain(&[first, second, never], ANY, refuse)?;
                    }
                }
                Ok(())
            }),
        ),
        (
            "thousands begin alike",
            set(&mut |d| {
                // `*first*(vel|vek|vem|ven)###*` for as many as there is room for
                for first in common {
                    for n in 0..4_000 {
                        if few(d) {
                            let end = ["vel", "vek", "vem", "ven"][n / 1_000];
                            d.chain(&[first, &format!("{end}{:03}", n % 1_000)], ANY, refuse)?;
                        }
                    }
                }
                Ok(())
            }),
        ),
        (
            "every one of the run",
            set(&mut |d| {
                for piece in &of_the_run {
                    if few(d) {
                        d.run(piece, Then::Class(1))?;
                    }
                }
                d.run(never, Then::Class(1))?;
                d.whole("tazzig vandoo", Then::Class(2), false)?;
                d.pair(1, 2)
            }),
        ),
        (
            "every pair is a marked word",
            set(&mut |d| {
                for pair in &pairs {
                    if few(d) {
                        let _ = d.whole(pair, refuse, true);
                    }
                }
                windows(d)
            }),
        ),
    ]
}

/// The largest torrents that are nothing special: file names of several kinds, as many as an info dict of 4 MiB has room
/// for (SPEC 13), against rule sets whose windows have as many lengths as they may. None comes near the budget.
#[test]
fn an_ordinary_torrent_does_not_come_near_the_budget() {
    const NAMES: usize = 500;
    const WORDS: [&str; 7] = [
        "Zorbel", "Blick", "Quen", "Veldro", "Mimble", "Tazzig", "Nuvvah",
    ];
    let word = |n: usize| WORDS[n % 7];
    type Kind = fn(&dyn Fn(usize) -> &'static str, usize) -> String;
    let kinds: [(&str, Kind); 17] = [
        ("numbers", |_, n| format!("{n:05}.ts")),
        ("pictures", |_, n| format!("IMG_2020_{n:05}.jpg")),
        ("tracks", |w, n| {
            format!("{:02} - {} {}.mp3", n % 20, w(n), w(n / 7))
        }),
        ("books", |w, n| {
            format!(
                "{}, {} - {} and the {} ({}).epub",
                w(n),
                w(n / 3),
                w(n / 7),
                w(n / 5),
                1900 + n % 99
            )
        }),
        ("releases", |w, n| {
            format!(
                "{}.{}.{}.S{:02}E{:02}.1080p.WEB.x264-{}.mkv",
                w(n),
                w(n / 7),
                w(n / 9),
                n % 20,
                n % 99,
                w(n / 2)
            )
        }),
        ("cyrillic", |_, n| {
            format!("Зелёный кот {n} и другие сказки.fb2")
        }),
        ("japanese", |_, n| {
            format!("第{n}話 みどりのねこと海の音楽.mkv")
        }),
        // Hardly a word comes twice
        ("many words", |_, n| {
            let word = |n: usize| {
                let n = n * 7919;
                let part =
                    |n: usize| ["zor", "bli", "que", "mim", "taz", "nuv", "vel", "dro"][n % 8];
                [part(n), part(n / 8), part(n / 64), part(n / 512)].concat()
            };
            format!(
                "{}.{}_{} {}.{n}.mkv",
                word(n),
                word(n + 1),
                word(n + 2),
                word(n + 3)
            )
        }),
        ("40 hex digits", |_, n| hex(n, 40)),
        ("64 hex digits", |_, n| hex(n, 64)),
        ("128 hex digits", |_, n| hex(n, 128)),
        ("sources", |w, n| {
            format!("{}_{}{}_test_{n}.cpp", w(n), w(n / 7), n % 9)
        }),
        ("escaped", |_, n| {
            format!("Quill%20Lantern%20{n:05}%20%281%29.html")
        }),
        ("greek", |_, n| {
            format!("{:02} Νύχτα Υγρή Ηχώ! {n}.mp3", n % 99)
        }),
        ("signs", |_, n| {
            format!(
                "{:03} - Hello Lantern! It's McIver & Quill $1 {n}.mp3",
                n % 999
            )
        }),
        ("circles", |_, n| {
            format!("① Quill Lantern ② Drax ③ {n:05}.mp3")
        }),
        ("escaped signs", |_, n| {
            format!(
                "{:03}%20-%20Hello%20Lantern%21%20It%27s%20McIver%20%26%20Quill%20%241%20{n}.mp3",
                n % 999
            )
        }),
    ];
    let mut most = 0;
    for (kind, name) in kinds {
        let names: Vec<String> = (0..NAMES).map(|n| name(&word, n * 37)).collect();
        for (set, rules) in expensive(&names) {
            let mut e = Engine::new(rules);
            e.read(Place::Name, alike(ROOT));
            for n in &names {
                e.read(Place::Component { depth: 0 }, alike(n));
            }
            // What bencode puts around each
            let each = 33 + names.iter().map(String::len).sum::<usize>() / names.len();
            // Every one of them is new and long, and is read as letters as well. There is room for 57,000, 43,000 and
            // 26,000. Too many for a set that is made of their pieces are 51,000, 23,000 and 7,000, counted one by one;
            // what is worked out from a few names, as here, comes out higher
            let fits = match kind {
                "40 hex digits" => 34_000,
                "64 hex digits" => 16_000,
                "128 hex digits" => 5_000,
                _ => 100_000,
            };
            let files = ((4 << 20) / each).min(fits);
            let work = e.search.work * files as u64 / NAMES as u64;
            assert!(e.passes(), "{kind} {set}");
            most = most.max(work);
            println!(
                "{kind}, {set}: {files} files, {} million steps",
                work / 1_000_000
            );
            // Something is left, for whatever has not been thought of
            assert!(work < BUDGET / 100 * 85, "{kind} {set}: {work}");
        }
    }
    assert!(most > BUDGET / 4);
}

/// Against trying each chain on its own, with chains that share windows in every way.
#[test]
fn chains_that_begin_alike_are_all_found() {
    let mut row = 5_u64;
    let mut below = |n: usize| {
        row = row.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        (row >> 40) as usize % n
    };
    const WINDOWS: [&str; 7] = ["dvk", "vkd", "kdv", "ddv", "vkdv", "kkk", "dvkd"];
    // Each as far to the left as it can, and the last one at the end if it has to be there
    let lies = |(windows, ends): &(Vec<&str>, Ends), token: &str| {
        let Some((last, first)) = windows.split_last() else {
            return false;
        };
        let mut at = 0;
        for (n, w) in first.iter().enumerate() {
            match token[at..].find(w) {
                Some(found) if n > 0 || !ends.start || found == 0 => at += found + w.len(),
                _ => return false,
            }
        }
        let left = &token[at..];
        match (ends.start && first.is_empty(), ends.end) {
            (true, true) => left == *last,
            (true, false) => left.starts_with(last),
            (false, true) => left.ends_with(last),
            (false, false) => left.contains(last),
        }
    };
    let (mut refused, mut kept) = (0, 0);
    for _ in 0..150 {
        let chains: Vec<(Vec<&str>, Ends)> = (0..1 + below(12))
            .map(|_| {
                let windows = (0..1 + below(4)).map(|_| WINDOWS[below(7)]).collect();
                let (start, end) = (below(2) == 0, below(2) == 0);
                (windows, Ends { start, end })
            })
            .collect();
        let mut e = engine(|d| {
            for (windows, ends) in &chains {
                d.chain(windows, *ends, Then::Refuse)?;
            }
            Ok(())
        });
        for _ in 0..150 {
            let token: String = (0..1 + below(17))
                .map(|_| ["d", "v", "k"][below(3)])
                .collect();
            let wanted = !chains.iter().any(|c| lies(c, &token));
            e.read(Place::Name, alike(&token));
            assert_eq!(e.passes(), wanted, "{token}");
            *(if wanted { &mut kept } else { &mut refused }) += 1;
        }
    }
    assert!(refused > 1_000 && kept > 1_000, "{refused} {kept}");
}

/// Another rule has windows of this length anywhere, so the last window is found in both places.
#[test]
fn the_last_window_may_lie_further_on() {
    let mut e = engine(|d| {
        d.chain(&["zorb", "blick"], BOTH, Then::Refuse)?;
        d.chain(&["quokk"], ANY, Then::Refuse)
    });
    for (name, wanted) in [
        ("zorbblickblick", false),
        ("zorbblickxblick", false),
        ("zorbblick", false),
        ("zorbblickx", true),
        ("xzorbblickblick", true),
    ] {
        assert_eq!(passes(&mut e, "a", &[name]), wanted, "{name}");
    }
}

/// The engine remembers what it looked up. Only for the torrent, and only the same question.
#[test]
fn what_is_remembered_hides_nothing() {
    let mut e = engine(|d| {
        d.whole("carpet", Then::Refuse, true)?;
        d.whole("mimble", Then::Class(1), false)?;
        d.chain(&["zorb"], START, Then::Class(2))?;
        d.run("zorb", Then::Class(3))?;
        d.pair(1, 2)?;
        d.pair(2, 3)
    });
    // Two that are only one word when nothing stands between them, before and after the word itself
    assert!(passes(&mut e, "a", &["car pet", "car pet"]));
    assert!(!passes(&mut e, "a", &["car pet", "carpet"]));
    assert!(!passes(&mut e, "a", &["carpet", "car pet"]));
    // The class of a torrent before says nothing of this one, and that a word was read there does not either
    assert!(passes(&mut e, "a", &["mimble", "mimble"]));
    assert!(passes(&mut e, "a", &["xzo rb", "xzo rb"]));
    for _ in 0..2 {
        assert!(!passes(&mut e, "a", &["b", "xzorb", "xzo rb", "zorb"]));
        assert!(!passes(&mut e, "a", &["zorbel mimble"]));
        assert!(!passes(&mut e, "a", &["mimble", "b", "mimble", "zorbel"]));
    }
    // Two texts at one place of the memory, one after the other
    let mut m = Memory::default();
    assert!(m.find(3, 1, b"").is_none());
    m.keep(8, 3, 1, Sought::Whole, b"zorb");
    assert!(m.find(3, 1, b"zorb") == Some(Sought::Whole));
    assert!(m.find(11, 1, b"zorb") == Some(Sought::Whole));
    for (mark, torrent, text) in [
        (3, 2, &b"zorb"[..]),
        (3, 1, b"zor"),
        (3, 1, b"zorbe"),
        (4, 1, b"zorb"),
    ] {
        assert!(m.find(mark, torrent, text).is_none());
    }
    m.keep(8, 3, 1, Sought::Pair, b"quok");
    assert!(m.find(3, 1, b"zorb").is_none() && m.find(3, 1, b"quok") == Some(Sought::Pair));
    // The longest one, and one that is too long
    m.keep(8, 4, 1, Sought::Whole, &[b'z'; SHORT]);
    m.keep(8, 5, 1, Sought::Whole, &[b'z'; SHORT + 1]);
    assert!(m.find(4, 1, &[b'z'; SHORT]).is_some());
    assert!(m.find(5, 1, &[b'z'; SHORT + 1]).is_none());
}

/// The entry of the review of #117: thousands of chains with one first window, which once were all tried at each place
/// where it lies.
#[test]
fn chains_with_one_beginning_cost_no_more_than_one_chain() {
    let ends = |d: &mut Draft, most: usize| {
        for first in ["zorb", "quo", "mimb"] {
            for end in ["vel", "vek", "vem", "ven"] {
                for n in 0..most {
                    d.chain(&[first, &format!("{end}{n:03}")], ANY, Then::Refuse)?;
                }
            }
        }
        Ok(())
    };
    let work = |most: usize| {
        let mut e = engine(|d| ends(d, most));
        for n in 0..300 {
            e.read(
                Place::Name,
                alike(&format!("Zorbel.Quokkel.{n:03}.mimble.mkv")),
            );
            let refused = !mem::take(&mut e.begun) || e.refused;
            assert!(!refused);
            (e.roots, e.depth) = (0, 0);
        }
        e.search.work
    };
    let (one, all) = (work(1), work(1_000));
    assert!(all < one * 5 / 4, "{one} {all}");
    let mut e = engine(|d| ends(d, 1_000));
    assert!(!passes(&mut e, "a", &["xzorbelvek381"]));
}

#[test]
fn one_rule_set_serves_many_threads() {
    fn shared<T: Send + Sync>(t: T) -> T {
        t
    }
    let rules = shared(rules(|d| d.whole("quokkel", Then::Refuse, false)));
    std::thread::scope(|s| {
        for _ in 0..4 {
            let rules = Arc::clone(&rules);
            s.spawn(move || {
                let mut e = Engine::new(rules);
                for _ in 0..200 {
                    assert!(!passes(&mut e, "a", &["quok/kel"]));
                    assert!(passes(&mut e, "a", &["quok/vel"]));
                }
            });
        }
    });
}

#[test]
fn a_refused_torrent_leaves_nothing_behind() {
    let mut e = engine(|d| {
        d.whole("quokkel", Then::Refuse, false)?;
        d.run("zorb", Then::Class(1))?;
        d.whole("mimble", Then::Class(2), false)?;
        d.pair(1, 2)
    });
    let left = |e: &Engine| {
        let tails = e.path.iter().flat_map(|l| &l.tails);
        tails.filter(|t| **t != Tail::NONE).count() + e.search.hits.len() + e.search.news.len()
    };
    assert!(passes(&mut e, "a", &["b", "c/d", "e/z0rb"]));
    assert!(left(&e) > 4 && !e.search.hits.is_empty() && !e.search.news.is_empty());
    for refused in ["quokkel", "z0rb quokkel"] {
        assert!(!passes(
            &mut e,
            "a",
            &["b", "c/d", "e/z0rb", &format!("f/{refused}")]
        ));
        assert_eq!(left(&e), 0);
    }
    assert_eq!(format!("{e:?}"), "Engine");
}

#[test]
fn what_is_new_in_a_run() {
    let new = |run: &str, other: &str| {
        // What is there already stays as it is, also when it would touch
        let mut into = vec![(0, 0)];
        let all = news(run.as_bytes(), other.as_bytes(), &mut into);
        (all, into.split_off(1))
    };
    assert_eq!(new("zorb", "zorb"), (0, vec![]));
    assert_eq!(new("zorb", "xorb"), (1, vec![(0, 1)]));
    assert_eq!(new("zorblik", "zaablix"), (3, vec![(1, 3), (6, 7)]));
    // One more, or one less: what stood on both sides is new together
    assert_eq!(new("zorxb", "zorb"), (1, vec![(3, 4)]));
    assert_eq!(new("zorb", "zorxb"), (0, vec![(3, 3)]));
    assert_eq!(new("aaa", "aa"), (1, vec![(2, 3)]));
    assert_eq!(new("aa", "aaa"), (0, vec![(2, 2)]));
    assert_eq!(new("", "zorb"), (0, vec![(0, 0)]));
    assert_eq!(new("zorb", ""), (4, vec![(0, 4)]));
}

#[test]
fn the_lengths_of_a_mask() {
    assert_eq!(bits(0).count(), 0);
    assert_eq!(bits(0b1010_0001).collect::<Vec<_>>(), [1, 6, 8]);
    assert_eq!(bits(1 << 63).collect::<Vec<_>>(), [64]);
    assert_eq!(bits(u64::MAX).count(), 64);
}

/// The longest texts, and tokens as long as they or longer.
#[test]
fn the_longest_rules_are_found() {
    let (long, window) = ("zq".repeat(64), "vb".repeat(32));
    let eight = "a1 b2 c3 d4 e5 f6 g7 h8";
    let mut e = engine(|d| {
        d.whole(&long, Then::Refuse, false)?;
        d.whole(eight, Then::Refuse, false)?;
        d.chain(&[&window], ANY, Then::Refuse)
    });
    check(
        &mut e,
        &[
            &long,
            &format!("{} {}", &long[..60], &long[60..]),
            eight,
            &window,
            &format!("x{window}{window}x"),
        ],
        &[
            &long[1..],
            &format!("{long}x"),
            &eight[3..],
            &window[1..],
            &"q".repeat(200),
        ],
    );
    let letters: Vec<String> = long.chars().map(String::from).collect();
    let cut = [letters[..20].join("/"), letters[20..].join(".")].join("/");
    assert!(!passes(&mut e, "a", &[&cut]));
}

/// The rules as SPEC 4.2 words them, without hashes, short cuts or a budget: every candidate of the whole path is
/// written out and compared. The engine must say the same.
mod reference {
    use super::*;

    /// Plain text, as a rule holds it.
    #[derive(Debug, Clone)]
    enum Sought {
        Whole { text: String, apart: bool },
        Chain { windows: Vec<String>, ends: Ends },
        Run(String),
    }

    type AllSought = Vec<(Sought, Then)>;

    impl Sought {
        fn is_in(&self, form: &Form) -> bool {
            let tokens: Vec<&str> = form.tokens().collect();
            match self {
                Sought::Run(window) => tokens.concat().contains(window),
                Sought::Chain { windows, ends } => {
                    tokens.iter().any(|t| lie(windows, *ends, t, true))
                }
                Sought::Whole { text, apart } => (0..tokens.len()).any(|from| {
                    (from + 1..=tokens.len()).any(|to| {
                        let piece = &tokens[from..to];
                        let single = piece.iter().all(|t| t.chars().count() == 1);
                        let joined = match piece.len() {
                            1 => true,
                            2 => !apart,
                            _ => single,
                        };
                        piece.join(" ") == *text || (joined && piece.concat() == *text)
                    })
                }),
            }
        }
    }

    /// Tries every place for every window.
    fn lie(windows: &[String], ends: Ends, token: &str, first: bool) -> bool {
        let Some((window, rest)) = windows.split_first() else {
            return !ends.end || token.is_empty();
        };
        token.char_indices().any(|(at, _)| {
            (at == 0 || !(first && ends.start))
                && token[at..].starts_with(window.as_str())
                && lie(rest, ends, &token[at + window.len()..], false)
        })
    }

    /// Whether a torrent whose strings are these passes. The classes 1 and 2 are a pair.
    fn kept(rules: &AllSought, texts: &[String]) -> bool {
        let mut n = Normaliser::new();
        let mut found = Vec::new();
        for text in texts {
            for form in n.read(text.as_bytes()).forms {
                let hits = rules.iter().filter(|(rule, _)| rule.is_in(form));
                found.extend(hits.map(|(_, then)| *then));
            }
        }
        let has = |then| found.contains(&then);
        !has(Then::Refuse) && !(has(Then::Class(1)) && has(Then::Class(2)))
    }

    struct Row(u64);

    impl Row {
        fn next(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % below
        }

        /// From an alphabet so small that rules are met often, and disguises of it.
        fn text(&mut self, longest: usize) -> String {
            const PIECES: [&str; 26] = [
                "a", "b", "a", "b", "o", "l", "i", " ", " ", ".", "ab", "bao", "0", "1", "!", "@",
                "I", "L", "夭", "о", "8", "%61", "\u{301}", "$", "●", "ж",
            ];
            (0..1 + self.next(longest))
                .map(|_| {
                    // The plain ones more often, or hardly a rule is met
                    let of = [5, PIECES.len()][self.next(2)];
                    PIECES[self.next(of)]
                })
                .collect()
        }

        fn rules(&mut self) -> (AllSought, Engine) {
            let mut d = Draft::new([self.next(256) as u8; 32], 1, [0, 0, 1]);
            let mut n = Normaliser::new();
            let mut all = Vec::new();
            for _ in 0..1 + self.next(8) {
                let then = match self.next(3) {
                    0 => Then::Refuse,
                    class => Then::Class(class as u8),
                };
                let apart = self.next(2) == 0;
                let ends = Ends {
                    start: self.next(2) == 0,
                    end: self.next(2) == 0,
                };
                let mut plain = |raw: &str| {
                    let form = &n.read(raw.as_bytes()).forms[0];
                    (form.text().to_owned(), form.run().to_owned())
                };
                let (rule, done) = match self.next(4) {
                    0 | 1 => {
                        let raw = self.text(5);
                        let text = plain(&raw).0;
                        (Sought::Whole { text, apart }, d.whole(&raw, then, apart))
                    }
                    2 => {
                        let raw: Vec<String> =
                            (0..1 + self.next(3)).map(|_| self.text(4)).collect();
                        let windows = raw.iter().map(|w| plain(w).0).collect();
                        let raw: Vec<&str> = raw.iter().map(String::as_str).collect();
                        (Sought::Chain { windows, ends }, d.chain(&raw, ends, then))
                    }
                    _ => {
                        let raw = self.text(5);
                        (Sought::Run(plain(&raw).1), d.run(&raw, then))
                    }
                };
                if done.is_ok() {
                    all.push((rule, then));
                }
            }
            // Both classes have to be there for the pair
            for (text, class) in [("quokkel", 1), ("zorbel", 2)] {
                d.whole(text, Then::Class(class), false).unwrap();
                let (text, apart) = (text.to_owned(), false);
                all.push((Sought::Whole { text, apart }, Then::Class(class)));
            }
            d.pair(1, 2).unwrap();
            let set = RuleSet::load(&d.finish().unwrap(), [0, 0, 1]).unwrap();
            (all, Engine::new(Arc::new(set)))
        }
    }

    #[test]
    fn the_engine_says_what_the_words_of_the_spec_say() {
        let mut row = Row(0x51f7);
        let mut counts = [0; 2];
        for _ in 0..1_500 {
            let (rules, mut e) = row.rules();
            for _ in 0..12 {
                // A name and a tree: each path keeps some of the one before
                let name = row.text(6);
                e.read(Place::Name, alike(&name));
                let mut texts = vec![name.clone()];
                let mut path = vec![name];
                for _ in 0..row.next(6) {
                    path.truncate(1 + row.next(path.len()));
                    let part = row.text(5);
                    let depth = path.len() - 1;
                    e.read(Place::Component { depth }, alike(&part));
                    path.push(part);
                    texts.push(path.join("/"));
                }
                if row.next(4) == 0 {
                    let other = row.text(8);
                    e.read(Place::Other, alike(&other));
                    texts.push(other);
                }
                let wanted = kept(&rules, &texts);
                assert_eq!(e.passes(), wanted, "{rules:?} {texts:?}");
                counts[usize::from(wanted)] += 1;
            }
        }
        assert!(counts.iter().all(|n| *n > 1_000), "{counts:?}");
    }

    /// The same with ways that differ: a path is read in one of them throughout.
    #[test]
    fn the_engine_reads_every_way_as_a_path_of_its_own() {
        let mut row = Row(0xa11);
        let mut counts = [0; 2];
        for _ in 0..1_000 {
            let (rules, mut e) = row.rules();
            for _ in 0..8 {
                let mut texts = Vec::new();
                let mut paths: [String; WAYS] = Default::default();
                for depth in 0..1 + row.next(4) {
                    let given = [row.text(4), row.text(4)];
                    let ways: [&str; WAYS] = std::array::from_fn(|_| given[row.next(2)].as_str());
                    let place = match depth.checked_sub(1) {
                        None => Place::Name,
                        Some(depth) => Place::Component { depth },
                    };
                    e.read(place, ways.map(str::as_bytes));
                    for (path, part) in paths.iter_mut().zip(ways) {
                        if depth > 0 {
                            path.push('/');
                        }
                        path.push_str(part);
                        texts.push(path.clone());
                    }
                }
                let wanted = kept(&rules, &texts);
                assert_eq!(e.passes(), wanted, "{rules:?} {texts:?}");
                counts[usize::from(wanted)] += 1;
            }
        }
        assert!(counts.iter().all(|n| *n > 500), "{counts:?}");
    }

    /// The reference itself, on cases one can check by eye.
    #[test]
    fn the_reference_is_right_where_it_is_easy_to_see() {
        let whole = |text: &str, apart| Sought::Whole {
            text: text.to_owned(),
            apart,
        };
        let chain = |windows: &[&str], ends| Sought::Chain {
            windows: windows.iter().map(|w| (*w).to_owned()).collect(),
            ends,
        };
        for (rule, raw, found) in [
            (whole("zorb", false), "a zorb b", true),
            (whole("zorb", false), "zo rb", true),
            (whole("zorb", true), "zo rb", false),
            (whole("zorb", true), "z o r b", true),
            (whole("zorb", false), "z o rb", false),
            (whole("zo rb", false), "a zo rb", true),
            (whole("zo rb", false), "zorb", false),
            (chain(&["aba", "aba"], ANY), "ababa", false),
            (chain(&["aba", "aba"], BOTH), "abaxaba", true),
            (chain(&["aba", "aba"], BOTH), "abaxabax", false),
            (chain(&["aba"], END), "xabaaba", true),
            (chain(&["aba"], START), "xaba", false),
            (Sought::Run("zorb".to_owned()), "xz.or.bx", true),
        ] {
            let rules = vec![(rule, Then::Refuse)];
            assert_eq!(!kept(&rules, &[raw.to_owned()]), found, "{rules:?} {raw}");
        }
    }
}

/// Whole info dicts, fetched and parsed as the crawler does it, with this engine as the filter.
pub(crate) mod through_the_parser {
    use super::*;
    use sha2::{Digest, Sha256};
    use sift_core::{
        info::{Refused, Unfiltered},
        record::Record,
    };
    use sift_wire::{
        id::InfoHash,
        peer::{Fetch, PIECE, PeerId, Step, Verified},
    };

    /// The dict as a peer would send it: only a finished fetch makes a `Verified`.
    pub(crate) fn fetched(dict: &[u8]) -> Verified {
        let hash = InfoHash(Sha256::digest(dict)[..20].try_into().unwrap());
        let (mut fetch, _) = Fetch::new(hash, &PeerId([1; 20]), 1 << 22);
        let hello = format!("d1:md11:ut_metadatai3ee13:metadata_sizei{}ee", dict.len());
        let mut sent = b"\x13BitTorrent protocol\0\0\0\0\0\x10\0\0".to_vec();
        sent.extend_from_slice(&hash.0);
        sent.extend_from_slice(&[2; 20]);
        let mut message = |id: u8, head: &str, body: &[u8]| {
            sent.extend((head.len() as u32 + body.len() as u32 + 2).to_be_bytes());
            sent.extend([20, id]);
            sent.extend_from_slice(head.as_bytes());
            sent.extend_from_slice(body);
        };
        message(0, &hello, b"");
        for (n, piece) in dict.chunks(PIECE).enumerate() {
            message(1, &format!("d8:msg_typei1e5:piecei{n}ee"), piece);
        }
        match fetch.receive(&sent) {
            Ok(Step::Done(dict)) => dict,
            other => panic!("{other:?}"),
        }
    }

    fn text(s: &[u8]) -> Vec<u8> {
        [format!("{}:", s.len()).as_bytes(), s].concat()
    }

    /// A v2 dict with `extra` among its keys, which all come between "name" and "piece length", and these paths.
    pub(crate) fn torrent(extra: &[(&str, &[u8])], name: &[u8], paths: &[&str]) -> Vec<u8> {
        #[derive(Default)]
        struct Tree(std::collections::BTreeMap<Vec<u8>, Tree>);
        let mut tree = Tree::default();
        for path in paths {
            let parts = path.split('/');
            parts.fold(&mut tree, |t, part| t.0.entry(part.into()).or_default());
        }
        fn write(tree: &Tree, out: &mut Vec<u8>) {
            out.push(b'd');
            if tree.0.is_empty() {
                // A file: no pieces, since it is empty
                out.extend_from_slice(b"0:d6:lengthi0ee");
            }
            for (part, tree) in &tree.0 {
                out.extend(text(part));
                write(tree, out);
            }
            out.push(b'e');
        }
        let mut out = b"d9:file tree".to_vec();
        write(&tree, &mut out);
        out.extend_from_slice(b"12:meta versioni2e");
        out.extend([text(b"name"), text(name)].concat());
        for (key, value) in extra {
            out.extend([text(key.as_bytes()), text(value)].concat());
        }
        out.extend_from_slice(b"12:piece lengthi16384ee");
        out
    }

    fn read(e: &mut Engine, dict: &[u8]) -> Result<Record, Refused> {
        let dict = fetched(dict);
        let info = Unfiltered::parse(&dict, 1 << 22).expect("an info dict");
        info.filter(e).map(|cleared| cleared.record())
    }

    /// The end of the name and its beginning make the word, but nothing ever shows the one behind the other.
    #[test]
    fn a_file_alone_does_not_stand_behind_itself() {
        let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
        let name = "kel vex quok";
        let mut kept = |name: &str, paths: &[&str]| {
            read(&mut e, &torrent(&[], name.as_bytes(), paths)).is_ok()
        };
        assert!(kept(name, &[name]));
        assert!(!kept(name, &[name, "vel"]));
        assert!(!kept("vex quokkel", &["vex quokkel"]));
    }

    #[test]
    fn a_whole_torrent_is_kept_or_refused() {
        let mut e = engine(|d| {
            d.whole("quokkel", Then::Refuse, false)?;
            d.whole("zorb", Then::Class(1), false)?;
            d.whole("blick", Then::Class(2), false)?;
            d.pair(1, 2)
        });
        let ordinary = ["a/b/c.mkv", "a/b/d.mkv", "a/e.srt", "f/b/c.mkv", "zorb.txt"];
        let record = read(&mut e, &torrent(&[], b"veldro", &ordinary)).unwrap();
        assert_eq!((record.name.as_str(), record.files.len()), ("veldro", 5));
        let with = |path: &'static str| [&ordinary[..], &[path]].concat();
        for (extra, name, paths) in [
            (None, &b"quokkel"[..], with("g")),
            (None, b"veldro", with("a/b/quokkel.mkv")),
            // Cut by the path, and by the name of the torrent
            (None, b"veldro", with("a/quok/kel.mkv")),
            (None, b"quok", with("kel.mkv")),
            // `/` in a part, which another program takes out
            (None, b"vel/quok/kel", with("g")),
            (None, b"veldro", with("a/blick")),
            (Some(("name.utf-8", &b"quokkel"[..])), b"veldro", with("g")),
            (Some(("name.utf-8", b"veldro")), b"quokkel", with("g")),
            (Some(("other", b"x")), b"quokk\xe2\x80\xaeel", with("g")),
            (Some(("o quokkel", b"x")), b"veldro", with("g")),
        ] {
            let extra: Vec<_> = extra.into_iter().collect();
            let dict = torrent(&extra, name, &paths);
            assert_eq!(
                read(&mut e, &dict).err(),
                Some(Refused),
                "{extra:?} {name:?} {paths:?}"
            );
        }
        // Two names, and all the paths behind both
        let extra = [("name.utf-8", &b"mimble"[..])];
        assert!(read(&mut e, &torrent(&extra, b"veldro", &ordinary)).is_ok());
        assert_eq!(e.unreadable(), 0);
        assert!(read(&mut e, &torrent(&extra, b"v\xf6ldro", &ordinary)).is_err());
        assert_eq!(e.unreadable(), 1);
    }

    /// As many files as a torrent may have. The crawler meets such ones, and they are nothing special.
    #[test]
    fn a_torrent_of_a_hundred_thousand_files_is_kept() {
        let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
        let names: Vec<String> = (0..100_000).map(|n| format!("{n:05}.ts")).collect();
        let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
        let record = read(&mut e, &torrent(&[], b"Zorbel Blick 2020", &names)).unwrap();
        assert_eq!(record.files.len(), 100_000);
        names[77_777] = "quokkel";
        let refused = read(&mut e, &torrent(&[], b"Zorbel Blick 2020", &names));
        assert_eq!(refused.err(), Some(Refused));
    }
}
