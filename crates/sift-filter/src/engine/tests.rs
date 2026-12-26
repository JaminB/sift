//! Every word here is invented.

use super::*;
use crate::rules::{BadRule, Draft, Ends};

mod reference;
mod through_the_parser;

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

fn rules(fill: impl FnOnce(&mut Draft) -> Result<(), BadRule>) -> Arc<RuleSet> {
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

/// A torrent whose reading was cut off is refused, whether or not more of it is read.
#[test]
fn a_panic_in_the_middle_refuses() {
    let mut e = engine(|d| d.whole("quokkel", Then::Refuse, false));
    for more in [false, true] {
        e.read(Place::Name, alike("vel"));
        e.reading = true;
        if more {
            e.read(Place::Other, alike("vel"));
        }
        assert!(!e.passes());
    }
    assert!(passes(&mut e, "vel", &[]));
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

/// The largest torrents that are nothing special: file names of several kinds, as many as an info dict of 4 MiB has room
/// for (SPEC 13), against a rule set whose windows have as many lengths as they may. None comes near the budget.
#[test]
fn an_ordinary_torrent_does_not_come_near_the_budget() {
    let mut e = engine(|d| {
        for n in 3..13 {
            d.chain(&[&"vq".repeat(9)[..n]], START, Then::Refuse)?;
            d.chain(&[&"wq".repeat(9)[..n]], END, Then::Refuse)?;
        }
        for n in 5..9 {
            d.chain(&[&"kq".repeat(9)[..n]], ANY, Then::Refuse)?;
        }
        (9..14).try_for_each(|n| d.run(&"jq".repeat(9)[..n], Then::Refuse))?;
        d.whole(&"zq".repeat(16), Then::Refuse, false)?;
        d.whole("zorb blick quen veldro", Then::Refuse, false)
    });
    const WORDS: [&str; 7] = [
        "Zorbel", "Blick", "Quen", "Veldro", "Mimble", "Tazzig", "Nuvvah",
    ];
    let word = |n: usize| WORDS[n % 7];
    type Kind = fn(&dyn Fn(usize) -> &'static str, usize) -> String;
    let kinds: [(&str, Kind); 8] = [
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
        ("sources", |w, n| {
            format!("{}_{}{}_test_{n}.cpp", w(n), w(n / 7), n % 9)
        }),
    ];
    let mut most = 0;
    for (kind, name) in kinds {
        let names: Vec<String> = (0..1000).map(|n| name(&word, n * 37)).collect();
        e.read(Place::Name, alike("Zorbel.Blick.2020.Collection-QUEN"));
        for n in &names {
            e.read(Place::Component { depth: 0 }, alike(n));
        }
        // What bencode puts around each
        let each = 33 + names.iter().map(String::len).sum::<usize>() / names.len();
        let files = ((4 << 20) / each).min(100_000);
        let work = e.search.work * files as u64 / 1000;
        assert!(e.passes(), "{kind}");
        most = most.max(work);
        println!("{kind}: {files} files, {} million steps", work / 1_000_000);
        assert!(work < BUDGET * 3 / 4, "{kind}: {work}");
    }
    assert!(most > BUDGET / 4);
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
