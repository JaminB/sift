//! Every word here is invented.

use super::*;

const KEY: [u8; 32] = [7; 32];
const NOW: [u16; 3] = [1, 2, 3];

/// One rule of every kind.
fn draft() -> Draft {
    let mut d = Draft::new(KEY, 41, [1, 0, 0]);
    d.whole("Quokkel", Then::Refuse, false).unwrap();
    d.whole("carpet", Then::Refuse, true).unwrap();
    d.whole("zorb.blick", Then::Class(1), false).unwrap();
    d.whole("tazzig", Then::Class(2), false).unwrap();
    let both = Ends {
        start: true,
        end: true,
    };
    d.chain(&["veld", "mimble"], both, Then::Refuse).unwrap();
    d.chain(&["fissyr"], Ends::default(), Then::Class(2))
        .unwrap();
    d.run("nuvvah", Then::Refuse).unwrap();
    d.pair(2, 1).unwrap();
    d
}

/// The file with some bytes replaced, and its digest made anew.
fn with(file: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut file = file[..file.len() - DIGEST].to_vec();
    file[at..at + bytes.len()].copy_from_slice(bytes);
    sealed(file)
}

fn sealed(mut body: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&body);
    body.extend_from_slice(&digest);
    body
}

fn refusal(file: &[u8]) -> Unusable {
    RuleSet::load(file, NOW).expect_err("no rule set")
}

#[test]
fn a_set_is_read_as_it_was_written() {
    let file = draft().finish().unwrap();
    assert_eq!(file, draft().finish().unwrap());
    let r = RuleSet::load(&file, NOW).unwrap();
    assert_eq!(
        (r.version(), r.longest(), r.longest_sequence()),
        (41, 10, 2)
    );
    assert!(r.has_sequences_of(2));
    assert!(![0, 1, 3, 8, 9].iter().any(|n| r.has_sequences_of(*n)));
    let refuse = Whole {
        then: Then::Refuse,
        apart: false,
    };
    assert_eq!(r.whole(b"quokkel"), Some(refuse));
    assert_eq!(r.whole(b"quokke"), None);
    let carpet = r.whole(b"carpet").unwrap();
    assert_eq!((carpet.then, carpet.apart), (Then::Refuse, true));
    assert_eq!(r.whole(b"zorb blick").unwrap().then, Then::Class(1));
    for text in [
        "quokkel",
        "carpet",
        "zorb blick",
        "tazzig",
        "veld",
        "mimble",
        "fissyr",
        "nuvvah",
    ] {
        let sum = r.sums(text.as_bytes()).last().unwrap();
        let window = r
            .may_hold_windows(&[0], &[sum], text.len(), text == "nuvvah")
            .count()
            == 1;
        assert!(window || r.may_hold(text.as_bytes()), "{text}");
    }
    let l = r.lengths();
    assert_eq!(
        (l.start, l.end, l.any, l.run),
        (1 << 3, 1 << 5, 1 << 5, 1 << 5)
    );
    // A window is no token, nor the other way round
    assert_eq!(
        (r.window(b"quokkel", false), r.whole(b"veld")),
        (None, None)
    );
    let chains = &r.all_chains()[r.chains(r.window(b"veld", false).unwrap())];
    assert_eq!(chains.len(), 1);
    assert!(chains[0].at_start() && chains[0].at_end());
    assert_eq!(chains[0].steps().nth(1), r.window(b"mimble", false));
    assert!(r.chains(r.window(b"mimble", false).unwrap()).is_empty());
    assert!(r.chains(99).is_empty() && r.chains(u32::MAX).is_empty());
    assert_eq!(
        r.all_chains()[r.chains(r.window(b"nuvvah", true).unwrap())][0].place,
        IN_RUN
    );
    // One of the run is none of a token, nor the other way round, and is not even asked for in earnest
    let windows = [(&b"nuvvah"[..], true), (b"veld", false), (b"mimble", false)];
    for (text, run) in windows {
        assert_eq!(r.window(text, !run), None);
        let sum = r.sums(text).last().unwrap();
        let worth = |run| r.may_hold_windows(&[0], &[sum], text.len(), run).count();
        assert_eq!((worth(run), worth(!run)), (1, 0));
    }
    assert_eq!(
        (r.partners(1), r.partners(2), r.partners(3)),
        (1 << 2, 1 << 1, 0)
    );
    assert_eq!(r.reach(), 9);
}

/// The layout is a promise: a set that is out there must be read alike by every Sift with this [`FORMAT`]. When this
/// fails, raise it.
#[test]
fn the_format_stays_what_it_is() {
    let file = draft().finish().unwrap();
    assert_eq!(&file[..10], b"SIFTRULE\x02\x00");
    let digest = word(&Sha256::digest(&file)[..8]);
    assert_eq!(digest, 0x1ee1_a5a7_9e02_dcbb, "{} bytes", file.len());
}

#[test]
fn a_mark_differs_with_the_key_and_with_every_byte() {
    let key = [3, 4];
    let text: Vec<u8> = (0..40).collect();
    for len in 0..=40 {
        let plain = mark(key, &text[..len]);
        assert_ne!(plain, mark([3, 6], &text[..len]));
        assert_ne!(plain, mark([5, 4], &text[..len]));
        for at in 0..len {
            let mut other = text[..len].to_vec();
            other[at] ^= 1;
            assert_ne!(plain, mark(key, &other), "{len} {at}");
        }
    }
    assert_ne!(mark(key, b"a"), mark(key, b"a\0"));
}

#[test]
fn a_window_has_one_mark_wherever_it_stands() {
    let sums = Sums::new([3, 4]);
    let alone = |sums: &Sums, w: &[u8]| sums.mark(w.len(), false)(0, sums.of(w).last().unwrap());
    let text: Vec<u8> = (0..90).map(|n: u8| n.wrapping_mul(n) | 1).collect();
    let all: Vec<u64> = std::iter::once(0).chain(sums.of(&text)).collect();
    assert_eq!(all.len(), text.len() + 1);
    for length in 1..=MAX_WINDOW {
        for at in 0..=text.len() - length {
            let window = &text[at..at + length];
            let mark = sums.mark(length, false)(all[at], all[at + length]);
            assert_eq!(mark, alone(&sums, window), "{at} {length}");
            assert_ne!(mark, alone(&Sums::new([12, 4]), window));
            assert_ne!(mark, alone(&Sums::new([3, 6]), window));
            let mut other = window.to_vec();
            other[at % length] ^= 0x10;
            assert_ne!(mark, alone(&sums, &other));
        }
    }
}

/// At most one in 64 texts that no rule names gets as far as a real hash.
#[test]
fn the_bitmap_lets_few_through() {
    for rules in [1, 100, 1000, 1024] {
        let mut d = Draft::new(KEY, 1, NOW);
        for n in 0..rules {
            d.whole(&format!("zorb{n}x"), Then::Refuse, false).unwrap();
        }
        let r = RuleSet::load(&d.finish().unwrap(), NOW).unwrap();
        let through = (0..100_000).filter(|n| r.may_hold(format!("{n}quok").as_bytes()));
        let through = through.count();
        assert!(through < 100_000 / 64 * 5 / 4, "{rules}: {through}");
        // Windows as well
        let mut row = 1_u64;
        let name: Vec<u8> = (0..150_000)
            .map(|_| {
                row = row.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                b'a' + (row >> 40) as u8 % 26
            })
            .collect();
        for length in [3, 9, 40] {
            let sums: Vec<u64> = r.sums(&name).collect();
            let of = name.len() + 1 - length;
            let through = r
                .may_hold_windows(&sums, &sums[length..], length, false)
                .count();
            assert!(
                through < of / 64 * 3 / 2,
                "{rules} {length}: {through} of {of}"
            );
        }
    }
}

#[test]
fn a_damaged_file_is_refused_wherever_it_is_damaged() {
    let file = draft().finish().unwrap();
    for at in 0..file.len() {
        for bit in [1, 0x80] {
            let mut bad = file.clone();
            bad[at] ^= bit;
            let wanted = match at {
                0..8 => Unusable::NotRules,
                8..10 => Unusable::Format,
                _ => Unusable::Damaged,
            };
            assert_eq!(refusal(&bad), wanted, "{at}");
        }
        assert!(RuleSet::load(&file[..at], NOW).is_err(), "{at}");
    }
    assert_eq!(refusal(&[&file[..], b"\0"].concat()), Unusable::Damaged);
    assert_eq!(refusal(b""), Unusable::NotRules);
    assert_eq!(refusal(MAGIC), Unusable::Format);
    assert_eq!(refusal(b"SIFTRULE\x02\x00"), Unusable::Damaged);
}

#[test]
fn a_set_for_something_else_is_refused() {
    let file = draft().finish().unwrap();
    for format in [1, 3] {
        assert_eq!(refusal(&with(&file, 8, &[format])), Unusable::Format);
    }
    for v in [normalise::VERSION - 1, normalise::VERSION + 1] {
        assert_eq!(
            refusal(&with(&file, 10, &v.to_le_bytes())),
            Unusable::Normaliser
        );
    }
    assert!(RuleSet::load(&file, [1, 0, 0]).is_ok());
    for older in [[0, 9, 9], [0, 0, 0]] {
        assert_eq!(RuleSet::load(&file, older).err(), Some(Unusable::TooNew));
    }
}

#[test]
fn an_empty_set_is_no_set() {
    assert_eq!(Draft::new(KEY, 1, NOW).finish().err(), Some(BadRule::Empty));
    let mut body = b"SIFTRULE\x02\x00".to_vec();
    body.extend_from_slice(&normalise::VERSION.to_le_bytes());
    // Zeros for everything, and the one word a bitmap has at least
    body.resize(HEAD + 8, 0);
    assert_eq!(refusal(&sealed(body)), Unusable::Empty);
}

/// Whoever makes the next set has to know the version of the last one, also when it is for another Sift.
#[test]
fn the_version_can_be_read_of_a_set_that_cannot_be_used() {
    let file = draft().finish().unwrap();
    let version = RuleSet::load(&file, NOW).unwrap().version();
    assert_eq!(version_of(&file), Some(version));
    for (at, bytes) in [(8, &[1][..]), (10, &[99]), (14, &[9, 9, 9, 9, 9, 9])] {
        let other = with(&file, at, bytes);
        assert!(RuleSet::load(&other, NOW).is_err());
        assert_eq!(version_of(&other), Some(version));
    }
    assert_eq!(
        version_of(&with(&file, 20, &[77])),
        Some(version & !0xff | 77)
    );
    // A format that is not known yet, another kind of file, and damage
    assert_eq!(version_of(&with(&file, 8, &[3])), None);
    assert_eq!(version_of(&with(&file, 0, b"T")), None);
    let mut damaged = file.clone();
    damaged[20] ^= 1;
    for bad in [
        &damaged[..],
        &file[1..],
        &file[..file.len() - 1],
        &file[..30],
        b"",
    ] {
        assert_eq!(version_of(bad), None);
    }
    assert_eq!(version_of(&sealed(file[..27].to_vec())), None);
}

type Add<'a> = &'a dyn Fn(&mut Draft, usize);

/// Each of these would be a way around the budget: SPEC 4.3.
#[test]
fn only_so_many_windows_say_nothing_yet_and_only_so_many_chains_begin() {
    let never = Then::Refuse;
    let full = |most: usize, add: Add| {
        let mut d = Draft::new(KEY, 1, NOW);
        d.whole("mimble", Then::Class(2), false).unwrap();
        d.whole("tazzig", Then::Class(1), false).unwrap();
        d.pair(1, 2).unwrap();
        (0..most).for_each(|n| add(&mut d, n));
        let file = d.finish().unwrap();
        assert!(RuleSet::load(&file, NOW).is_ok());
        add(&mut d, most);
        let why = d.finish().err().unwrap();
        // A file that somebody signed all the same
        assert_eq!(refusal(&d.written().unwrap()), Unusable::Invalid);
        why
    };
    let w = |n: usize| format!("z{n:04}");
    let (start, end) = (
        Ends {
            start: true,
            end: false,
        },
        Ends {
            start: false,
            end: true,
        },
    );
    let any = Ends::default();
    let partial: [Add; 5] = [
        &|d, n| d.chain(&[&w(n)], start, never).unwrap(),
        &|d, n| d.chain(&[&w(n)], end, never).unwrap(),
        &|d, n| d.chain(&[&w(n)], any, Then::Class(1)).unwrap(),
        &|d, n| d.run(&w(n), Then::Class(1)).unwrap(),
        // The first one takes one of them for itself
        &|d, n| d.chain(&["quok", &w(n.max(1))], any, never).unwrap(),
    ];
    for add in partial {
        assert_eq!(full(MAX_PARTIAL, add), BadRule::TooManyPartial);
    }
    let stems: [Add; 3] = [
        &|d, n| d.chain(&[&w(n), "quok"], any, never).unwrap(),
        &|d, n| {
            d.chain(&["quok", &w(n.max(1)), "quok"], any, never)
                .unwrap()
        },
        &|d, n| {
            d.chain(&["quok", &w(n.max(1))], any, Then::Class(1))
                .unwrap()
        },
    ];
    for add in stems {
        assert_eq!(full(MAX_STEMS, add), BadRule::TooManyStems);
    }
    // What refuses wherever it lies costs only the torrent that has it, and the ends of chains are not counted
    let mut d = Draft::new(KEY, 1, NOW);
    for n in 0..=MAX_PARTIAL {
        d.chain(&[&w(n)], any, never).unwrap();
        d.run(&w(n), never).unwrap();
    }
    for n in 0..=MAX_STEMS {
        d.chain(&["quok", &w(n)], any, never).unwrap();
    }
    assert!(RuleSet::load(&d.finish().unwrap(), NOW).is_ok());
}

/// Every name pays for each length.
#[test]
fn windows_have_only_so_many_lengths() {
    let window = |n: u32| "z".repeat(n as usize + 2);
    let fill = |ends: u32, anywhere: u32, run: u32| {
        let mut d = Draft::new(KEY, 1, NOW);
        let [start, end] = [true, false].map(|start| Ends { start, end: !start });
        for n in 1..=ends {
            let ends = if n % 2 == 0 { start } else { end };
            d.chain(&[&window(n)], ends, Then::Refuse).unwrap();
        }
        for n in 1..=anywhere {
            d.chain(&[&window(n)], Ends::default(), Then::Refuse)
                .unwrap();
        }
        (1..=run).for_each(|n| d.run(&window(n), Then::Refuse).unwrap());
        d.finish()
    };
    let most = [(48, 0, 0), (0, 16, 0), (0, 0, 16), (12, 6, 6)];
    for (ends, anywhere, run) in most {
        let file = fill(ends, anywhere, run).unwrap();
        assert!(RuleSet::load(&file, NOW).is_ok());
        for (a, b, c) in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
            let more = fill(ends + a, anywhere + b, run + c);
            assert_eq!(more.err(), Some(BadRule::TooManyLengths));
        }
    }
    // A file that says so itself
    let file = fill(0, 0, 16).unwrap();
    let run = 62 + 3 * 8;
    assert_eq!(file[run..run + 3], [0xfc, 0xff, 0x03]);
    assert_eq!(refusal(&with(&file, run + 2, &[0x07])), Unusable::Invalid);
}

#[test]
fn a_file_over_the_limit_is_refused_and_the_largest_set_fits() {
    assert_eq!(refusal(&vec![0; MAX_FILE + 1]), Unusable::TooLarge);
    assert_eq!(refusal(&vec![0; MAX_FILE]), Unusable::NotRules);
    let mut d = Draft::new(KEY, 1, NOW);
    for n in 0..MAX_RULES / 2 {
        d.chain(&[&format!("quok{n}x")], Ends::default(), Then::Refuse)
            .unwrap();
    }
    let file = d.finish().unwrap();
    assert!(file.len() < MAX_FILE);
    assert!(RuleSet::load(&file, NOW).is_ok());
    d.whole("zorb", Then::Refuse, false).unwrap();
    assert_eq!(d.finish().err(), Some(BadRule::TooMany));
    // Counts that only claim to be so large
    let file = draft().finish().unwrap();
    for at in [94, 98, 102] {
        for n in [MAX_RULES as u32, u32::MAX] {
            assert_eq!(
                refusal(&with(&file, at, &n.to_le_bytes())),
                Unusable::Invalid
            );
        }
    }
}

/// What a file says must fit together, or some rule in it could never match and nobody would know.
#[test]
fn a_set_that_contradicts_itself_is_refused() {
    let file = draft().finish().unwrap();
    // 4 texts matched whole, 4 windows, 3 chains, 1 pair
    let bitmap = HEAD;
    let wholes = bitmap + 8 * 8;
    let after = wholes + 4 * 8;
    let windows = after + 4;
    let chains = windows + 4 * 8;
    let pairs = chains + 3 * CHAIN;
    assert_eq!(pairs + 2 + DIGEST, file.len());
    let swap = |at: usize, len: usize| -> Vec<u8> {
        [&file[at + len..at + 2 * len], &file[at..at + len]].concat()
    };
    let no_step = [0xff; 4];
    let cases: Vec<(&str, usize, Vec<u8>)> = vec![
        ("no longest text", 60, vec![0]),
        ("a text too long", 60, vec![MAX_TEXT as u8 + 1]),
        ("sequences in two bytes", 60, vec![2]),
        ("sequences of one", 61, vec![3]),
        ("windows of one byte", 62, vec![1]),
        ("windows of two in the run", 62 + 24, vec![2]),
        ("no lengths", 62, vec![0; 32]),
        ("no bitmap", bitmap, vec![0; 64]),
        ("a full bitmap", bitmap, vec![0xff; 64]),
        ("texts out of order", wholes, swap(wholes, 8)),
        (
            "a text twice",
            wholes,
            file[wholes + 8..wholes + 16].to_vec(),
        ),
        ("a class too high", after, vec![64]),
        ("a class nobody pairs", after, vec![9]),
        ("windows out of order", windows, swap(windows, 8)),
        (
            "a window twice",
            windows,
            file[windows + 8..windows + 16].to_vec(),
        ),
        ("chains out of order", chains, swap(chains, CHAIN)),
        (
            "a window there is not",
            chains,
            4_u32.to_le_bytes().to_vec(),
        ),
        ("a chain without windows", chains, no_step.to_vec()),
        ("a gap in a chain", chains + 4, [no_step, [0; 4]].concat()),
        ("a place there is not", chains + 16, vec![8]),
        ("in the run and at its start", chains + 16, vec![5]),
        ("a class of a chain too high", chains + 17, vec![64]),
        ("a pair with itself", pairs, vec![2, 2]),
        ("a pair the wrong way round", pairs, vec![2, 1]),
        ("a pair with nothing", pairs, vec![0, 1]),
        ("a pair too high", pairs, vec![1, 64]),
        ("a pair of a class nobody has", pairs, vec![1, 3]),
    ];
    for (what, at, bytes) in cases {
        let bad = with(&file, at, &bytes);
        assert_ne!(bad, file, "{what}");
        let loaded = RuleSet::load(&bad, NOW).err();
        assert_eq!(loaded, Some(Unusable::Invalid), "{what}");
    }
    // Several windows in the run. Which chain has two depends on the hashes
    let long = (0..3)
        .find(|n| file[chains + n * CHAIN + 4..][..4] != no_step)
        .unwrap();
    let bad = with(&file, chains + long * CHAIN + 16, &[IN_RUN]);
    assert_eq!(refusal(&bad), Unusable::Invalid);
    // The first number behind the last window, in place of one that no other chain has. So as many are named as there are
    for step in 1..MAX_CHAIN {
        let at = chains + long * CHAIN + 4 * step;
        if file[at..at + 4] != no_step {
            let bad = with(&file, at, &4_u32.to_le_bytes());
            assert_eq!(refusal(&bad), Unusable::Invalid);
        }
    }
    // One byte more or less than the counts say
    let body = &file[..file.len() - DIGEST];
    assert_eq!(
        refusal(&sealed(body[..body.len() - 1].to_vec())),
        Unusable::Invalid
    );
    assert_eq!(refusal(&sealed([body, b"\0"].concat())), Unusable::Invalid);
    for len in 10..HEAD {
        assert_eq!(
            refusal(&sealed(body[..len].to_vec())),
            Unusable::Invalid,
            "{len}"
        );
    }
}

/// Two chains of one window each, of equal length, so that all else holds whichever window they name.
#[test]
fn a_window_no_chain_has_is_no_rule() {
    let mut draft = Draft::new([3; 32], 1, NOW);
    draft.run("quokkel", Then::Refuse).unwrap();
    draft
        .chain(&["tazzigo"], Ends::default(), Then::Refuse)
        .unwrap();
    let file = draft.finish().unwrap();
    let chains = file.len() - DIGEST - 2 * CHAIN;
    let steps = |first: u8, second: u8| {
        let bytes: Vec<u8> = [(first, 0), (second, IN_RUN)]
            .iter()
            .flat_map(|(step, place)| {
                let mut chain = [0xff; CHAIN];
                chain[..4].copy_from_slice(&[*step, 0, 0, 0]);
                chain[16..].copy_from_slice(&[*place, 0]);
                chain
            })
            .collect();
        with(&file, chains, &bytes)
    };
    assert!(RuleSet::load(&steps(0, 1), NOW).is_ok());
    assert_eq!(refusal(&steps(0, 0)), Unusable::Invalid);
    assert_eq!(refusal(&steps(1, 1)), Unusable::Invalid);
}

/// The windows of the run are hashed apart from those of tokens, so one of the two chains would never match.
#[test]
fn a_window_is_of_tokens_or_of_the_run() {
    let mut draft = Draft::new([3; 32], 1, NOW);
    let any = Ends::default();
    draft.run("quokkel", Then::Refuse).unwrap();
    draft.run("tazzigo", Then::Refuse).unwrap();
    draft
        .chain(&["quokkel", "tazzigo"], any, Then::Refuse)
        .unwrap();
    // One text in both places is two windows
    let file = draft.finish().unwrap();
    let rules = RuleSet::load(&file, NOW).unwrap();
    // One chain more, of a single window, with all else as it has to be
    let more = |window: &[u8], run: bool, place: u8| {
        let mut chain = [0xff; CHAIN];
        let number = rules.window(window, run).unwrap();
        chain[..4].copy_from_slice(&number.to_le_bytes());
        chain[16..].copy_from_slice(&[place, 0]);
        let mut body = file[..file.len() - DIGEST].to_vec();
        let chains = body.len() - 3 * CHAIN;
        let mut all: Vec<[u8; CHAIN]> = body[chains..].as_chunks().0.to_vec();
        all.push(chain);
        all.sort_by_key(|c| [0, 4, 8, 12].map(|n| word(&c[n..n + 4])));
        body.truncate(chains);
        body.extend(all.iter().flatten());
        body[102] += 1;
        RuleSet::load(&sealed(body), NOW).err()
    };
    for window in [b"quokkel", b"tazzigo"] {
        assert_eq!(more(window, false, 0), None);
        assert_eq!(more(window, false, IN_RUN), Some(Unusable::Invalid));
        assert_eq!(more(window, true, 0), Some(Unusable::Invalid));
    }
}

/// Whether a text is marked cannot be seen in the file without the text.
#[test]
fn the_mark_of_a_text_is_hidden() {
    let marks = |apart: bool| {
        let mut draft = Draft::new([3; 32], 1, NOW);
        for n in 0..400 {
            let text = format!("quokkel{n}x");
            draft.whole(&text, Then::Refuse, apart).unwrap();
        }
        let file = draft.finish().unwrap();
        let rules = RuleSet::load(&file, NOW).unwrap();
        for n in 0..400 {
            let found = rules.whole(format!("quokkel{n}x").as_bytes()).unwrap();
            assert_eq!(found.apart, apart);
        }
        let after = &file[file.len() - DIGEST - 400..][..400];
        assert!(after.iter().all(|a| a & !APART == 0));
        after.iter().filter(|a| **a == APART).count()
    };
    assert!((150..250).contains(&marks(true)) && (150..250).contains(&marks(false)));
}

/// Nothing else in the file is wrong with it: there are no windows, and none has a length.
#[test]
fn a_chain_of_nothing_is_no_rule() {
    let mut draft = Draft::new([3; 32], 1, NOW);
    draft.whole("quokkel", Then::Refuse, false).unwrap();
    let mut body = draft.finish().unwrap();
    body.truncate(body.len() - DIGEST);
    assert!(RuleSet::load(&sealed(body.clone()), NOW).is_ok());
    body[HEAD - 6] = 1;
    body.extend([0xff; 16]);
    body.extend([0, 0]);
    assert_eq!(refusal(&sealed(body)), Unusable::Invalid);
}

#[test]
fn pairs_are_of_two_classes_and_there_once() {
    let mut draft = Draft::new([3; 32], 1, NOW);
    draft.whole("quokkel", Then::Class(62), false).unwrap();
    draft.whole("tazzig", Then::Class(MAX_CLASS), true).unwrap();
    draft.pair(MAX_CLASS, 62).unwrap();
    let mut body = draft.finish().unwrap();
    body.truncate(body.len() - DIGEST);
    let rules = RuleSet::load(&sealed(body.clone()), NOW).expect("the highest class is one");
    assert_eq!(rules.partners(MAX_CLASS), 1 << 62);
    // Two texts, then what follows from each, then the pair
    let end = body.len();
    let mut twice = body.clone();
    twice[HEAD - 2] = 2;
    twice.extend([62, 63]);
    assert_eq!(refusal(&sealed(twice)), Unusable::Invalid);
    body[end - 4..].copy_from_slice(&[62, 62, 62, 62]);
    assert_eq!(refusal(&sealed(body)), Unusable::Invalid);
}

#[test]
fn what_cannot_be_a_rule_is_refused_when_it_is_drafted() {
    let mut d = Draft::new(KEY, 1, NOW);
    let mut whole = |text: &str| d.whole(text, Then::Refuse, false);
    assert_eq!(whole(" .-"), Err(BadRule::NoText));
    for sign in [
        "a$",
        "zorb!",
        "$orb",
        "zo|rb",
        "zorb&#36;",
        "zorb ●",
        "qu€n",
    ] {
        assert_eq!(whole(sign), Err(BadRule::Signs), "{sign}");
    }
    assert_eq!(whole("Zörb_20 (blick)"), Ok(()));
    assert_eq!(whole(&"z".repeat(MAX_TEXT)), Ok(()));
    assert_eq!(whole(&"z".repeat(MAX_TEXT + 1)), Err(BadRule::LongText));
    assert_eq!(whole("a b c d e f g h"), Ok(()));
    assert_eq!(whole("a b c d e f g h i"), Err(BadRule::LongSequence));
    let any = Ends::default();
    let mut chain = |windows: &[&str]| d.chain(windows, any, Then::Refuse);
    assert_eq!(chain(&["zor"]), Ok(()));
    assert_eq!(chain(&["zo"]), Err(BadRule::WindowLength));
    assert_eq!(chain(&["жл"]), Err(BadRule::WindowLength));
    assert_eq!(chain(&["zorb", ""]), Err(BadRule::WindowLength));
    assert_eq!(chain(&[&"q".repeat(MAX_WINDOW)]), Ok(()));
    assert_eq!(
        chain(&[&"q".repeat(MAX_WINDOW + 1)]),
        Err(BadRule::WindowLength)
    );
    assert_eq!(chain(&["zorb blick"]), Err(BadRule::WindowOfWords));
    assert_eq!(chain(&["zorb", "blick$"]), Err(BadRule::Signs));
    assert_eq!(chain(&["夭夭夭"]), Err(BadRule::WindowOfWords));
    assert_eq!(chain(&[]), Err(BadRule::ChainLength));
    assert_eq!(chain(&["zorb"; 4]), Ok(()));
    assert_eq!(chain(&["zorb"; 5]), Err(BadRule::ChainLength));
    assert_eq!(d.run("zo", Then::Refuse), Err(BadRule::WindowLength));
    assert_eq!(d.run("zo rb", Then::Refuse), Ok(()));
    assert_eq!(d.run("zo$rb", Then::Refuse), Err(BadRule::Signs));
    for class in [0, MAX_CLASS + 1, 255] {
        assert_eq!(
            d.whole("blick", Then::Class(class), false),
            Err(BadRule::Class)
        );
        assert_eq!(
            d.chain(&["blick"], any, Then::Class(class)),
            Err(BadRule::Class)
        );
        assert_eq!(d.run("blick", Then::Class(class)), Err(BadRule::Class));
        assert_eq!(d.pair(class, 1), Err(BadRule::Class));
        assert_eq!(d.pair(1, class), Err(BadRule::Class));
    }
    assert_eq!(d.pair(5, 5), Err(BadRule::Class));
}

#[test]
fn a_draft_does_not_hold_two_meanings_of_one_text() {
    let mut d = Draft::new(KEY, 1, NOW);
    assert_eq!(d.whole("Zorb", Then::Refuse, false), Ok(()));
    assert_eq!(d.whole("ZORB", Then::Refuse, false), Ok(()));
    assert_eq!(
        d.whole("zorb", Then::Refuse, true),
        Err(BadRule::Contradiction)
    );
    assert_eq!(
        d.whole("zorb", Then::Class(1), false),
        Err(BadRule::Contradiction)
    );
    assert_eq!(d.run("zorb", Then::Refuse), Ok(()));
    assert_eq!(d.run("zorb", Then::Class(1)), Err(BadRule::Contradiction));
    let start = Ends {
        start: true,
        end: false,
    };
    assert_eq!(d.chain(&["zorb"], start, Then::Refuse), Ok(()));
    assert_eq!(d.chain(&["zorb"], Ends::default(), Then::Refuse), Ok(()));
    assert_eq!(
        d.chain(&["zorb"], start, Then::Class(1)),
        Err(BadRule::Contradiction)
    );
    assert!(RuleSet::load(&d.finish().unwrap(), NOW).is_ok());
}

#[test]
fn a_class_and_its_pair_need_each_other() {
    let mut d = Draft::new(KEY, 1, NOW);
    d.whole("zorb", Then::Class(1), false).unwrap();
    assert_eq!(d.finish().err(), Some(BadRule::Unpaired));
    d.pair(1, 2).unwrap();
    assert_eq!(d.finish().err(), Some(BadRule::Unpaired));
    d.run("blick", Then::Class(2)).unwrap();
    assert!(d.finish().is_ok());
}

/// Any bytes: no panic, and nothing is read that was not written so.
#[test]
fn bytes_at_random_are_no_rule_set() {
    let file = draft().finish().unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 9) as usize
    };
    let mut read = 0;
    for _ in 0..60_000 {
        let mut bad = file[..file.len() - DIGEST].to_vec();
        for _ in 0..1 + random() % 4 {
            let at = 10 + random() % (bad.len() - 10);
            bad[at] = random() as u8;
        }
        if random().is_multiple_of(4) {
            bad.truncate(random() % bad.len());
        }
        read += usize::from(RuleSet::load(&sealed(bad), NOW).is_ok());
    }
    // Another key, version or hash is a set as well
    assert!((1..40_000).contains(&read), "{read}");
}

#[test]
fn nothing_prints_a_rule() {
    let d = draft();
    assert_eq!(format!("{d:?}"), "a draft of 7 rules");
    let r = RuleSet::load(&d.finish().unwrap(), NOW).unwrap();
    assert_eq!(format!("{r:?}"), "rule set 41");
    assert!(r.memory() > 200);
    let all = [
        BadRule::NoText,
        BadRule::LongText,
        BadRule::LongSequence,
        BadRule::WindowLength,
        BadRule::WindowOfWords,
        BadRule::ChainLength,
        BadRule::Class,
        BadRule::Contradiction,
        BadRule::Unpaired,
        BadRule::TooMany,
        BadRule::TooManyLengths,
        BadRule::Empty,
    ];
    let said: BTreeSet<_> = all.iter().map(BadRule::to_string).collect();
    assert_eq!(said.len(), all.len());
    let all = [
        Unusable::TooLarge,
        Unusable::NotRules,
        Unusable::Format,
        Unusable::Damaged,
        Unusable::Normaliser,
        Unusable::TooNew,
        Unusable::Empty,
        Unusable::Invalid,
    ];
    let said: BTreeSet<_> = all.iter().map(Unusable::to_string).collect();
    assert_eq!(said.len(), all.len());
}
