//! The rules as SPEC 4.2 words them, without hashes, short cuts or a budget: every candidate of the whole path is
//! written out and compared. The engine must say the same.

use super::*;

/// Plain text, as a rule holds it.
#[derive(Debug, Clone)]
enum Rule {
    Whole { text: String, apart: bool },
    Chain { windows: Vec<String>, ends: Ends },
    Run(String),
}

type Rules = Vec<(Rule, Then)>;

impl Rule {
    fn is_in(&self, form: &Form) -> bool {
        let tokens: Vec<&str> = form.tokens().collect();
        match self {
            Rule::Run(window) => tokens.concat().contains(window),
            Rule::Chain { windows, ends } => tokens.iter().any(|t| lie(windows, *ends, t, true)),
            Rule::Whole { text, apart } => (0..tokens.len()).any(|from| {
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
fn kept(rules: &Rules, texts: &[String]) -> bool {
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
            "a", "b", "a", "b", "o", "l", "i", " ", " ", ".", "ab", "bao", "0", "1", "!", "@", "I",
            "L", "夭", "о", "8", "%61", "\u{301}", "$", "●", "ж",
        ];
        (0..1 + self.next(longest))
            .map(|_| {
                // The plain ones more often, or hardly a rule is met
                let of = [5, PIECES.len()][self.next(2)];
                PIECES[self.next(of)]
            })
            .collect()
    }

    fn rules(&mut self) -> (Rules, Engine) {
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
                    (Rule::Whole { text, apart }, d.whole(&raw, then, apart))
                }
                2 => {
                    let raw: Vec<String> = (0..1 + self.next(3)).map(|_| self.text(4)).collect();
                    let windows = raw.iter().map(|w| plain(w).0).collect();
                    let raw: Vec<&str> = raw.iter().map(String::as_str).collect();
                    (Rule::Chain { windows, ends }, d.chain(&raw, ends, then))
                }
                _ => {
                    let raw = self.text(5);
                    (Rule::Run(plain(&raw).1), d.run(&raw, then))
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
            all.push((Rule::Whole { text, apart }, Then::Class(class)));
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
    let whole = |text: &str, apart| Rule::Whole {
        text: text.to_owned(),
        apart,
    };
    let chain = |windows: &[&str], ends| Rule::Chain {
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
        (Rule::Run("zorb".to_owned()), "xz.or.bx", true),
    ] {
        let rules = vec![(rule, Then::Refuse)];
        assert_eq!(!kept(&rules, &[raw.to_owned()]), found, "{rules:?} {raw}");
    }
}
