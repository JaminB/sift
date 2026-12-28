use super::*;
use crate::{
    code::Beside,
    identity::{Identity, contradict},
    record::{Attributes, File, Hashes, V2Hash},
    risk::Band,
    testkit,
};
use sift_wire::id::InfoHash;
use std::{collections::BTreeSet, convert::Infallible};

const PIECE: u64 = 1 << 18;
const FILMS: [&str; 8] = [
    "Glass.Road.2011.1080p.BluRay.x264-QUILL",
    "Lantern Harbor S01E02 720p WEB-DL",
    "Mara Vell - Salt Road (2011) [FLAC]",
    "Weaving for All (2011) (epub)",
    "Velvet.Orbit.1999.720p.HDTV",
    "Marble.Thistle.2004.1080p.WEBRip",
    "Night.Harbor.2018.2160p.BluRay.x265",
    "Copper.Field.1987.1080p.BluRay",
];

/// The store, without one.
#[derive(Default, Clone)]
struct Rows(BTreeSet<(Row, u64)>);

impl Rows {
    fn of<'r>(all: impl IntoIterator<Item = &'r Record>) -> Self {
        let mut out = Self::default();
        for (n, r) in (0..).zip(all) {
            out.0.extend(rows(r).into_iter().map(|row| (row, n)));
        }
        out
    }

    fn class(&self, group: &Group, class: u8) -> impl Iterator<Item = &Row> {
        let rows = self.0.iter().map(|(row, _)| row);
        rows.filter(move |row| group_of(row) == *group && row[17] == class)
    }
}

impl Crowd for Rows {
    type Error = Infallible;

    fn titles(&self, group: &Group, class: u8, most: usize) -> Result<usize, Infallible> {
        let all: BTreeSet<_> = self.class(group, class).map(|row| &row[18..]).collect();
        Ok(all.len().min(most))
    }

    fn count(&self, group: &Group, class: u8, most: usize) -> Result<usize, Infallible> {
        Ok(self.class(group, class).count().min(most))
    }
}

/// A file with its name, its length in pieces, and the letter of its v1 and v2 identity, 0 for none.
type Claim<'a> = (&'a str, u64, u8, u8);

/// Files without a letter are something else. All lengths are whole pieces, so a hybrid shows its v1 half.
fn torrent(name: &str, files: &[Claim]) -> Record {
    let made = files.iter().map(|(path, pieces, ..)| File {
        path: (*path).to_owned(),
        length: pieces * PIECE,
        attributes: Attributes::default(),
        oddities: Default::default(),
        beside: Beside::Same,
    });
    let mut r = testkit::torrent(name, made.collect());
    r.piece_length = PIECE;
    for (n, (.., v1, v2)) in (0..).zip(files) {
        let v1 = (*v1 > 0).then_some(Print::V1([*v1; 16]));
        let v2 = (*v2 > 0).then_some(Print::V2([*v2; 16]));
        let ids = v1.into_iter().chain(v2);
        r.identities.extend(ids.map(|id| Identity { file: n, id }));
    }
    let has = |kind| r.identities.iter().any(|i| i.id.kind() == kind);
    r.hashes = match (has(1), has(2)) {
        (true, true) => Hashes::Hybrid(InfoHash([1; 20]), V2Hash([1; 32])),
        (false, true) => Hashes::V2(V2Hash([1; 32])),
        _ => Hashes::V1(InfoHash([1; 20])),
    };
    r
}

/// A torrent that is this program and nothing else.
fn program(name: &str, v1: u8) -> Record {
    torrent(name, &[("a.exe", 40, v1, 0)])
}

fn film(name: &str) -> Record {
    torrent(name, &[("a.mkv", 4_000, 0, 0)])
}

/// The signals that others bring.
fn marks(r: &Record, rows: &Rows) -> Vec<Sign> {
    let Ok(risk) = risk(r, rows);
    let of_crowd = [Sign::Campaign, Sign::Elsewhere, Sign::OddOneOut];
    let signs = risk.signals().iter().map(|s| s.sign);
    signs.filter(|s| of_crowd.contains(s)).collect()
}

fn band(r: &Record, rows: &Rows) -> Band {
    let Ok(risk) = risk(r, rows);
    risk.band()
}

#[test]
fn five_titles_of_media_make_a_campaign() {
    let mut all: Vec<_> = FILMS[..4].iter().map(|f| program(f, 7)).collect();
    // The same film again, whatever its size and quality, is no other title
    all.push(program("Glass Road 2011 720p WEBRip", 7));
    // Nor does the name of a program count
    all.push(program("Quill 2.1", 7));
    let rows = Rows::of(&all);
    assert!(all.iter().all(|r| marks(r, &rows).is_empty()));
    all.push(program(FILMS[4], 7));
    let rows = Rows::of(&all);
    let found: Vec<_> = all.iter().map(|r| marks(r, &rows)).collect();
    // All that are called like media, also those that were there first
    for n in [0, 1, 2, 3, 4, 6] {
        assert_eq!(found[n], [Sign::Campaign], "{n}");
        assert_eq!(band(&all[n], &rows), Band::Suspicious);
    }
    assert_eq!(found[5], [Sign::Elsewhere]);
    // And each later one
    let later = program(FILMS[6], 7);
    assert_eq!(marks(&later, &rows), [Sign::Campaign]);
    // Another program has no part in it
    assert_eq!(marks(&program(FILMS[7], 8), &rows), []);
}

/// The first attack: republishing a genuine program under film titles has to leave the original alone.
#[test]
fn a_program_that_others_put_under_five_films_is_not_suspicious() {
    let original = program("Quill 2.1 (x64)", 7);
    let copies: Vec<_> = FILMS[..5].iter().map(|f| program(f, 7)).collect();
    let rows = Rows::of(copies.iter().chain([&original]));
    assert!(copies.iter().all(|r| band(r, &rows) == Band::Suspicious));
    assert_eq!(marks(&original, &rows), [Sign::Elsewhere]);
    assert_eq!(band(&original, &rows), Band::Unusual);
    // However near to suspicious it is by itself: here 25 for a film about it that is its largest file, and 10 more
    let mut near = torrent(
        "Quill 2.1",
        &[
            ("Tutorial 2023 1080p.mkv", 50, 0, 0),
            ("a.exe", 49, 7, 0),
            ("b.dll", 48, 0, 0),
        ],
    );
    near.files[2].oddities.backwards = true;
    let own = risk::risk(&near).score();
    assert_eq!(own, 35);
    assert_eq!(marks(&near, &rows), [Sign::Elsewhere]);
    assert_eq!(band(&near, &rows), Band::Unusual);
}

/// One point more must never be the one that is missing.
#[test]
fn a_plain_signal_never_makes_a_torrent_suspicious() {
    for own in 0..=99 {
        let points = u8::from(own + 1 != risk::SUSPICIOUS);
        let before = own >= risk::SUSPICIOUS;
        assert_eq!(own + points >= risk::SUSPICIOUS, before, "{own}");
    }
}

/// The second attack: packing a bad program into many other torrents must not shield those that are nothing else.
#[test]
fn packing_a_program_into_many_torrents_shields_nothing() {
    let copies: Vec<_> = FILMS[..5].iter().map(|f| program(f, 7)).collect();
    let packed = |n: usize| {
        let name = format!("Quill Tools {n}");
        torrent(&name, &[("data.bin", 900, 0, 0), ("a.exe", 40, 7, 0)])
    };
    let beside = torrent(FILMS[6], &[("a.mkv", 4_000, 0, 0), ("a.exe", 40, 7, 0)]);
    let with = |n| {
        let packed: Vec<_> = (0..n).map(packed).collect();
        Rows::of(copies.iter().chain([&beside]).chain(&packed))
    };
    // With `beside` these are 20, and then 21, that have it beside something else
    let (few, many) = (with(COMMON - 1), with(COMMON));
    assert_eq!(marks(&beside, &few), [Sign::Campaign]);
    assert_eq!(marks(&beside, &many), [Sign::Elsewhere]);
    assert_eq!(band(&beside, &many), Band::Unusual);
    for rows in [&few, &many, &with(300)] {
        assert!(copies.iter().all(|r| marks(r, rows) == [Sign::Campaign]));
        assert_eq!(marks(&packed(0), rows), [Sign::Elsewhere]);
    }
}

/// What SPEC 15 says must not be marked.
#[test]
fn what_must_not_be_marked() {
    let quiet = |all: &[Record]| {
        let rows = Rows::of(all);
        for r in all {
            assert_eq!(marks(r, &rows), [], "{:?}", r.derived.guesses.title);
        }
    };
    // A runtime that comes with 50 programs, and with a film or two
    let mut with_runtime: Vec<_> = (0..50)
        .map(|n| {
            let name = format!("Quill {n}");
            torrent(&name, &[("a.exe", 90, 100 + n, 0), ("run.exe", 9, 7, 0)])
        })
        .collect();
    with_runtime.push(torrent(
        FILMS[0],
        &[("a.mkv", 900, 0, 0), ("run.exe", 9, 7, 0)],
    ));
    quiet(&with_runtime);
    // One film under five titles, and a program library
    for name in ["a.mkv", "a.dll", "a.url", "a.py"] {
        let of = |f: &&str| torrent(f, &[(name, 900, 7, 0)]);
        quiet(&FILMS.iter().map(of).collect::<Vec<_>>());
    }
    // A program and no more
    quiet(&[program("Quill 2.1", 7)]);
    // One program under many titles of programs. The cost that SPEC 5.3 names
    let named = |n| program(&format!("Tool {}", ["a", "b", "c", "d", "e", "f"][n]), 7);
    quiet(&(0..6).map(named).collect::<Vec<_>>());
    // A program whose title five films copy
    let mut films: Vec<_> = (0..5)
        .map(|_| film("Quill Studio 2023 1080p BluRay"))
        .collect();
    films.push(program("Quill Studio 2023", 7));
    quiet(&films);
    // Four copies, one of them odd
    let odd = || torrent(FILMS[0], &[("a.mkv", 900, 0, 0), ("a.exe", 9, 9, 0)]);
    quiet(&[film(FILMS[0]), film(FILMS[0]), film(FILMS[0]), odd()]);
    // A smaller copy among larger ones, in another format
    let small = torrent("Glass Road 2011 480p DVDRip", &[("a.avi", 9, 0, 0)]);
    quiet(&[
        film(FILMS[0]),
        film(FILMS[0]),
        film(FILMS[0]),
        film(FILMS[0]),
        film(FILMS[0]),
        small,
    ]);
}

/// A mark goes by the file and nothing else.
#[test]
fn nothing_is_marked_for_its_company() {
    let mut all: Vec<_> = FILMS[..5]
        .iter()
        .map(|f| {
            torrent(
                f,
                &[
                    ("a.exe", 40, 7, 0),
                    ("tool.exe", 9, 8, 0),
                    ("a.mkv", 9, 9, 0),
                ],
            )
        })
        .collect();
    let others = [
        // The harmless program, the film and the title of a marked one
        torrent(FILMS[6], &[("b.mkv", 900, 0, 0), ("tool.exe", 9, 8, 0)]),
        torrent(FILMS[7], &[("a.mkv", 900, 9, 0)]),
        film(FILMS[0]),
        // Its name and its size
        program("Marble Thistle 2004 1080p", 10),
        // And its bytes, but it does not say so
        program("Marble Orbit 2004 1080p", 0),
    ];
    all.extend(others.clone());
    let rows = Rows::of(&all);
    assert!(all[..5].iter().all(|r| marks(r, &rows) == [Sign::Campaign]));
    for r in &others {
        assert_eq!(marks(r, &rows), []);
    }
}

/// Whoever wants an honest torrent marked makes torrents of the files that it shares with many others.
#[test]
fn files_that_honest_torrents_share_cannot_be_turned_against_them() {
    let disc = |name: &str| {
        torrent(
            name,
            &[
                ("BDMV/index.bdmv", 1, 0, 0),
                ("BDMV/STREAM/00001.m2ts", 9_000, 0, 0),
                ("BDMV/JAR/00000.jar", 1, 7, 0),
                ("autorun.inf", 1, 8, 0),
                ("site/menu.js", 1, 9, 0),
                ("site.url", 1, 10, 0),
                ("list.xlsm", 1, 11, 0),
            ],
        )
    };
    let honest = [disc(FILMS[6]), disc(FILMS[7])];
    let mut all = honest.to_vec();
    for (n, name) in (7..).zip(["x.jar", "autorun.inf", "menu.js", "site.url", "list.xlsm"]) {
        all.extend(FILMS[..6].iter().map(|f| torrent(f, &[(name, 1, n, 0)])));
    }
    let rows = Rows::of(&all);
    for r in &honest {
        assert_eq!(marks(r, &rows), []);
    }
    // A film stays a film when others call its bytes a program
    let film = torrent(FILMS[7], &[("a.mkv", 900, 7, 0)]);
    let posing: Vec<_> = FILMS[..6].iter().map(|f| program(f, 7)).collect();
    assert_eq!(marks(&film, &Rows::of(&posing)), []);
    // The largest file is no part of a disc, whatever its path
    let hidden = torrent(
        FILMS[6],
        &[
            ("BDMV/index.bdmv", 1, 0, 0),
            ("BDMV/STREAM/00001.m2ts", 8, 0, 0),
            ("BDMV/JAR/00000.jar", 9, 7, 0),
        ],
    );
    assert_eq!(marks(&hidden, &Rows::of(&posing)), [Sign::Campaign]);
}

#[test]
fn the_main_file_is_the_largest_or_half_of_it() {
    let copies = |pieces: u64, other: u64| -> Vec<Record> {
        let of = |f: &&str| torrent(f, &[("b.mkv", other, 0, 0), ("a.exe", pieces, 7, 0)]);
        FILMS[..5].iter().map(of).collect()
    };
    let found = |all: Vec<Record>| marks(&all[0], &Rows::of(&all));
    assert_eq!(found(copies(50, 50)), [Sign::Campaign]);
    assert_eq!(found(copies(50, 51)), []);
    // The largest with less than half
    let of = |f: &&str| {
        torrent(
            f,
            &[
                ("a.exe", 40, 7, 0),
                ("b.mkv", 39, 0, 0),
                ("c.mkv", 39, 0, 0),
            ],
        )
    };
    assert_eq!(found(FILMS[..5].iter().map(of).collect()), [Sign::Campaign]);
    // One that has the program twice, once as its main file, is one torrent
    let of = |f: &&str| torrent(f, &[("a.exe", 1, 7, 0), ("b.exe", 40, 7, 0)]);
    let all: Vec<_> = FILMS[..5].iter().map(of).collect();
    let rows = Rows::of(&all);
    let Ok(risk) = risk(&all[0], &rows);
    let s = risk.signals().iter().find(|s| s.sign == Sign::Campaign);
    let s = s.unwrap();
    assert_eq!(
        (s.points, s.code, s.file, s.files),
        (60, Some(Code::Program), Some(1), 1)
    );
    assert_eq!(super::rows(&all[0]).len(), 2);
}

/// The attack of the review of #97: the root of a genuine program with the pieces of another one.
#[test]
fn no_mark_passes_between_hybrids_that_contradict_each_other() {
    let of = |name: &str, v1, v2| torrent(name, &[("a.exe", 40, v1, v2)]);
    let films = |v1: fn(u8) -> u8, v2: u8| -> Vec<Record> {
        let named = (1..).zip(&FILMS[..5]);
        named.map(|(n, f)| of(f, v1(n), v2)).collect()
    };
    // Five hybrids with the root 7, each with pieces of its own, and an honest one
    let gang = films(|n| 100 + n, 7);
    let honest = [of("Quill 2.1", 7, 7), of(FILMS[6], 7, 7)];
    let rows = Rows::of(gang.iter().chain(&honest));
    for (n, a) in gang.iter().chain(&honest).enumerate() {
        for b in gang.iter().chain(&honest).skip(n + 1) {
            let same_half = a.identities[0].id == b.identities[0].id;
            assert_eq!(contradict(a, b, &Print::V2([7; 16])), !same_half);
        }
        assert_eq!(marks(a, &rows), []);
    }
    // For a client that knows v2 they are one program, and so they are for a torrent that has only that half
    assert_eq!(marks(&of(FILMS[6], 0, 7), &rows), [Sign::Campaign]);
    assert_eq!(marks(&of("Quill 2.1", 0, 7), &rows), [Sign::Elsewhere]);
    // Those that agree in both halves find each other by v1, with torrents of v1 alone
    let same = films(|_| 7, 7);
    let rows = Rows::of(&same);
    assert_eq!(marks(&same[0], &rows), [Sign::Campaign]);
    assert_eq!(marks(&of(FILMS[6], 7, 0), &rows), [Sign::Campaign]);
    assert_eq!(marks(&of(FILMS[6], 8, 7), &rows), []);
    // A hybrid hears of torrents that are v2 alone, which nothing contradicts
    let rows = Rows::of(&films(|_| 0, 7));
    assert_eq!(marks(&of(FILMS[6], 8, 7), &rows), [Sign::Campaign]);
    assert_eq!(marks(&of(FILMS[6], 7, 8), &rows), []);
}

/// A hybrid that ends within a piece does not show whether padding is behind it, so nobody can say that it contradicts.
#[test]
fn a_hybrid_that_cannot_be_contradicted_counts_for_all() {
    let of = |name: &str, v1, v2| {
        let mut r = torrent(name, &[("a.exe", 40, v1, v2)]);
        r.files[0].length -= 1;
        r.derived = testkit::torrent(name, r.files.clone()).derived;
        r
    };
    let gang: Vec<_> = (1..).zip(&FILMS[..5]).map(|(n, f)| of(f, n, 7)).collect();
    let rows = Rows::of(&gang);
    assert!(gang.iter().all(|r| marks(r, &rows) == [Sign::Campaign]));
    let shown = torrent(FILMS[6], &[("a.exe", 40, 9, 7)]);
    assert_eq!(marks(&shown, &rows), [Sign::Campaign]);
}

/// A program that lies beside something in more than 20 torrents is common for a hybrid too, by either of its identities.
#[test]
fn what_many_hybrids_have_beside_something_is_common_for_them() {
    let of = |name: &str, v1, v2| torrent(name, &[("a.mkv", 90, 0, 0), ("a.exe", 9, v1, v2)]);
    let campaign = |v1, v2| -> Vec<Record> {
        let of = |f: &&str| torrent(f, &[("a.exe", 40, v1, v2)]);
        FILMS[..5].iter().map(of).collect()
    };
    let hybrid = of(FILMS[6], 7, 7);
    for posing in [campaign(0, 7), campaign(7, 0), campaign(7, 7)] {
        for (beside, want) in [(COMMON - 1, Sign::Campaign), (COMMON, Sign::Elsewhere)] {
            let same: Vec<_> = (0..beside).map(|_| of("Quill 2.1", 7, 7)).collect();
            let rows = Rows::of(posing.iter().chain(&same).chain([&hybrid]));
            assert_eq!(marks(&hybrid, &rows), [want], "{beside}");
            // Whatever is mostly this program stays marked
            assert_eq!(marks(&posing[0], &rows), [Sign::Campaign]);
        }
    }
    // Torrents of one half that have it beside something, also where only the other half has the campaign
    for (posing, one) in [((7, 0), (0, 7)), ((0, 7), (7, 0))] {
        for (beside, want) in [(COMMON, Sign::Campaign), (COMMON + 1, Sign::Elsewhere)] {
            let same: Vec<_> = (0..beside).map(|_| of("Quill 2.1", one.0, one.1)).collect();
            let posing = campaign(posing.0, posing.1);
            assert_eq!(
                marks(&hybrid, &Rows::of(posing.iter().chain(&same))),
                [want]
            );
        }
    }
    // Hybrids that contradict it have no say, however many
    let others: Vec<_> = (0..90).map(|_| of("Quill 2.1", 8, 7)).collect();
    let posing = campaign(0, 7);
    let rows = Rows::of(posing.iter().chain(&others).chain([&hybrid]));
    assert_eq!(marks(&hybrid, &rows), [Sign::Campaign]);
    // The two halves are not added up here either
    let halves = [of("Quill 2.1", 7, 0), of("Quill 2.1", 0, 7)];
    let few = halves.iter().cycle().take(2 * COMMON - 2);
    let rows = Rows::of(posing.iter().chain(few).chain([&hybrid]));
    assert_eq!(marks(&hybrid, &rows), [Sign::Campaign]);
    // And that many have it is no mark by itself
    let many: Vec<_> = (0..90).map(|_| of(FILMS[6], 7, 7)).collect();
    assert_eq!(marks(&many[0], &Rows::of(&many)), []);
}

/// The torrents of one half are not added to those of the other.
#[test]
fn a_hybrid_joins_nobody() {
    let of = |n: usize, v1, v2| torrent(FILMS[n], &[("a.exe", 40, v1, v2)]);
    let mut all = vec![
        of(0, 7, 0),
        of(1, 7, 0),
        of(2, 7, 0),
        of(3, 0, 7),
        of(4, 0, 7),
        of(5, 0, 7),
    ];
    // Four titles by the one, and four by the other
    all.push(of(6, 7, 7));
    let rows = Rows::of(&all);
    assert!(all.iter().all(|r| marks(r, &rows).is_empty()));
    // One more by v1 marks those, and it, and none of v2
    all.push(of(7, 7, 0));
    let rows = Rows::of(&all);
    let found: Vec<_> = all.iter().map(|r| marks(r, &rows).len()).collect();
    assert_eq!(found, [1, 1, 1, 0, 0, 0, 1, 1]);
}

#[test]
fn the_odd_one_out_of_a_title() {
    let name = FILMS[0];
    let held: [Record; 3] = [
        torrent(name, &[("a.mkv", 900, 0, 0), ("a.exe", 9, 0, 0)]),
        torrent(name, &[("a.mkv", 900, 0, 0), ("a.bat", 9, 0, 0)]),
        torrent(name, &[("a.rar", 900, 0, 0), ("password.txt", 1, 0, 0)]),
    ];
    let with = |odd: usize, films: usize| {
        let films: Vec<_> = (0..films).map(|_| film(name)).collect();
        Rows::of(held.iter().cycle().take(odd).chain(&films))
    };
    #[rustfmt::skip]
    let table = [
        // Too few to compare, and enough
        (1, 3, false), (1, 4, true), (1, 900, true),
        // Four fifths of the others, and one less
        (2, 4, true), (2, 3, false), (3, 8, true), (3, 7, false), (6, 20, true), (6, 19, false),
        (5, 0, false), (COMPARED, COMPARED, false),
    ];
    for (odd, films, want) in table {
        let rows = with(odd, films);
        for r in &held {
            let found = marks(r, &rows);
            assert_eq!(found == [Sign::OddOneOut], want, "{odd} {films}");
        }
        assert_eq!(marks(&film(name), &rows), []);
    }
    let rows = with(1, 4);
    let Ok(found) = risk(&held[0], &rows);
    assert_eq!((found.score(), found.band()), (65, Band::Suspicious));
    let s = found.signals()[0];
    assert_eq!(
        (s.sign, s.code, s.file),
        (Sign::OddOneOut, Some(Code::Program), Some(1))
    );
    // Code that belongs to a course opens in an editor. It is no reason
    let course = torrent(
        name,
        &[("a.mkv", 900, 0, 0), ("a.py", 9, 0, 0), ("a.docm", 1, 0, 0)],
    );
    assert_eq!(marks(&course, &rows), []);
    // Nor are links and documents with macros, also not as the largest file. So they hide no program of others either
    let link = torrent(name, &[("a.url", 9, 0, 0)]);
    let text = torrent(name, &[("a.docm", 9, 0, 0), ("a.nfo", 1, 0, 0)]);
    for r in [&link, &text] {
        assert_eq!(risk::risk(r).signals()[0].sign, Sign::InsteadOfMedia);
        assert_eq!(marks(r, &with(0, 9)), []);
        let rows = Rows::of([r, r, r, r, &held[0]]);
        assert_eq!(marks(&held[0], &rows), [Sign::OddOneOut]);
    }
    // But a program beside such a link counts
    let both = torrent(name, &[("a.url", 9, 0, 0), ("b.exe", 1, 0, 0)]);
    let Ok(found) = risk(&both, &Rows::of([&both, &link, &link, &link, &link]));
    let odd = found.signals().iter().find(|s| s.sign == Sign::OddOneOut);
    assert_eq!(odd.map(|s| (s.file, s.files)), Some((Some(1), 1)));
    // A film that is called "Password" has a text of that name
    let called = "Password.2011.1080p.BluRay.x264-QUILL";
    let packed = torrent(called, &[("a.rar", 900, 0, 0), ("password.nfo", 1, 0, 0)]);
    let films: Vec<_> = (0..9).map(|_| film(called)).collect();
    assert_eq!(marks(&packed, &Rows::of(films.iter().chain([&packed]))), []);
}

/// More than are looked at only ever takes a mark away.
#[test]
fn counting_less_marks_no_more() {
    for holding in 0..60 {
        for without in 0..60 {
            let cut = stand_out(holding.min(20), without.min(20));
            assert!(!cut || stand_out(holding, without), "{holding} {without}");
        }
    }
}

/// Names and files put together by chance. Whatever is marked for a program shares an identity with five torrents of other
/// titles that do not contradict it, and of torrents that are no hybrids nothing is missed.
#[test]
fn chance_finds_no_way_around() {
    let mut state = 11_u64;
    let mut below = |n: u64| {
        state = state
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        (state >> 33) % n
    };
    let (mut campaigns, mut hybrids, mut odd) = (0, 0, 0);
    for round in 0..400 {
        // Many titles with many programs, or few with some
        let (titles, programs) = [(8, 2), (2, 1)][round % 2];
        let all: Vec<_> = (0..8 + below(30))
            .map(|_| {
                let name = match below(8) {
                    0 => "Quill 2.1",
                    _ => FILMS[below(titles) as usize],
                };
                let kind = below(3);
                let files: Vec<_> = (0..1 + below(3))
                    .map(|_| {
                        let name = ["a.mkv", "a.exe"][usize::from(below(6) < 4 * programs - 3)];
                        let (v1, v2) = (1 + below(2) as u8, 1 + below(2) as u8);
                        let (v1, v2) = [(v1, 0), (0, v2), (v1, v2)][kind as usize];
                        (name, 1 + below(4), v1, v2)
                    })
                    .collect();
                let mut r = torrent(name, &files);
                if below(4) == 0 {
                    // Ends within a piece
                    r.files.last_mut().unwrap().length -= 1;
                }
                r
            })
            .collect();
        let rows = Rows::of(&all);
        for r in &all {
            let is_hybrid = matches!(r.hashes, Hashes::Hybrid(..));
            let of_media = title(r).is_some();
            let started = Started::of(r);
            let programs = r
                .identities
                .iter()
                .filter(|i| started.code(i.file).is_some());
            let main = |r: &Record, id: &Print| {
                let started = Started::of(r);
                r.identities.iter().any(|i| {
                    let half = r.files[i.file as usize].length * 2 >= r.derived.total;
                    i.id == *id
                        && started.code(i.file).is_some()
                        && (half || i.file == r.derived.largest)
                })
            };
            let campaign = programs.clone().any(|i| {
                let posing = all
                    .iter()
                    .filter(|o| main(o, &i.id) && !contradict(r, o, &i.id));
                posing.filter_map(title).collect::<BTreeSet<_>>().len() >= TITLES
            });
            let found = marks(r, &rows);
            let marked = found.contains(&Sign::Campaign);
            let shown = marked || found.contains(&Sign::Elsewhere);
            assert!(!marked || of_media);
            assert!(!shown || campaign);
            assert!(is_hybrid || shown == campaign);
            campaigns += u32::from(marked);
            hybrids += u32::from(marked && is_hybrid);
            let stands_out = title(r).filter(|_| holding(r, &risk::risk(r)).is_some());
            let stands_out = stands_out.is_some_and(|t| {
                let of_it: Vec<_> = all.iter().filter(|o| title(o) == Some(t)).collect();
                let hold = |o: &&&Record| holding(o, &risk::risk(o)).is_some();
                let with = of_it.iter().filter(hold).count();
                stand_out(with, of_it.len() - with)
            });
            assert_eq!(found.contains(&Sign::OddOneOut), stands_out);
            odd += u32::from(stands_out);
        }
    }
    assert!(
        campaigns > 500 && hybrids > 100 && odd > 10,
        "{campaigns} {hybrids} {odd}"
    );
}

/// What a write costs hangs on this: no torrent has more rows than so many, and none has more of another's name in it than
/// a digest.
#[test]
fn a_torrent_has_few_rows() {
    let names: Vec<_> = (0..100).map(|n| format!("{n}.exe")).collect();
    let files: Vec<_> = (0..64)
        .map(|n| (&*names[n], 1, n as u8 + 1, n as u8 + 1))
        .collect();
    let mut r = torrent(FILMS[0], &files);
    assert_eq!(rows(&r).len(), 2 * 64 + 1);
    // Files that end within a piece, as in a hybrid that says less
    r.files.iter_mut().for_each(|f| f.length -= 1);
    r.piece_length = 1 << 40;
    let rows = rows(&r);
    assert_eq!(rows.len(), 2 * 64 + 1 + 1);
    assert!(rows.is_sorted_by(|a, b| a < b));
    assert_eq!(super::rows(&film("Quill")), Vec::<Row>::new());
}

/// Who listens to a group is among the rows that are gone through when its verdict changes.
#[test]
fn whoever_listens_to_a_group_is_told() {
    let all = [
        torrent(FILMS[0], &[("a.exe", 40, 7, 7)]),
        torrent(FILMS[0], &[("a.exe", 40, 0, 7)]),
        torrent(FILMS[0], &[("a.exe", 40, 7, 0), ("b.mkv", 90, 0, 0)]),
        program("Quill", 7),
    ];
    for r in &all {
        for (stand, _) in stands(r) {
            let (group, last) = touched(&stand.heard);
            let told = |row: &Row| group_of(row) == group && row[17] <= last;
            assert!(rows(r).iter().any(told));
        }
    }
    let odd = torrent(FILMS[0], &[("a.mkv", 90, 0, 0), ("a.exe", 1, 0, 0)]);
    let row = *rows(&odd).last().unwrap();
    assert_eq!(touched(&group_of(&row)), (group_of(&row), HOLDS));
    assert!(counts(&row) && row[17] == HOLDS);
    let kinds = [("Quill", false), (FILMS[0], true)];
    for (name, want) in kinds {
        assert_eq!(counts(&rows(&program(name, 7))[0]), want);
    }
}

/// The sentences say the numbers in words of their own.
#[test]
fn the_words_have_the_numbers_of_the_rules() {
    let says = |sign| {
        let s = Signal {
            sign,
            points: 1,
            code: Some(Code::Program),
            file: Some(0),
            files: 1,
        };
        s.says()
    };
    assert_eq!((TITLES, COMMON, COPIES), (5, 20, 5));
    for sign in [Sign::Campaign, Sign::Elsewhere] {
        assert!(says(sign).contains(&format!("t least {TITLES} torrents")));
        assert!(says(sign).contains("claim"));
    }
    assert!(says(Sign::OddOneOut).contains(&format!("at least {} in all", COPIES - 1)));
    assert!(says(Sign::OddOneOut).contains("four fifths"));
}

/// The store has these rows of each torrent. When this fails, stores that are there have others: raise `SCHEMA` in
/// `sift_store::records` and take the new numbers.
#[test]
fn rows_have_one_form() {
    let digest = |r: &Record| {
        use sha2::{Digest, Sha256};
        let all = Sha256::digest(rows(r).concat());
        (
            rows(r).len(),
            u32::from_be_bytes(*all.first_chunk().unwrap()),
        )
    };
    let all = [
        torrent(FILMS[0], &[("a.exe", 40, 7, 7), ("b.mkv", 9, 0, 0)]),
        torrent(FILMS[1], &[("a.lnk", 1, 0, 7), ("b.mkv", 9, 0, 0)]),
        torrent(FILMS[2], &[("b.flac", 9, 7, 0)]),
        program("Quill 2.1", 7),
    ];
    assert_eq!(
        all.each_ref().map(digest),
        [
            (3, 3_011_636_955),
            (3, 2_878_887_581),
            (1, 3_561_168_366),
            (1, 3_751_406_221)
        ]
    );
}
