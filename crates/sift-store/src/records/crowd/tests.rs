use super::*;
use crate::records::{CHANGED, LISTS, Left, open};
use crate::records::{
    Id, META, Snapshot, Store, begin,
    renew::renew,
    tests::{NOW, ONCE, Ram, Rng, all, empty, file, open_at, spoil},
};
use redb::ReadableTableMetadata;
use sift_core::{
    crowd::{COMMON, COMPARED},
    identity::{Identity, Print},
    record::{Hashes, Record, V2Hash},
    risk::{Band, Risk, Sign},
    testkit,
};
use sift_wire::id::InfoHash;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

const PIECE: u64 = 16_384;

/// The name of a release, another title for each `n`.
pub(crate) fn film(n: usize) -> String {
    let word = ["Glass", "Marble", "Velvet", "Copper"][n % 4];
    let letters: String = n.to_string().bytes().map(|b| char::from(b + 49)).collect();
    format!("{word} {letters} 2011 1080p BluRay")
}

/// A torrent with its hash made of `n`. `program` is the v1 identity of its `a.exe`, which is its main file unless there
/// is a `film` of so many pieces beside it.
pub(crate) fn made(n: u32, name: &str, program: Option<u8>, film: u64) -> Record {
    let mut files = Vec::new();
    if program.is_some() {
        files.push(file("a.exe".into(), 4 * PIECE));
    }
    if film > 0 || files.is_empty() {
        files.push(file("a.mkv".into(), film.max(1) * PIECE));
    }
    let mut r = testkit::torrent(name, files);
    let mut hash = [0; 32];
    hash[..4].copy_from_slice(&n.to_le_bytes());
    hash[31] = 1;
    r.hashes = Hashes::V1(InfoHash(*hash.first_chunk().unwrap()));
    r.piece_length = PIECE;
    r.piece_count = r.derived.total / PIECE;
    r.dict_size = 100_000;
    if let Some(program) = program {
        r.identities = vec![Identity {
            file: 0,
            id: Print::V1([program; 16]),
        }];
    }
    r
}

/// The same as a hybrid or as v2 alone.
fn halves(mut r: Record, v1: Option<u8>, v2: u8) -> Record {
    let hash = r.hashes.key().0;
    let mut long = [7; 32];
    long[..20].copy_from_slice(&hash);
    r.hashes = match v1 {
        Some(_) => Hashes::Hybrid(InfoHash(hash), V2Hash([hash[0].wrapping_add(100); 32])),
        None => Hashes::V2(V2Hash(long)),
    };
    let ids = v1.map(|v1| Print::V1([v1; 16]));
    let ids = ids.into_iter().chain([Print::V2([v2; 16])]);
    r.identities = ids.map(|id| Identity { file: 0, id }).collect();
    r
}

fn add(store: &mut Store, r: &Record) {
    store.add(r, ONCE, NOW).unwrap();
}

fn look(store: &Store) -> Snapshot {
    store.shelf().snapshot().unwrap()
}

fn signs(s: &Snapshot, id: u64) -> Vec<Sign> {
    let risk = s.risk(Id(id)).unwrap().unwrap();
    risk.signals().iter().map(|s| s.sign).collect()
}

fn marked(s: &Snapshot, id: u64) -> bool {
    signs(s, id).contains(&Sign::Campaign)
}

/// An index, imitated: a copy of the signals of each torrent, taken anew when the store says that they may be others.
#[derive(Default)]
struct Index {
    has: BTreeMap<u64, Risk>,
    mark: Option<crate::records::Mark>,
}

impl Index {
    /// How many it took anew that it had already.
    fn follow(&mut self, store: &Store) -> usize {
        let s = look(store);
        let now = s.mark().unwrap();
        let mut again = 0;
        match self
            .mark
            .map(|mark| s.changed(&mark, None, usize::MAX).unwrap())
        {
            Some(Some(ids)) => {
                for id in ids {
                    again += 1;
                    match s.risk(id).unwrap() {
                        Some(risk) => self.has.insert(id.0, risk),
                        None => self.has.remove(&id.0),
                    };
                }
            }
            Some(None) => *self = Self::default(),
            None => {}
        }
        let from = self.mark.map_or(Id(0), |m| m.next());
        for id in s.ids(from, usize::MAX).unwrap() {
            self.has.insert(id.0, s.risk(id).unwrap().unwrap());
        }
        self.mark = Some(now);
        again
    }

    /// Until the store has nothing more to tell.
    fn catch_up(&mut self, store: &mut Store) {
        let mut rounds = 0;
        while store.waits() {
            store.commit().unwrap();
            self.follow(store);
            rounds += 1;
            assert!(rounds < 10_000);
        }
        self.follow(store);
    }
}

/// The signals of every torrent, from rows that are not the store's but made here of its torrents.
pub(crate) fn truth(store: &Store) -> BTreeMap<u64, Risk> {
    struct Plain(BTreeSet<Key>);
    impl Plain {
        fn class(&self, group: &Group, class: u8) -> impl Iterator<Item = &Key> {
            let rows = self.0.range(first(group, class, 0)..);
            let prefix = first(group, class, 0);
            rows.take_while(move |key| key[..18] == prefix[..18])
        }
    }
    impl Crowd for Plain {
        type Error = Fault;
        fn titles(&self, group: &Group, class: u8, most: usize) -> Result<usize, Fault> {
            let titles: BTreeSet<_> = self.class(group, class).map(|key| &key[18..26]).collect();
            Ok(titles.len().min(most))
        }
        fn count(&self, group: &Group, class: u8, most: usize) -> Result<usize, Fault> {
            Ok(self.class(group, class).count().min(most))
        }
    }
    let there = all(&store.shelf()).unwrap().there;
    let rows = there.iter().flat_map(|(id, (r, _))| {
        let rows = crowd::rows(r).into_iter();
        rows.map(|row| with_id::<26, 34>(&row, *id))
    });
    let rows = Plain(rows.collect());
    let risk = |r: &Record| crowd::risk(r, &rows).unwrap();
    there.iter().map(|(id, (r, _))| (*id, risk(r))).collect()
}

/// Copies that are in the store already get the mark with the fifth title, and an index hears of it.
#[test]
fn stored_copies_are_marked_with_the_fifth_title() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    for n in 0..4 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    add(&mut store, &made(10, "Quill 2.1", Some(7), 0));
    add(&mut store, &made(11, &film(90), Some(7), 900));
    store.commit().unwrap();
    index.follow(&store);
    let s = look(&store);
    assert!((0..6).all(|id| !marked(&s, id)));
    add(&mut store, &made(4, &film(4), Some(7), 0));
    store.commit().unwrap();
    let s = look(&store);
    assert_eq!(
        (0..7).map(|id| marked(&s, id)).collect::<Vec<_>>(),
        [true, true, true, true, false, true, true]
    );
    assert_eq!(signs(&s, 4), [Sign::Elsewhere]);
    assert_eq!(s.risk(Id(4)).unwrap().unwrap().band(), Band::Unusual);
    // The new one it finds by its id
    assert_eq!(index.follow(&store), 6);
    assert_eq!(index.has, truth(&store));
    // One more changes nothing for the others
    add(&mut store, &made(5, &film(5), Some(7), 0));
    store.commit().unwrap();
    assert_eq!(index.follow(&store), 0);
    assert!(marked(&look(&store), 7));
    // Seen again, or met again, it is the same torrent
    store
        .sight(made(0, "", None, 0).hashes.key(), ONCE, NOW)
        .unwrap();
    add(&mut store, &made(1, &film(1), Some(7), 0));
    store.commit().unwrap();
    assert_eq!(index.follow(&store), 2);
    assert_eq!(index.has, truth(&store));
}

/// Marks rest on torrents that are there. Those of a campaign go when it has fewer than five titles left, and nothing of the
/// deleted ones stays behind.
#[test]
fn marks_go_with_the_torrents_they_rest_on() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut index = Index::default();
    for n in 0..6 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    // A second copy of a title
    add(&mut store, &made(6, &film(0), Some(7), 0));
    store.commit().unwrap();
    index.follow(&store);
    let mut told = Vec::new();
    for n in [0, 6, 5] {
        assert!(marked(&look(&store), 1), "{n}");
        store.delete(made(n, "", None, 0).hashes.key());
        store.commit().unwrap();
        told.push(index.follow(&store));
        assert_eq!(index.has, truth(&store));
    }
    assert!(!marked(&look(&store), 1));
    // Each time the one that went, and with the last title that counts the other four
    assert_eq!(told, [1, 1, 5]);
    // The next one makes it again
    add(&mut store, &made(7, &film(7), Some(7), 0));
    store.commit().unwrap();
    assert!(marked(&look(&store), 1));
    (1..8).for_each(|n| store.delete(made(n, "", None, 0).hashes.key()));
    index.catch_up(&mut store);
    let s = look(&store);
    assert_eq!((s.count(), s.used()), (Ok(0), Ok(0)));
    assert_eq!(s.read(|tx| Ok(tx.open_table(CROWD)?.len()?)), Ok(0));
}

/// The one that is odd is so by the torrents that are there now, whichever came first.
#[test]
fn the_odd_one_comes_and_goes() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    let odd = |store: &Store, id| signs(&look(store), id).contains(&Sign::OddOneOut);
    add(&mut store, &made(0, &film(0), Some(7), 900));
    for n in 1..4 {
        add(&mut store, &made(n, &film(0), None, 900));
    }
    index.catch_up(&mut store);
    assert!(!odd(&store, 0));
    add(&mut store, &made(4, &film(0), None, 900));
    store.commit().unwrap();
    assert!(odd(&store, 0));
    // Only it is told of, and not the four that hold nothing
    assert_eq!(index.follow(&store), 1);
    // A second one: too many of six to be odd
    add(&mut store, &made(5, &film(0), Some(8), 900));
    store.commit().unwrap();
    assert!(odd(&store, 0) && odd(&store, 5));
    add(&mut store, &made(6, &film(0), Some(8), 900));
    store.commit().unwrap();
    assert!(!odd(&store, 0) && !odd(&store, 5) && !odd(&store, 6));
    index.catch_up(&mut store);
    assert_eq!(index.has, truth(&store));
    store.delete_id(Id(6));
    store.commit().unwrap();
    assert!(odd(&store, 0));
}

/// Hybrids that contradict each other in the store, with one that is v2 alone. The rules are held to more in `sift-core`.
#[test]
fn no_mark_passes_between_hybrids_that_contradict_each_other() {
    let mut store = open_at(&empty());
    for n in 0..5 {
        let r = made(n, &film(n as usize), Some(1), 0);
        add(&mut store, &halves(r, Some(n as u8 + 1), 7));
    }
    let honest = made(20, "Quill 2.1", Some(1), 0);
    add(&mut store, &halves(honest.clone(), Some(9), 7));
    let alone = made(21, "Quill 2.1", Some(1), 0);
    add(&mut store, &halves(alone, None, 7));
    assert_eq!(store.commit().unwrap().added, 7);
    let s = look(&store);
    assert!((0..5).all(|id| signs(&s, id) == [Sign::InsteadOfMedia]));
    assert_eq!(signs(&s, 5), []);
    assert_eq!(signs(&s, 6), [Sign::Elsewhere]);
    assert_eq!(s.risk(Id(5)).unwrap().unwrap(), s.risk_of(&honest).unwrap());
    assert_eq!(s.risk(Id(99)), Ok(None));
}

/// Work by chance on few titles and programs, so that verdicts come and go all the time, with commits in any place and an
/// index that looks now and then.
pub(crate) fn turmoil(seed: u64, steps: usize) -> Vec<(Record, bool)> {
    let mut rng = Rng(seed);
    (0..steps)
        .map(|_| {
            let n = rng.below(120) as u32;
            // One torrent for each number
            let mut own = Rng(u64::from(n) + 1000 * seed);
            let name = match own.below(6) {
                0 => "Quill 2.1".to_owned(),
                _ => film(own.below(7)),
            };
            let program = (own.below(3) > seed as usize % 2).then(|| own.below(3) as u8 + 1);
            let r = made(n, &name, program, [0, 900][own.below(2)]);
            let r = match (program, own.below(3)) {
                (Some(v1), 0) => halves(r, Some(v1), own.below(2) as u8 + 1),
                (Some(_), 1) => halves(r, None, own.below(2) as u8 + 1),
                _ => r,
            };
            (r, rng.below(3) > 0)
        })
        .collect()
}

pub(crate) fn apply(store: &mut Store, (r, there): &(Record, bool)) {
    if *there {
        add(store, r);
    } else {
        store.delete(r.hashes.key());
    }
}

#[test]
fn an_index_ends_with_what_the_torrents_say() {
    let (mut told, mut campaigns, mut odd) = (0, 0, 0);
    for seed in 1..13 {
        let mut ram = empty();
        let mut store = open_at(&ram);
        let mut index = Index::default();
        let mut rng = Rng(seed + 50);
        for step in turmoil(seed, 500) {
            apply(&mut store, &step);
            if rng.below(4) == 0 {
                store.commit().unwrap();
            }
            if rng.below(12) == 0 {
                told += index.follow(&store);
            }
            if rng.below(40) == 0 {
                // A new file in the middle of it
                store.commit().unwrap();
                drop(store);
                let new = Ram::default();
                assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
                ram = new;
                store = open_at(&ram);
            }
            if rng.below(60) == 0 {
                index.catch_up(&mut store);
                let truth = truth(&store);
                assert!(index.has == truth);
                let has = |sign| {
                    let has = |r: &&Risk| r.signals().iter().any(|s| s.sign == sign);
                    truth.values().filter(has).count()
                };
                campaigns += has(Sign::Campaign);
                odd += has(Sign::OddOneOut);
            }
        }
    }
    assert!(
        told > 1_000 && campaigns > 50 && odd > 20,
        "{told} {campaigns} {odd}"
    );
}

/// Few torrents are told of in the commit that changes their marks. With more it is a round over all, a step with each commit,
/// and a change on the way has it go round once more.
#[test]
fn many_copies_are_told_of_little_by_little() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    // Two hundred torrents of one program, and some of another, as many as are told of at once with the four after them
    for n in 0..200 {
        add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
    }
    let few = AT_ONCE as u32 - 5;
    for n in 200..200 + few {
        add(&mut store, &made(n, "Quill 2.1", Some(8), 0));
    }
    let film = |n: u32, program| made(n, &film(n as usize % 100), Some(program), 0);
    for n in 0..4 {
        add(&mut store, &film(300 + n, 7));
        add(&mut store, &film(400 + n, 8));
    }
    store.commit().unwrap();
    assert!(!store.waits());
    index.follow(&store);
    let all = store.shelf().snapshot().unwrap().count().unwrap() as usize;
    add(&mut store, &film(404, 8));
    store.commit().unwrap();
    assert!(!store.waits());
    assert_eq!(index.follow(&store), AT_ONCE - 1);
    assert_eq!(index.has, truth(&store));
    // The other one
    add(&mut store, &film(304, 7));
    store.commit().unwrap();
    // What is shown is right at once
    assert_eq!(signs(&look(&store), 0), [Sign::Elsewhere]);
    assert!(store.waits());
    assert_eq!(index.follow(&store), A_STEP);
    // The verdict goes and comes back while the round is on
    for there in [false, true] {
        apply(&mut store, &(film(304, 7), there));
        store.commit().unwrap();
        assert!(index.follow(&store) <= A_STEP + 1);
    }
    let mut commits = 3;
    while store.waits() {
        store.commit().unwrap();
        assert!(index.follow(&store) <= A_STEP);
        commits += 1;
        assert!(commits <= 2 * (all / A_STEP + 1), "{commits}");
    }
    // It went round again
    assert!(commits > all / A_STEP + 1, "{commits}");
    assert_eq!(index.has, truth(&store));
}

/// As many torrents as [`AT_ONCE`] are told of at once, and with one more it is a round.
#[test]
fn a_round_begins_with_one_torrent_too_many() {
    for (more, round) in [(0, false), (1, true)] {
        let mut store = open_at(&empty());
        // Others, or the round would be over with its first step
        for n in 0..A_STEP as u32 {
            add(&mut store, &made(500 + n, "Quill 2.1", None, 1));
        }
        for n in 0..AT_ONCE as u32 - 5 + more {
            add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
        }
        for n in 0..5 {
            add(&mut store, &made(900 + n, &film(n as usize), Some(7), 0));
        }
        store.commit().unwrap();
        assert_eq!(store.waits(), round);
    }
    // All groups of a commit together
    let mut store = open_at(&empty());
    for n in 0..A_STEP as u32 {
        add(
            &mut store,
            &made(500 + n, "Quill 2.1", Some(1 + (n % 2) as u8), 0),
        );
    }
    for n in 0..10 {
        let program = Some(1 + (n % 2) as u8);
        add(&mut store, &made(900 + n, &film(n as usize), program, 0));
    }
    store.commit().unwrap();
    assert!(store.waits());
    // The same with parts of the table that are empty by now
    let mut others = Others::default();
    let part = |n: usize| {
        let mut row = [1; 26];
        row[..8].copy_from_slice(&n.to_be_bytes());
        row..=row
    };
    for n in 0..AT_ONCE {
        others.add(part(n));
        others.add(part(n));
    }
    assert!(!others.all && others.parts.len() == AT_ONCE);
    others.add(part(AT_ONCE));
    assert!(others.all && others.parts.is_empty());
}

#[test]
fn a_round_goes_on_and_ends() {
    let ids: Vec<u64> = (5..5 + A_STEP as u64).collect();
    let at = |at, again| Round { at, again };
    let end = at(ids[A_STEP - 1] + 1, false);
    #[rustfmt::skip]
    let table = [
        (None, false, None),
        (None, true, Some(at(0, false))),
        // One that has not begun need not be made twice
        (Some(at(0, false)), true, Some(at(0, false))),
        (Some(at(9, false)), false, Some(at(9, false))),
        (Some(at(9, false)), true, Some(at(9, true))),
        (Some(at(9, true)), false, Some(at(9, true))),
    ];
    for (before, more, want) in table {
        assert_eq!(Round::now(before, more), want, "{before:?} {more}");
    }
    assert_eq!(at(5, false).after(&ids), Some(end));
    assert_eq!(at(5, true).after(&ids), Some(at(end.at, true)));
    for ids in [&ids[1..], &[]] {
        assert_eq!(at(5, false).after(ids), None);
        assert_eq!(at(5, true).after(ids), Some(at(0, false)));
    }
    // The number has no room for ids that large, which only a damaged file has. It would begin again for ever
    let mut far = ids.clone();
    for last in [LAST_ID, u64::MAX] {
        far[A_STEP - 1] = last;
        assert_eq!(at(5, false).after(&far), None);
    }
    far[A_STEP - 1] = LAST_ID - 1;
    let next = at(5, false).after(&far).unwrap();
    assert_eq!(Round::read(next.write()), at(LAST_ID, false));
    for r in [at(0, false), at(9, true), at(u64::MAX >> 1, false)] {
        assert_eq!(Round::read(r.write()), r);
    }
}

/// Somebody who changes marks with every commit, more than are told of at once, cannot keep those of another from an index:
/// the rounds go on. The hashes of the gang come before and behind the honest one in every table.
#[test]
fn nobody_can_hold_the_others_up() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    let gang = AT_ONCE as u32 + 5;
    for n in 0..gang {
        add(&mut store, &made(n, "Quill 2.1", Some(1), 0));
        add(&mut store, &made(1_000 + n, "Quill 2.1", Some(9), 0));
    }
    for n in 0..60 {
        add(&mut store, &made(2_000 + n, "Quill 2.1", Some(5), 0));
    }
    for (n, program) in (0..4).flat_map(|n| [(n, 1), (n, 9), (n, 5)]) {
        let id = 3_000 + n + 10 * u32::from(program);
        add(&mut store, &made(id, &film(n as usize), Some(program), 0));
    }
    index.catch_up(&mut store);
    let all = look(&store).count().unwrap() as usize;
    add(&mut store, &made(3_054, &film(4), Some(5), 0));
    for n in 0..2 * (all / A_STEP + 1) {
        for program in [1, 9] {
            let five = made(4_000 + u32::from(program), &film(4), Some(program), 0);
            apply(&mut store, &(five, n % 2 == 0));
        }
        store.commit().unwrap();
        index.follow(&store);
        assert!(store.waits());
    }
    let s = look(&store);
    for n in 2_000..2_060 {
        let id = Id(u64::from(2 * gang + n - 2_000));
        assert_eq!(index.has[&id.0], s.risk(id).unwrap().unwrap(), "{n}");
        assert_eq!(signs(&s, id.0), [Sign::Elsewhere]);
    }
}

/// Whether a program is common changes few marks, and those are told of: that of a film that has the program beside it, and
/// that of a hybrid with the campaign in its other half. Nobody else is.
#[test]
fn an_index_hears_that_a_program_is_common() {
    let beside = |n: u32, name: &str| made(n, name, Some(7), 900);
    for halved in [false, true] {
        let mut store = open_at(&empty());
        let mut index = Index::default();
        for n in 0..5 {
            let r = made(n, &film(n as usize), Some(7), 0);
            add(&mut store, &if halved { halves(r, None, 9) } else { r });
        }
        let of = |r: Record| if halved { halves(r, Some(7), 9) } else { r };
        add(&mut store, &of(beside(10, &film(90))));
        for n in 1..COMMON as u32 {
            add(&mut store, &beside(20 + n, "Quill 2.1"));
        }
        index.catch_up(&mut store);
        assert!(marked(&look(&store), 5));
        let last = beside(60, "Quill 2.1");
        for there in [true, false] {
            apply(&mut store, &(last.clone(), there));
            store.commit().unwrap();
            assert_eq!(marked(&look(&store), 5), !there);
            // Itself where it went
            assert_eq!(index.follow(&store), 1 + usize::from(!there));
            assert_eq!(index.has, truth(&store));
        }
    }
}

/// A kill at any step, or a cut of the power: the marks go with the torrents that are there, and an index that goes on from
/// its own last commit ends with the same as one made anew.
#[test]
fn a_cut_at_any_point_leaves_the_marks_right() {
    // Up to a campaign of thirty, which is told of in two commits, and back
    let mut steps: Vec<(Record, bool)> = (0..26)
        .map(|n| (made(n, "Quill 2.1", Some(7), 0), true))
        .collect();
    steps.extend((30..35).map(|n| (made(n, &film(n as usize), Some(7), 0), true)));
    steps.push((made(30, "", None, 0), false));
    let commits: Vec<_> = steps.chunks(9).collect();
    let run = |ram: &Ram| -> Option<Index> {
        let mut index = Index::default();
        let mut store = Store::open(ram.opener()).ok()?;
        for step in &commits {
            step.iter().for_each(|s| apply(&mut store, s));
            if store.commit().is_err() {
                return Some(index);
            }
            index.follow(&store);
        }
        while store.waits() {
            if store.commit().is_err() {
                return Some(index);
            }
            index.follow(&store);
        }
        None
    };
    let whole = empty();
    let from = whole.steps();
    assert!(run(&whole).is_none());
    let mut rng = Rng(4);
    let (mut waited, mut marks) = (0, 0);
    for cut in from..whole.steps() {
        let ram = empty();
        ram.breaks(cut..usize::MAX);
        let index = run(&ram).unwrap_or_default();
        for image in [ram.bytes(), ram.after_a_cut(&mut rng)] {
            let mut store = open_at(&Ram::of(image));
            waited += u32::from(store.waits());
            let truth = truth(&store);
            let s = look(&store);
            for (id, risk) in &truth {
                assert!(s.risk(Id(*id)).unwrap().as_ref() == Some(risk));
                marks += risk.signals().len();
            }
            let mut index = Index {
                has: index.has.clone(),
                mark: index.mark,
            };
            index.catch_up(&mut store);
            assert!(index.has == truth, "step {cut}");
        }
    }
    assert!(waited > 10 && marks > 200, "{waited} {marks}");
}

/// A new file has the marks of its torrents: those that were there, those that follow when a torrent was left out, and an
/// index hears of the difference.
#[test]
fn a_new_file_has_the_marks_of_its_torrents() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut index = Index::default();
    for n in 0..5 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    for n in 10..60 {
        add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
    }
    store.commit().unwrap();
    index.follow(&store);
    // The index was told of a part, and that is not forgotten
    assert!(store.waits());
    drop(store);
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    let mut store = open_at(&new);
    assert!(store.waits() && marked(&look(&store), 0));
    let mut other = Index {
        has: index.has.clone(),
        mark: index.mark,
    };
    other.catch_up(&mut store);
    assert_eq!(other.has, truth(&store));
    // One of the five titles cannot be read
    spoil(&ram, LISTS, 2);
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()).unwrap().torrents, 1);
    let mut store = open_at(&new);
    assert!(!marked(&look(&store), 0));
    index.catch_up(&mut store);
    assert_eq!(index.has, truth(&store));
}

fn holds(ram: &Ram, what: &[u8]) -> bool {
    ram.bytes().windows(what.len()).any(|w| w == what)
}

/// A new file has nothing of a purged torrent, over all its bytes and its free pages: no digest of a program or a title
/// either (SPEC 4.5). Also where the index has not been told of all by then, and where rows led to torrents that were gone.
#[test]
fn a_new_file_has_no_digest_of_what_was_purged() {
    for stray in [false, true] {
        let ram = empty();
        let mut store = open_at(&ram);
        for n in 0..300 {
            add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
        }
        // Forty campaigns, and titles with an odd one
        let programs: Vec<[u8; 16]> = (0..40).map(|n| [100 + n; 16]).collect();
        for n in 0..200 {
            let program = Some(100 + (n / 5) as u8);
            add(&mut store, &made(1_000 + n, &film(n as usize), program, 0));
        }
        for n in 0..240 {
            let odd = (n % 6 == 0).then_some(150);
            add(
                &mut store,
                &made(2_000 + n, &film(500 + n as usize / 6), odd, 900),
            );
        }
        let mut titles: Vec<_> = [0..200, 500..540]
            .into_iter()
            .flatten()
            .map(|n| crowd::rows(&made(0, &film(n), None, 9))[0][1..17].to_vec())
            .collect();
        titles.extend(programs.iter().map(|p| p.to_vec()));
        // Some are told of, and then all that is waiting changes again and goes
        for _ in 0..3 {
            store.commit().unwrap();
        }
        assert!(titles.iter().all(|t| holds(&ram, t)));
        (1_000..1_200)
            .chain(2_000..2_240)
            .for_each(|n| store.delete(made(n, "", None, 0).hashes.key()));
        for n in 0..5 {
            add(&mut store, &made(3_000 + n, &film(n as usize), Some(7), 0));
        }
        store.commit().unwrap();
        assert!(store.waits());
        drop(store);
        if stray {
            let db = open(ram.disk()).unwrap();
            let tx = begin(&db).unwrap();
            let key = with_id::<17, 25>(&[177; 17], 999);
            tx.open_table(crate::records::PRINTS)
                .unwrap()
                .insert(&key, true)
                .unwrap();
            tx.commit().unwrap();
            db.close().unwrap();
        }
        let new = Ram::default();
        assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
        let left = |new: &Ram| titles.iter().filter(|t| holds(new, t)).count();
        // The five new ones have the titles of five purged ones
        assert_eq!((left(&new), holds(&new, &[177; 17])), (5, false));
        let mut store = open_at(&new);
        while store.waits() {
            store.commit().unwrap();
        }
        assert_eq!(left(&new), 5);
    }
}

/// A torrent that goes without having been read takes its rows along, and the marks that rested on it.
#[test]
fn a_damaged_torrent_takes_its_part_of_the_marks_along() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut index = Index::default();
    for n in 0..5 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    index.catch_up(&mut store);
    assert!(marked(&look(&store), 0));
    drop(store);
    spoil(&ram, LISTS, 2);
    let mut store = open_at(&ram);
    store.delete_id(Id(2));
    index.catch_up(&mut store);
    assert!(!marked(&look(&store), 0));
    assert_eq!(index.has, truth(&store));
}

/// With rows that were wrong nobody knows whose marks were, so an index begins anew.
#[test]
fn wrong_rows_have_an_index_built_anew() {
    let ram = empty();
    let mut store = open_at(&ram);
    for n in 0..5 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    store.commit().unwrap();
    let mark = look(&store).mark().unwrap();
    drop(store);
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    tx.open_table(CROWD).unwrap().pop_first().unwrap();
    tx.open_table(META).unwrap().insert(META_ROUND, 0).unwrap();
    tx.commit().unwrap();
    db.close().unwrap();
    assert!(!marked(&look(&open_at(&ram)), 1));
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    let store = open_at(&new);
    // Nor is there a round to go on with
    assert!(!store.waits());
    let s = look(&store);
    assert!(marked(&s, 1));
    assert_eq!(s.changed(&mark, None, 9), Ok(None));
}

/// A torrent that was there twice is so no more in a new file, and what rested on the second goes.
#[test]
fn marks_that_rested_on_a_second_copy_go_with_it() {
    let ram = empty();
    let mut store = open_at(&ram);
    let mut index = Index::default();
    for n in 0..5 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    let twice = made(30, "Quill 2.1", Some(7), 900);
    for n in 0..COMMON as u32 - 1 {
        add(&mut store, &made(30 + n, "Quill 2.1", Some(7), 900));
    }
    let beside = 5 + COMMON as u64 - 1;
    add(&mut store, &made(10, &film(90), Some(7), 900));
    store.commit().unwrap();
    drop(store);
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    let mut hashes = tx.open_table(crate::records::HASHES).unwrap();
    assert!(hashes.remove(&twice.hashes.key().0).unwrap().is_some());
    drop(hashes);
    tx.commit().unwrap();
    db.close().unwrap();
    let mut store = open_at(&ram);
    add(&mut store, &twice);
    index.catch_up(&mut store);
    store.commit().unwrap();
    index.follow(&store);
    // By the second copy the program is common
    assert!(!marked(&look(&store), beside));
    drop(store);
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()).unwrap().torrents, 1);
    let mut store = open_at(&new);
    assert!(marked(&look(&store), beside));
    index.catch_up(&mut store);
    assert_eq!(index.has, truth(&store));
}

/// A round that no Sift wrote does no harm and ends.
#[test]
fn a_damaged_round_ends() {
    for round in [1, 8, u64::MAX - 1, u64::MAX] {
        let ram = empty();
        let mut store = open_at(&ram);
        add(&mut store, &made(1, "Quill 2.1", Some(7), 0));
        store.commit().unwrap();
        drop(store);
        let db = open(ram.disk()).unwrap();
        let tx = begin(&db).unwrap();
        let mut meta = tx.open_table(META).unwrap();
        meta.insert(META_ROUND, round).unwrap();
        drop(meta);
        tx.commit().unwrap();
        db.close().unwrap();
        let mut store = open_at(&ram);
        assert!(store.waits());
        for _ in 0..2 {
            store.commit().unwrap();
        }
        assert!(!store.waits(), "{round}");
    }
}

/// When the numbers of the store cannot be believed an index begins anew, and a round is over.
#[test]
fn a_round_ends_where_the_index_begins_anew() {
    let ram = empty();
    let mut store = open_at(&ram);
    for n in 0..200 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    store.commit().unwrap();
    add(&mut store, &made(900, "Quill 2.1", None, 0));
    store.delete_id(Id(1));
    store.commit().unwrap();
    drop(store);
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    {
        let mut meta = tx.open_table(META).unwrap();
        meta.insert(META_ROUND, 0).unwrap();
        meta.insert(crate::records::META_CHECK, 1).unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
    let mut store = open_at(&ram);
    assert!(store.waits());
    store.commit().unwrap();
    assert!(!store.waits());
}

/// However many rows there are, an answer comes from a few of them.
#[test]
fn a_verdict_looks_at_few_rows() {
    let ram = empty();
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    let group = |kind: u8| [kind; 17];
    let ranges = |kind: u8, rows: &[(u8, Range<u64>, u64)]| {
        let mut table = tx.open_table(CROWD).unwrap();
        for (class, ids, titles) in rows {
            for id in ids.clone() {
                let mut key = first(&group(kind), *class, id % titles);
                key[26..].copy_from_slice(&id.to_be_bytes());
                table.insert(&key, ()).unwrap();
            }
        }
    };
    ranges(1, &[(0, 0..3_000, 4), (1, 3_000..6_000, 1)]);
    ranges(2, &[(0, 0..3_000, 900), (1, 3_000..6_000, 1)]);
    ranges(4, &[(0, 0..3_000, 1), (1, 3_000..9_000, 1)]);
    let table = tx.open_table(CROWD).unwrap();
    let rows = Rows(&table);
    let of = |kind, class, most| {
        let titles = rows.titles(&group(kind), class, most).unwrap();
        (titles, rows.count(&group(kind), class, most).unwrap())
    };
    assert_eq!(of(1, 0, 9), (4, 9));
    assert_eq!(of(1, 0, 5_000), (4, 3_000));
    assert_eq!(of(2, 0, 5), (5, 5));
    assert_eq!(of(2, 0, 5_000), (900, 3_000));
    assert_eq!(of(3, 0, 5), (0, 0));
    assert_eq!(rows.count(&group(2), 1, COMMON + 1), Ok(COMMON + 1));
    drop(table);
    // The last title there can be
    let mut table = tx.open_table(CROWD).unwrap();
    table.insert(&first(&group(5), 0, u64::MAX), ()).unwrap();
    assert_eq!(Rows(&table).titles(&group(5), 0, 5), Ok(1));
    // Of a title a thousand each are looked at: here as many hold something as do not
    assert_eq!(verdict(&Rows(&table), &group(4)), Ok(Verdict::Nothing));
    assert_eq!(COMPARED, 1_000);
}

/// The rows wait in memory for a commit too, and count for what may wait.
#[test]
fn rows_that_wait_are_counted() {
    let bytes = |programs: u32| {
        let files = (0..64).map(|n| file(format!("{n}.exe"), PIECE)).collect();
        let mut r = testkit::torrent("Quill 2.1", files);
        r.hashes = Hashes::V1(InfoHash([1; 20]));
        (r.piece_length, r.piece_count, r.dict_size) = (PIECE, 64, 100_000);
        let id = |n| Print::V1([n as u8 + 1; 16]);
        r.identities = (0..programs)
            .map(|n| Identity { file: n, id: id(n) })
            .collect();
        let mut store = open_at(&empty());
        add(&mut store, &r);
        store.bytes
    };
    let more = bytes(64) - bytes(0);
    // Beside the record's own 17 or more of each identity, and the row of `prints`
    assert!(more >= 64 * (26 + 17 + 17), "{more}");
}

/// What the index was told is kept in `changed` once for each torrent, however often it is told.
#[test]
fn the_list_for_the_index_does_not_grow_with_the_changes() {
    let mut store = open_at(&empty());
    for n in 0..20 {
        add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
    }
    for n in 30..34 {
        add(&mut store, &made(n, &film(n as usize), Some(7), 0));
    }
    for n in 0..50 {
        apply(&mut store, &(made(34, &film(34), Some(7), 0), n % 2 == 0));
        store.commit().unwrap();
    }
    let rows = look(&store).read(|tx| Ok(tx.open_table(CHANGED)?.len()?));
    // Those 24, and each of the 25 that came and went
    assert!(rows.unwrap() <= 24 + 25);
}
