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
fn film(n: usize) -> String {
    let word = ["Glass", "Marble", "Velvet", "Copper"][n % 4];
    let letters: String = n.to_string().bytes().map(|b| char::from(b + 49)).collect();
    format!("{word} {letters} 2011 1080p BluRay")
}

/// A torrent with its hash made of `n`. `program` is the v1 identity of its `a.exe`, which is its main file unless there
/// is a `film` of so many pieces beside it.
fn made(n: u32, name: &str, program: Option<u8>, film: u64) -> Record {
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
fn truth(store: &Store) -> BTreeMap<u64, Risk> {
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
    let rows = s.read(|tx| Ok((tx.open_table(CROWD)?.len()?, tx.open_table(MOVED)?.len()?)));
    assert_eq!(rows, Ok((0, 0)));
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
fn turmoil(seed: u64, steps: usize) -> Vec<(Record, bool)> {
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

fn apply(store: &mut Store, (r, there): &(Record, bool)) {
    if *there {
        add(store, r);
    } else {
        store.delete(r.hashes.key());
    }
}

#[test]
fn an_index_ends_with_what_the_torrents_say() {
    let (mut told, mut campaigns, mut odd) = (0, 0, 0);
    for seed in 1..5 {
        let mut store = open_at(&empty());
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

/// A long group is gone through in steps, and another verdict on the way has it begin again. Others are not held up by it,
/// and no commit does more than its share.
#[test]
fn many_copies_are_told_of_little_by_little() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    // Two hundred torrents of one program, and five of another
    for n in 0..200 {
        add(&mut store, &made(n, "Quill 2.1", Some(7), 0));
    }
    for n in 200..205 {
        add(&mut store, &made(n, "Quill 2.1", Some(8), 0));
    }
    store.commit().unwrap();
    assert!(!store.waits());
    index.follow(&store);
    for (n, program) in (0..5).flat_map(|n| [(300 + n, 7), (400 + n, 8)]) {
        add(&mut store, &made(n, &film(n as usize), Some(program), 0));
    }
    store.commit().unwrap();
    // What is shown is right at once
    assert_eq!(signs(&look(&store), 0), [Sign::Elsewhere]);
    let told = index.follow(&store);
    assert!((1..=AT_ONCE).contains(&told), "{told}");
    let of_the_short = (200..205)
        .filter(|id| index.has[id] != Risk::default())
        .count();
    assert_eq!(of_the_short, 5);
    let mut commits = 0;
    // The verdict goes and comes back while its torrents are gone through
    let turn = made(300, &film(300), Some(7), 0);
    for there in [false, true] {
        apply(&mut store, &(turn.clone(), there));
        store.commit().unwrap();
        assert!(index.follow(&store) <= AT_ONCE + 1);
    }
    while store.waits() {
        store.commit().unwrap();
        assert!(index.follow(&store) <= AT_ONCE);
        commits += 1;
    }
    assert!((8..=30).contains(&commits), "{commits}");
    assert_eq!(index.has, truth(&store));
}

/// Somebody who changes one title for ever cannot keep the marks of another from an index.
#[test]
fn nobody_can_hold_the_others_up() {
    let mut store = open_at(&empty());
    let mut index = Index::default();
    // The first of all groups in the order of the table, and a long one
    for n in 0..60 {
        add(&mut store, &made(n, "Quill 2.1", Some(1), 0));
    }
    for n in 100..160 {
        add(&mut store, &made(n, "Quill 2.1", Some(9), 0));
    }
    for n in 200..204 {
        add(&mut store, &made(n, &film(n as usize), Some(1), 0));
        add(&mut store, &made(n + 100, &film(n as usize), Some(9), 0));
    }
    index.catch_up(&mut store);
    add(&mut store, &made(304, &film(304), Some(9), 0));
    for n in 0..60 {
        apply(&mut store, &(made(204, &film(204), Some(1), 0), n % 2 == 0));
        store.commit().unwrap();
        index.follow(&store);
    }
    let s = look(&store);
    for id in 60..120 {
        assert_eq!(index.has[&id], s.risk(Id(id)).unwrap().unwrap(), "{id}");
        assert_eq!(signs(&s, id), [Sign::Elsewhere]);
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
    tx.commit().unwrap();
    db.close().unwrap();
    assert!(!marked(&look(&open_at(&ram)), 1));
    let new = Ram::default();
    assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
    let s = look(&open_at(&new));
    assert!(marked(&s, 1));
    assert_eq!(s.changed(&mark, None, 9), Ok(None));
}

/// Rows of `moved` that no Sift wrote do no harm and go.
#[test]
fn a_damaged_way_ends() {
    let ram = empty();
    let mut store = open_at(&ram);
    add(&mut store, &made(1, "Quill 2.1", Some(7), 0));
    store.commit().unwrap();
    drop(store);
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    {
        let mut moved = tx.open_table(MOVED).unwrap();
        for group in [[0; 17], [1; 17], [4; 17], [u8::MAX; 17]] {
            moved.insert(&group, &[u8::MAX; 18]).unwrap();
        }
        let mut meta = tx.open_table(META).unwrap();
        meta.insert(META_TURN, u64::MAX).unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
    let mut store = open_at(&ram);
    let mut commits = 0;
    while store.waits() {
        store.commit().unwrap();
        commits += 1;
        assert!(commits < 9);
    }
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
