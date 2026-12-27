use super::*;
use crate::records::{
    Id, Seen, Sighting,
    tests::{Model, NOW, ONCE, Ram, all, empty, open_at, spoil, torrent},
};
use crate::records::{open, testkit::BEFORE};
use redb::TableHandle;

const TWO: Sighting = Sighting { nodes: 2, ..ONCE };

/// What both fixtures hold.
fn model() -> Model {
    let mut model = Model::default();
    for n in 0..30 {
        model.add(&torrent(n), ONCE, NOW + n);
    }
    model.sight(torrent(3).hashes.key(), TWO, NOW + 99);
    model.delete(torrent(29).hashes.key());
    model
}

fn store() -> Ram {
    let ram = empty();
    let mut store = open_at(&ram);
    for n in 0..30 {
        store.add(&torrent(n), ONCE, NOW + n).unwrap();
    }
    store.sight(torrent(3).hashes.key(), TWO, NOW + 99).unwrap();
    store.delete(torrent(29).hashes.key());
    store.commit().unwrap();
    drop(store);
    ram
}

fn before(ram: &Ram) {
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    {
        let mut table = tx.open_table(SEEN).unwrap();
        let ids: Vec<_> = table
            .iter()
            .unwrap()
            .map(|r| r.unwrap().0.value())
            .collect();
        for id in ids {
            let seen = pack::open_seen(id, table.get(id).unwrap().unwrap().value()).unwrap();
            let Seen {
                first,
                last,
                times,
                nodes,
                peers,
            } = seen;
            let (count, at) = peers.map_or((0, 0), |p| (p.count, p.at));
            let row = format!("{first} {last} {times} {nodes} {count} {at}");
            table.insert(id, row.as_bytes()).unwrap();
        }
        tx.open_table(META)
            .unwrap()
            .insert(META_SCHEMA, BEFORE)
            .unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
}

/// Files as they were written on 2026-12-27, compressed. `made_anew` writes them, and is run once for each schema.
const OLD: &[u8] = include_bytes!("tests/schema-0.redb.deflate");
const FIRST: &[u8] = include_bytes!("tests/schema-1.redb.deflate");

fn unpacked(fixture: &[u8]) -> Ram {
    Ram::of(miniz_oxide::inflate::decompress_to_vec(fixture).unwrap())
}

#[test]
#[ignore = "writes the fixtures"]
fn made_anew() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/records/renew/tests");
    let write = |name: &str, ram: &Ram| {
        std::fs::write(
            dir.join(name),
            miniz_oxide::deflate::compress_to_vec(&ram.bytes(), 10),
        )
        .unwrap();
    };
    let ram = store();
    write("schema-1.redb.deflate", &ram);
    before(&ram);
    write("schema-0.redb.deflate", &ram);
}

/// Whoever changes the form of anything in the file finds out here, and has to raise the schema.
#[test]
fn a_file_of_the_first_schema_still_opens() {
    assert_eq!(SCHEMA, 1);
    assert_eq!(all(&open_at(&unpacked(FIRST)).shelf()).unwrap(), model());
}

#[test]
fn a_file_of_an_older_schema_becomes_a_new_one() {
    let old = unpacked(OLD);
    assert_eq!(
        crate::records::Store::open(old.opener()).err(),
        Some(Fault::Older)
    );
    let new = Ram::default();
    assert_eq!(renew(old.disk(), new.disk()), Ok(Left::default()));
    let store = open_at(&new);
    assert_eq!(all(&store.shelf()).unwrap(), model());
    // An index goes on from where it was
    let mark = store.shelf().snapshot().unwrap().mark().unwrap();
    let was = open_at(&unpacked(FIRST))
        .shelf()
        .snapshot()
        .unwrap()
        .mark()
        .unwrap();
    assert_eq!(mark, was);
    // And the old one is still what it was
    assert_eq!(
        crate::records::Store::open(old.opener()).err(),
        Some(Fault::Older)
    );
}

/// What cannot be read is left out and counted. The rest is whole, and so are the tables that lead to it.
#[test]
fn damage_does_not_get_into_a_new_file() {
    for table in [RECORDS, LISTS, SEEN] {
        let ram = store();
        spoil(&ram, table, 4);
        spoil(&ram, table, 11);
        let new = Ram::default();
        let left = renew(ram.disk(), new.disk()).unwrap();
        let mut model = model();
        let shelf = open_at(&new).shelf();
        if table.name() == "seen" {
            assert_eq!((left.torrents, left.sightings), (0, 2));
            let s = shelf.snapshot().unwrap();
            assert!(s.seen(Id(4)) == Ok(None) && s.record(Id(4)).unwrap().is_some());
            // They begin anew
            let mut store = open_at(&new);
            for n in [4, 11] {
                store.sight(torrent(n).hashes.key(), ONCE, NOW + n).unwrap();
            }
            assert_eq!(store.commit().unwrap().damaged, 0);
            assert_eq!(all(&store.shelf()).unwrap(), model);
        } else {
            assert_eq!((left.torrents, left.sightings), (2, 0));
            model.there.remove(&4);
            model.there.remove(&11);
            assert_eq!(all(&shelf).unwrap(), model);
        }
    }
}

/// redb holds its pages to checksums only when it is told to. A key that was changed has no seal.
#[test]
fn a_page_that_is_damaged_is_refused() {
    let ram = store();
    let key = torrent(7).derived.guesses.title_key().unwrap();
    let mut bytes = ram.bytes();
    let places: Vec<_> = (0..bytes.len() - 16)
        .filter(|at| bytes[*at..][..16] == key)
        .collect();
    assert!(!places.is_empty());
    places.iter().for_each(|at| bytes[at + 9] ^= 1);
    let bad = Ram::of(bytes);
    // An ordinary start does not look
    assert!(crate::records::Store::open(bad.opener()).is_ok());
    assert_eq!(
        renew(bad.disk(), Ram::default().disk()),
        Err(Fault::Damaged)
    );
}

/// A row of `hashes` that got lost has a torrent stored twice. The first one stays.
#[test]
fn a_torrent_that_is_there_twice_is_there_once_afterwards() {
    let ram = store();
    let twice = (0..29)
        .find(|n| torrent(*n).hashes.other().is_some())
        .unwrap();
    let db = open(ram.disk()).unwrap();
    let tx = db.begin_write().unwrap();
    for hash in both(&torrent(twice).hashes) {
        tx.open_table(HASHES).unwrap().remove(&hash.0).unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
    let mut store = open_at(&ram);
    store.add(&torrent(twice), ONCE, NOW).unwrap();
    assert_eq!(store.commit().unwrap().added, 1);
    drop(store);
    let new = Ram::default();
    let left = renew(ram.disk(), new.disk()).unwrap();
    assert_eq!((left.torrents, left.sightings), (1, 0));
    let store = open_at(&new);
    let mut model = model();
    model.next += 1;
    assert_eq!(all(&store.shelf()).unwrap(), model);
}

/// The count of bytes is made anew from what is there, by the same rule.
#[test]
fn the_bytes_in_use_are_the_same_afterwards() {
    let ram = store();
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    let used = |ram: &Ram| open_at(ram).shelf().snapshot().unwrap().used().unwrap();
    assert!(used(&ram) > 5_000);
    assert_eq!(used(&new), used(&ram));
}

/// What SPEC 4.5 says of deleted torrents: their bytes can stay in the file, and are gone from a new one.
#[test]
fn a_deleted_name_is_gone_only_from_a_new_file() {
    let holds = |ram: &Ram, name: &str| {
        let bytes = ram.bytes();
        bytes.windows(name.len()).any(|w| w == name.as_bytes())
    };
    let ram = empty();
    let mut store = open_at(&ram);
    let named = |n: u8| {
        let mut r = sift_core::testkit::record(&format!("Wobbegong {n} Zither.mkv"), 5);
        r.hashes = sift_core::record::Hashes::V1(sift_wire::id::InfoHash([n; 20]));
        r
    };
    for n in 0..40 {
        store.add(&named(n), ONCE, NOW).unwrap();
    }
    store.commit().unwrap();
    store.delete(named(7).hashes.key());
    store.commit().unwrap();
    drop(store);
    assert!(holds(&ram, "Wobbegong 8 Zither"));
    // Not a promise, but what happens, and why there is `renew`
    assert!(holds(&ram, "Wobbegong 7 Zither"));
    assert!(holds(&ram, std::str::from_utf8(&[7; 20]).unwrap()));
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    assert!(holds(&new, "Wobbegong 8 Zither"));
    assert!(!holds(&new, "Wobbegong 7 Zither"));
    assert!(!holds(&new, std::str::from_utf8(&[7; 20]).unwrap()));
    assert_eq!(all(&open_at(&new).shelf()).unwrap().there.len(), 39);
}

/// More rows than go into one commit.
#[test]
fn a_long_table_is_copied_whole() {
    let ram = empty();
    let db = open(ram.disk()).unwrap();
    let tx = begin(&db).unwrap();
    {
        let mut table = tx.open_table(CHANGED).unwrap();
        for id in 0..2 * TOGETHER as u64 {
            table.insert(id, id * 3).unwrap();
        }
        let mut meta = tx.open_table(META).unwrap();
        let store = meta.get(META_STORE).unwrap().unwrap().value();
        let (next, change) = (2 * TOGETHER as u64, 6 * TOGETHER as u64);
        meta.insert(META_NEXT, next).unwrap();
        meta.insert(META_CHANGE, change).unwrap();
        meta.insert(META_CHECK, check(store, next, change)).unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
    let new = Ram::default();
    renew(ram.disk(), new.disk()).unwrap();
    let db = open(new.disk()).unwrap();
    let tx = db.begin_read().unwrap();
    let table = tx.open_table(CHANGED).unwrap();
    let rows: Vec<_> = table
        .iter()
        .unwrap()
        .map(|r| r.unwrap().1.value())
        .collect();
    assert!(rows.len() == 2 * TOGETHER && rows.iter().zip(0..).all(|(n, id)| *n == id * 3));
}

/// Each of the tables that lead to torrents alone, and a row that only says of the wrong file that it is the main one.
#[test]
fn each_side_table_is_held_against_the_torrents() {
    fn wrong(work: impl FnOnce(&redb::WriteTransaction)) {
        let ram = store();
        let db = open(ram.disk()).unwrap();
        let tx = db.begin_write().unwrap();
        work(&tx);
        tx.commit().unwrap();
        db.close().unwrap();
        let new = Ram::default();
        assert_eq!(renew(ram.disk(), new.disk()), Ok(Left::default()));
        assert_eq!(all(&open_at(&new).shelf()).unwrap(), model());
    }
    wrong(|tx| {
        let mut hashes = tx.open_table(HASHES).unwrap();
        hashes.insert(&[1; 20], 3).unwrap();
    });
    wrong(|tx| {
        let mut titles = tx.open_table(TITLES).unwrap();
        titles.insert(&with_id(&[1; 16], 3), ()).unwrap();
    });
    wrong(|tx| {
        let mut prints = tx.open_table(PRINTS).unwrap();
        prints.insert(&with_id(&[1; 17], 3), true).unwrap();
    });
    wrong(|tx| {
        let mut prints = tx.open_table(PRINTS).unwrap();
        let (key, main) = {
            let (key, main) = prints.first().unwrap().unwrap();
            (*key.value(), main.value())
        };
        prints.insert(&key, !main).unwrap();
    });
}

#[test]
fn a_panic_while_a_file_is_written_is_damage() {
    #[derive(Debug)]
    struct Panics;
    impl Backend for Panics {
        fn len(&self) -> Result<u64, redb::BackendError> {
            panic!("wanted")
        }
        fn read(&self, _: u64, _: &mut [u8]) -> Result<(), redb::BackendError> {
            unreachable!()
        }
        fn set_len(&self, _: u64) -> Result<(), redb::BackendError> {
            unreachable!()
        }
        fn sync_data(&self) -> Result<(), redb::BackendError> {
            unreachable!()
        }
        fn write(&self, _: u64, _: &[u8]) -> Result<(), redb::BackendError> {
            unreachable!()
        }
    }
    let new = || Ram::default().disk();
    assert_eq!(renew(Box::new(Panics), new()), Err(Fault::Damaged));
    let old = store().disk();
    assert_eq!(renew(old, Box::new(Panics)), Err(Fault::Damaged));
    assert_eq!(make(Box::new(Panics), 1), Err(Fault::Damaged));
}
