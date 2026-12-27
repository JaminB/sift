use super::*;
use crate::records::{
    Seen,
    tests::{Model, NOW, ONCE, Ram, all, empty, open_at, torrent},
};
use crate::records::{open, testkit::BEFORE};

/// What both fixtures hold.
fn model() -> Model {
    let mut model = Model::default();
    for n in 0..30 {
        model.add(&torrent(n), ONCE, NOW + n);
    }
    model.sight(torrent(3).hashes.key(), ONCE, NOW + 99);
    model.delete(torrent(29).hashes.key());
    model
}

fn store() -> Ram {
    let ram = empty();
    let mut store = open_at(&ram);
    for n in 0..30 {
        store.add(&torrent(n), ONCE, NOW + n).unwrap();
    }
    store
        .sight(torrent(3).hashes.key(), ONCE, NOW + 99)
        .unwrap();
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
const OLD: &[u8] = include_bytes!("tests/schema-0.redb.zst");
const FIRST: &[u8] = include_bytes!("tests/schema-1.redb.zst");

fn unpacked(fixture: &[u8]) -> Ram {
    Ram::of(zstd::bulk::decompress(fixture, 64 << 20).unwrap())
}

#[test]
#[ignore = "writes the fixtures"]
fn made_anew() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/records/renew/tests");
    let write = |name: &str, ram: &Ram| {
        std::fs::write(
            dir.join(name),
            zstd::bulk::compress(&ram.bytes(), 19).unwrap(),
        )
        .unwrap();
    };
    let ram = store();
    write("schema-1.redb.zst", &ram);
    before(&ram);
    write("schema-0.redb.zst", &ram);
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
    renew(old.disk(), new.disk()).unwrap();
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

#[test]
fn damage_does_not_get_into_a_new_file() {
    for table in [RECORDS, LISTS, SEEN] {
        let ram = store();
        let db = open(ram.disk()).unwrap();
        let tx = begin(&db).unwrap();
        {
            let mut table = tx.open_table(table).unwrap();
            let mut row = table.get(4).unwrap().unwrap().value().to_vec();
            row[2] ^= 1;
            table.insert(4, &row[..]).unwrap();
        }
        tx.commit().unwrap();
        db.close().unwrap();
        assert_eq!(
            renew(ram.disk(), Ram::default().disk()),
            Err(Fault::Damaged)
        );
    }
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
