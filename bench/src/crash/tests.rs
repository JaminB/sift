use super::*;
use crate::{
    corpus,
    engine::{Engine, Kind},
    generate::Shape,
};
use std::path::PathBuf;

const COUNT: u64 = 3_000;

type Skip = fn(&Step) -> bool;

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn folder(name: &str) -> Folder {
    let dir = Folder(std::env::temp_dir().join(format!("sift-{name}-{}", std::process::id())));
    let shape = Shape {
        seed: 9,
        count: COUNT,
        unique: 0.05,
        mean: 5.0,
    };
    corpus::make(&dir.0, shape, 0).unwrap();
    dir
}

/// Steps on a new store, all but what `skip` says, then closed without the index having been told.
fn worked(dir: &Folder, kind: Kind, steps: u64, skip: Skip) -> PathBuf {
    let db_dir = dir.0.join(kind.name());
    let mut db = open(dir, kind);
    let place = place(dir, &db_dir, kind);
    let mut work = Work::new(0, place.batches(0, u64::MAX, FEW).unwrap());
    for _ in 0..steps {
        match work.next().unwrap() {
            step if skip(&step) => {}
            Step::Add(items) => db.add(&items).unwrap(),
            Step::Sight(these) => db.sight(&these).unwrap(),
            Step::Delete(ids) => db.delete(&ids).unwrap(),
        }
    }
    db_dir.clone()
}

fn open(dir: &Folder, kind: Kind) -> Box<dyn Engine> {
    kind.open(
        &dir.0.join(kind.name()),
        corpus::dictionary(&dir.0).unwrap(),
    )
    .unwrap()
}

fn place<'p>(dir: &'p Folder, db: &'p std::path::Path, kind: Kind) -> Place<'p> {
    Place {
        corpus: &dir.0,
        db,
        kind,
        count: COUNT,
        floor: 0,
        long: Duration::ZERO,
        compact: false,
    }
}

#[test]
fn every_kind_of_step_is_compared() {
    let dir = folder("steps");
    let lost: [(Skip, bool); 3] = [
        (|_| false, true),
        (|s| matches!(s, Step::Sight(_)), false),
        (|s| matches!(s, Step::Delete(_)), false),
    ];
    for kind in Kind::ALL {
        for (skip, good) in lost {
            let db = worked(&dir, kind, 20, skip);
            let place = place(&dir, &db, kind);
            // All steps told, or all but the last, but no fewer and no more
            for (steps, near) in [(20, true), (19, true), (18, false), (21, false)] {
                let found = recover(&place, Said { from: 0, steps });
                assert_eq!(found.is_ok(), good && near, "{kind:?} {steps}");
            }
            std::fs::remove_dir_all(&db).unwrap();
        }
    }
}

#[test]
fn the_steps_follow_from_where_they_began() {
    let dir = folder("repeat");
    let after = |from, steps| {
        let place = place(&dir, &dir.0, Kind::Sqlite);
        let mut work = Work::new(from, place.batches(from, u64::MAX, FEW).unwrap());
        for _ in 0..steps {
            work.next().unwrap();
        }
        work.there
    };
    assert_eq!(after(50, 30), after(50, 30));
    assert_eq!(after(50, 3).len(), 23);
    let there = after(50, 30);
    assert!(there.values().any(|(seen, _)| *seen > NOW));
    assert!(there.contains_key(&(50 + 10 * FEW as u64 - 1)));
}
