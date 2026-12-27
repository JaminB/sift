use super::*;
use crate::{corpus, generate::Shape};

const LOADED: u64 = 3_000;

struct Folder(std::path::PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Opened anew, so that nothing is taken from memory.
fn answers(kind: Kind, at: &Path, questions: &[Query]) -> Vec<(Vec<u64>, Vec<u64>)> {
    let mut db = kind
        .open(at, corpus::dictionary(at.parent().unwrap()).unwrap())
        .unwrap();
    db.check().unwrap();
    let mut search = db.searcher().unwrap();
    questions
        .iter()
        .map(|q| {
            let mut all = search.all(q).unwrap();
            all.sort_unstable();
            let page = search.page(q).unwrap();
            assert_eq!(page.len(), all.len().min(PAGE), "{q:?}");
            assert!(page.iter().all(|id| all.binary_search(id).is_ok()));
            let sorted = matches!(q.class, corpus::Class::Prefix | corpus::Class::Filtered);
            (all, if sorted { page } else { Vec::new() })
        })
        .collect()
}

#[test]
fn both_engines_answer_alike_after_every_kind_of_change() {
    let dir = Folder(std::env::temp_dir().join(format!("sift-engines-{}", std::process::id())));
    let shape = Shape {
        seed: 3,
        count: LOADED,
        unique: 0.05,
        mean: 12.0,
    };
    corpus::make(&dir.0, shape, 0).unwrap();
    let questions = corpus::about(&dir.0).unwrap().queries;
    let items: Vec<_> = corpus::read(&dir.0, 0).unwrap().flatten().collect();
    let sighted: Vec<_> = (0..200)
        .map(|n| Sighting {
            id: n * 7,
            seen: crate::generate::NOW + n,
            swarm: n % 16,
        })
        .collect();
    let gone: Vec<_> = (0..150).map(|n| n * 14).collect();

    let found = Kind::ALL.map(|kind| {
        let at = dir.0.join(kind.name());
        let dictionary = || corpus::dictionary(&dir.0).unwrap();
        let mut db = kind.open(&at, dictionary()).unwrap();
        for some in items.chunks(500) {
            db.add(some).unwrap();
        }
        db.settle().unwrap();
        // Every byte on the disk is some table's or file's, but for a little that is the engine's own
        let rooms: u64 = db.rooms().unwrap().iter().map(|(_, _, room)| room).sum();
        let size = crate::measure::size(&at).unwrap();
        assert!(rooms > size / 4 && rooms <= size, "{rooms} of {size}");
        db.sight(&sighted).unwrap();
        db.delete(&gone).unwrap();
        assert_eq!(db.next().unwrap(), LOADED);
        // Closed with changes the index was never told to commit: the next start has to catch up
        drop(db);
        let changed = answers(kind, &at, &questions);

        let mut db = kind.open(&at, dictionary()).unwrap();
        let mut search = db.searcher().unwrap();
        assert_eq!(search.fetch(&items[0].hash).unwrap(), None);
        assert_eq!(
            search.fetch(&items[7].hash).unwrap(),
            Some(items[7].facts.files)
        );
        drop(search);
        db.compact().unwrap();
        drop(db);
        assert_eq!(answers(kind, &at, &questions), changed);
        changed
    });
    let [sqlite, tantivy] = found;
    assert_eq!(sqlite, tantivy);
    assert!(sqlite.iter().any(|(all, _)| all.len() > PAGE));
    assert!(
        sqlite
            .iter()
            .flat_map(|(all, _)| all)
            .all(|id| !gone.contains(id))
    );
}
