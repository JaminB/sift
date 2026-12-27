//! SQLite otherwise: other tables for the words, and other ways to ask. None is a fair candidate by itself, since each
//! gives something up, but together they say what the result does not depend on.
//!
//! * **Two tables**, one for names with positions and one for paths without, as SPEC 8.6 wants it. FTS5 has the setting for
//!   a whole table only. A word may then be in the one and another in the other, so a question of several words becomes
//!   one over both tables, which is not timed here.
//! * **The lift in memory:** what seeders and the last sighting add to a score, in a list and not in the table `facts`.
//! * **`columnsize=0`:** FTS5 then keeps no lengths of texts, so its bm25 cannot tell a short name from a long one. That is
//!   another order than the one of SPEC 8.7.
//! * **A bare count** of the matches, which puts nothing in order: no way to ask FTS5 can be quicker.

use crate::{
    R,
    corpus::{self, Class, Query},
    engine::{Kind, NAME_WEIGHT, PAGE, boost},
    measure,
    parts::{Place, of_class, rounds},
    sqlite::matching,
};
use rusqlite::{Connection, functions::FunctionFlags, params};

const TABLES: &str = "PRAGMA synchronous = off;
    CREATE VIRTUAL TABLE both USING fts5 (names, paths, content='', tokenize='ascii', detail='full');
    CREATE VIRTUAL TABLE short USING fts5 (names, paths, content='', tokenize='ascii', detail='full', columnsize=0);
    CREATE VIRTUAL TABLE only_names USING fts5 (names, content='', tokenize='ascii', detail='full');
    CREATE VIRTUAL TABLE only_paths USING fts5 (paths, content='', tokenize='ascii', detail='none');";

/// Both engines must be loaded.
pub fn variants(p: &Place) -> R<()> {
    let queries = corpus::about(p.corpus)?.queries;
    for when in ["as loaded", "its index merged into one"] {
        for kind in Kind::ALL {
            let dir = p.db.join(kind.name());
            let mut db = kind.open(&dir, corpus::dictionary(p.corpus)?)?;
            if when != "as loaded" {
                db.purge()?;
            }
            let mut search = db.searcher()?;
            for class in Class::ALL {
                let t = rounds(p.long, of_class(&queries, class), |q| search.page(q))?;
                println!("{} {when}, {class:?}: {:.3} ms", kind.name(), t.p50);
            }
        }
    }

    let file = p.db.join("variants.sqlite");
    if file.exists() {
        std::fs::remove_file(&file)?;
    }
    let mut db = Connection::open(&file)?;
    db.execute_batch(TABLES)?;
    let mut lifts = Vec::new();
    for batch in p.batches(0, p.count, 20_000)? {
        measure::room(p.db, p.floor)?;
        let tx = db.transaction()?;
        for i in &batch {
            let id = i.id as i64;
            for table in ["both", "short"] {
                let sql = format!("INSERT INTO {table} (rowid, names, paths) VALUES (?, ?, ?)");
                tx.prepare_cached(&sql)?
                    .execute(params![id, i.names, i.paths])?;
            }
            for (column, text) in [("names", &i.names), ("paths", &i.paths)] {
                let sql = format!("INSERT INTO only_{column} (rowid, {column}) VALUES (?, ?)");
                tx.prepare_cached(&sql)?.execute(params![id, text])?;
            }
            lifts.push(f64::from(boost(i.facts.seen, i.facts.swarm)));
        }
        tx.commit()?;
    }
    for table in ["both", "short", "only_names", "only_paths"] {
        db.execute_batch(&format!(
            "INSERT INTO {table} ({table}) VALUES ('optimize')"
        ))?;
        let size: i64 = db.query_row(
            "SELECT sum(pgsize) FROM dbstat WHERE name GLOB ?",
            [format!("{table}_*")],
            |r| r.get(0),
        )?;
        let each = size as f64 / p.count as f64;
        println!("table {table}, merged: {each:.0} bytes a torrent");
    }

    db.pragma_update(None, "cache_size", -(16 << 10))?;
    db.pragma_update(None, "mmap_size", 1_i64 << 40)?;
    let flags = FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_UTF8;
    db.create_scalar_function("lift", 1, flags, move |c| {
        Ok(lifts[c.get::<i64>(0)? as usize])
    })?;
    let page = |table: &str| {
        format!(
            "SELECT rowid FROM {table} WHERE {table} MATCH ? \
             ORDER BY bm25({table}, {NAME_WEIGHT:.1}, 1.0) * lift(rowid) LIMIT {PAGE}"
        )
    };
    for (name, sql) in [
        ("lift in memory", page("both")),
        ("lift in memory, columnsize=0", page("short")),
        (
            "bare count",
            "SELECT count(*) FROM both WHERE both MATCH ?".to_owned(),
        ),
    ] {
        for class in [Class::Selective, Class::Common, Class::CommonPair] {
            let ask = |q: &Query| {
                let mut asked = db.prepare_cached(&sql)?;
                let found = asked.query_map([matching(q)], |r| r.get::<_, i64>(0))?;
                found.map(|id| Ok(id? as u64)).collect()
            };
            let t = rounds(p.long, of_class(&queries, class), ask)?;
            println!("sqlite, {name}, {class:?}: {:.3} ms", t.p50);
        }
    }
    drop(db);
    Ok(std::fs::remove_file(&file)?)
}
