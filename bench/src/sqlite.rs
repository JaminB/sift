//! SQLite with FTS5, in one file.
//!
//! What was chosen, and why:
//! * **WAL, `synchronous=FULL`:** a commit is on the disk when it returns, as redb and Tantivy have it. `NORMAL` is faster
//!   and may lose commits at a power cut, so it would compare two different promises.
//! * **Pages of 4 KiB.** With 8 and 16 KiB the file was as big and questions took as long, but a small commit wrote half as
//!   much again and two and a half times as much (100,000 torrents). A checkpoint after 32 MiB of WAL instead of 4, so
//!   that a page changed often is written once.
//! * **64 MiB of page cache and 32 MiB for FTS5's own table of new words:** together what redb's cache and Tantivy's writer
//!   get. Readers map the file, as Tantivy does.
//! * **A contentless FTS5 table** (`content=''`, `contentless_delete=1`): the text is in the record already.
//! * **Tokenizer `ascii`:** the text comes split into words, as for Tantivy, and this one splits at the spaces and does
//!   nothing else. `trigram` would search parts of words, which nobody asked for, for several times the size.
//! * **`detail=full`:** the setting is for the whole table. Without positions there are no phrases, and without them a
//!   contentless table has no `bm25` either. Paths therefore get positions they do not need, once per word.
//! * **Two plans for lists by date:** FTS5 gives its matches in the order of ids, and SQLite cannot know how many there
//!   are. With few matches all are looked up and sorted; with many, the index on `seen` is walked and each torrent asked for.
//! * **Rows** in the order of the ids, all lookups by a hash or key in tables `WITHOUT ROWID`, entered in their order.

use crate::{
    R,
    corpus::{Class, Dictionary, Item, Query, Unzip, name_and_keys, paths},
    engine::{Engine, NAME_WEIGHT, PAGE, Room, Search, Sighting},
    generate::{DAY, NOW},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// More matches than this, and walking the dates is quicker than looking every match up.
const MANY: i64 = 5_000;

pub struct Sqlite {
    db: Connection,
    path: PathBuf,
    dictionary: Dictionary,
}

fn pages() -> u32 {
    crate::knob("SQLITE_PAGE", 4096)
}

impl Sqlite {
    pub fn open(dir: &Path, dictionary: Dictionary) -> R<Self> {
        let path = dir.join("sift.sqlite");
        let db = Connection::open(&path)?;
        db.pragma_update(None, "page_size", pages())?;
        db.pragma_update(None, "journal_mode", "wal")?;
        db.pragma_update(None, "synchronous", "full")?;
        db.pragma_update(None, "cache_size", -(64 << 10))?;
        db.pragma_update(
            None,
            "wal_autocheckpoint",
            (crate::knob("SQLITE_WAL_MIB", 32) << 20) / pages(),
        )?;
        db.pragma_update(None, "journal_size_limit", 32 << 20)?;
        db.set_prepared_statement_cache_capacity(64);
        db.execute_batch(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS hashes (hash BLOB PRIMARY KEY, id INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY, record BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS lists (id INTEGER PRIMARY KEY, files BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS keys (key BLOB, id INTEGER, PRIMARY KEY (key, id)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS facts (id INTEGER PRIMARY KEY, size INTEGER, files INTEGER, first INTEGER,
                 seen INTEGER, kind INTEGER, risk INTEGER, swarm INTEGER);
             CREATE INDEX IF NOT EXISTS by_seen ON facts (seen);
             CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5 (names, paths, content='', contentless_delete=1,
                 tokenize='ascii', detail='full');
             INSERT INTO words (words, rank) VALUES ('hashsize', 33554432);
             COMMIT;",
        )?;
        db.execute(
            "INSERT INTO words (words, rank) VALUES ('automerge', ?)",
            [crate::knob("SQLITE_AUTOMERGE", 4)],
        )?;
        Ok(Self {
            db,
            path,
            dictionary,
        })
    }
}

impl Engine for Sqlite {
    fn next(&self) -> R<u64> {
        let last: Option<i64> = self
            .db
            .query_row("SELECT max(id) FROM records", [], |r| r.get(0))?;
        Ok(last.map_or(0, |n| n as u64 + 1))
    }

    fn add(&mut self, items: &[Item]) -> R<()> {
        let tx = self.db.transaction()?;
        {
            let mut by_hash: Vec<_> = items.iter().map(|i| (&i.hash, i.id)).collect();
            by_hash.sort_unstable();
            let mut keys: Vec<_> = items
                .iter()
                .flat_map(|i| i.keys.iter().map(|k| (k, i.id)))
                .collect();
            keys.sort_unstable();
            let mut hashes = tx.prepare_cached("INSERT INTO hashes VALUES (?, ?)")?;
            for (hash, id) in by_hash {
                hashes.execute(params![hash.as_slice(), id as i64])?;
            }
            let mut insert = tx.prepare_cached("INSERT INTO keys VALUES (?, ?)")?;
            for (key, id) in keys {
                insert.execute(params![key.as_slice(), id as i64])?;
            }
            let mut records = tx.prepare_cached("INSERT INTO records VALUES (?, ?)")?;
            let mut lists = tx.prepare_cached("INSERT INTO lists VALUES (?, ?)")?;
            let mut facts =
                tx.prepare_cached("INSERT INTO facts VALUES (?, ?, ?, ?, ?, ?, ?, ?)")?;
            let mut words =
                tx.prepare_cached("INSERT INTO words (rowid, names, paths) VALUES (?, ?, ?)")?;
            for i in items {
                let id = i.id as i64;
                records.execute(params![id, i.record])?;
                lists.execute(params![id, i.files])?;
                let [a, b, c, d, e, f, g] = i.facts.all().map(|n| n as i64);
                facts.execute(params![id, a, b, c, d, e, f, g])?;
                words.execute(params![id, i.names, i.paths])?;
            }
        }
        Ok(tx.commit()?)
    }

    fn index(&mut self) -> R<()> {
        Ok(())
    }

    fn settle(&mut self) -> R<()> {
        self.db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    fn compact(&mut self) -> R<()> {
        self.purge()?;
        self.db.execute_batch("VACUUM")?;
        self.settle()
    }

    fn sight(&mut self, these: &[Sighting]) -> R<()> {
        let tx = self.db.transaction()?;
        {
            let mut update =
                tx.prepare_cached("UPDATE facts SET seen = ?, swarm = ? WHERE id = ?")?;
            for s in these {
                update.execute(params![s.seen as i64, s.swarm as i64, s.id as i64])?;
            }
        }
        Ok(tx.commit()?)
    }

    fn delete(&mut self, ids: &[u64]) -> R<()> {
        let tx = self.db.transaction()?;
        for id in ids {
            let id = *id as i64;
            let record: Vec<u8> = tx
                .prepare_cached("SELECT record FROM records WHERE id = ?")?
                .query_row([id], |r| r.get(0))?;
            for key in name_and_keys(&record).1 {
                tx.prepare_cached("DELETE FROM keys WHERE key = ? AND id = ?")?
                    .execute(params![key.as_slice(), id])?;
            }
            let hash = crate::corpus::hash(&record);
            tx.prepare_cached("DELETE FROM hashes WHERE hash = ?")?
                .execute([hash.as_slice()])?;
            for from in ["records", "lists", "facts"] {
                tx.prepare_cached(&format!("DELETE FROM {from} WHERE id = ?"))?
                    .execute([id])?;
            }
            tx.prepare_cached("DELETE FROM words WHERE rowid = ?")?
                .execute([id])?;
        }
        Ok(tx.commit()?)
    }

    fn purge(&mut self) -> R<()> {
        self.db
            .execute_batch("INSERT INTO words (words) VALUES ('optimize')")?;
        self.settle()
    }

    fn searcher(&self) -> R<Box<dyn Search + Send>> {
        let db = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.pragma_update(None, "cache_size", -(16 << 10))?;
        db.pragma_update(None, "mmap_size", 1_i64 << 40)?;
        db.set_prepared_statement_cache_capacity(64);
        Ok(Box::new(Searcher {
            db,
            unzip: self.dictionary.unzip()?,
        }))
    }

    fn rooms(&self) -> R<Vec<Room>> {
        let mut all = self.db.prepare(
            "SELECT name, sum(payload), sum(pgsize) FROM dbstat GROUP BY name ORDER BY 3 DESC",
        )?;
        let all = all.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        Ok(all.collect::<Result<_, _>>()?)
    }

    fn numbers(&self, from: u64) -> R<BTreeMap<u64, (u64, u64)>> {
        let mut all = self
            .db
            .prepare("SELECT id, seen, swarm FROM facts WHERE id >= ?")?;
        let all = all.query_map([from as i64], |r| {
            let [id, seen, swarm] = [r.get(0)?, r.get(1)?, r.get(2)?].map(|n: i64| n as u64);
            Ok((id, (seen, swarm)))
        })?;
        Ok(all.collect::<Result<_, _>>()?)
    }

    fn check(&mut self) -> R<()> {
        let said: String = self
            .db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if said != "ok" {
            return Err(said.into());
        }
        // The numbers a search sorts by are the store's own here, so there is nothing to compare them with
        for other in [
            "SELECT id FROM lists",
            "SELECT id FROM facts",
            "SELECT id FROM words_docsize",
            "SELECT id FROM hashes",
        ] {
            for (a, b) in [
                ("SELECT id FROM records", other),
                (other, "SELECT id FROM records"),
            ] {
                let more = format!("SELECT count(*) FROM ({a} EXCEPT {b})");
                if self.db.query_row(&more, [], |r| r.get::<_, i64>(0))? != 0 {
                    return Err(format!("not the same torrents: {a}, {b}").into());
                }
            }
        }
        let mut hashes = self.db.prepare("SELECT id FROM hashes WHERE hash = ?")?;
        let mut keyed = self
            .db
            .prepare("SELECT count(*) FROM keys WHERE key = ? AND id = ?")?;
        let mut records = self.db.prepare("SELECT id, record FROM records")?;
        let mut records = records.query([])?;
        let (mut torrents, mut keys) = (0, 0);
        while let Some(row) = records.next()? {
            let (id, record): (i64, Vec<u8>) = (row.get(0)?, row.get(1)?);
            let hash = crate::corpus::hash(&record);
            if hashes.query_row([hash.as_slice()], |r| r.get::<_, i64>(0))? != id {
                return Err("a hash leads to another torrent".into());
            }
            for key in name_and_keys(&record).1 {
                let n: i64 = keyed.query_row(params![key.as_slice(), id], |r| r.get(0))?;
                if n != 1 {
                    return Err("a key is missing".into());
                }
                keys += 1;
            }
            torrents += 1;
        }
        for (table, count) in [("hashes", torrents), ("keys", keys)] {
            let all = format!("SELECT count(*) FROM {table}");
            if self.db.query_row(&all, [], |r| r.get::<_, i64>(0))? != count {
                return Err(format!("{table} has more than the torrents do").into());
            }
        }
        Ok(())
    }
}

struct Searcher {
    db: Connection,
    unzip: Unzip,
}

/// Every word in quotes, so that none is read as syntax.
pub fn matching(q: &Query) -> String {
    match q.class {
        Class::Phrase => format!("names : \"{}\"", q.words.join(" ")),
        Class::Prefix => format!("\"{}\" *", q.words[0]),
        _ => q.words.iter().map(|w| format!("\"{w}\" ")).collect(),
    }
}

impl Searcher {
    fn ids(&self, sql: &str, args: impl rusqlite::Params) -> R<Vec<u64>> {
        let mut stmt = self.db.prepare_cached(sql)?;
        let ids = stmt.query_map(args, |r| Ok(r.get::<_, i64>(0)? as u64))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }

    fn records(&self, ids: Vec<u64>) -> R<Vec<u64>> {
        let mut stmt = self
            .db
            .prepare_cached("SELECT record FROM records WHERE id = ?")?;
        for id in &ids {
            let record: Vec<u8> = stmt.query_row([*id as i64], |r| r.get(0))?;
            std::hint::black_box(record);
        }
        Ok(ids)
    }

    fn newest(&self, q: &Query) -> R<Vec<u64>> {
        let text = matching(q);
        let hits: i64 = self
            .db
            .prepare_cached(
                "SELECT count(*) FROM (SELECT 1 FROM words WHERE words MATCH ? LIMIT ?)",
            )?
            .query_row(params![text, MANY], |r| r.get(0))?;
        // A prefix is put together anew from all its words for each torrent asked for, so never by date
        let sql = if hits < MANY || q.class == Class::Prefix {
            "SELECT f.id FROM words w CROSS JOIN facts f ON f.id = w.rowid
             WHERE w.words MATCH ?1 AND f.size > ?2 AND f.first < ?3 ORDER BY f.seen DESC, f.id DESC LIMIT ?4"
        } else {
            "SELECT f.id FROM facts f INDEXED BY by_seen CROSS JOIN words w ON w.rowid = f.id
             WHERE w.words MATCH ?1 AND f.size > ?2 AND f.first < ?3 ORDER BY f.seen DESC, f.id DESC LIMIT ?4"
        };
        self.ids(
            sql,
            params![text, q.larger as i64, q.before as i64, PAGE as i64],
        )
    }
}

impl Search for Searcher {
    fn page(&mut self, q: &Query) -> R<Vec<u64>> {
        let ids = match q.class {
            Class::Prefix | Class::Filtered => self.newest(q)?,
            // As `engine::boost`. bm25 is negative, the best the lowest
            _ => self.ids(
                "SELECT w.rowid FROM words w CROSS JOIN facts f ON f.id = w.rowid WHERE w.words MATCH ?1
                 ORDER BY bm25(words, ?2, 1.0)
                     * (1.0 + 0.01 * min(f.swarm, 15) + 0.01 * max(0, 10 - (?3 - f.seen) / ?4)) LIMIT ?5",
                params![matching(q), NAME_WEIGHT, NOW as i64, DAY as i64, PAGE as i64],
            )?,
        };
        self.records(ids)
    }

    fn plain(&mut self, q: &Query) -> R<Vec<u64>> {
        // `rank` lets FTS5 sort by itself, which is its quickest way
        let weights = format!("bm25({NAME_WEIGHT:.1}, 1.0)");
        let ids = self.ids(
            "SELECT rowid FROM words WHERE words MATCH ? AND rank MATCH ? ORDER BY rank LIMIT ?",
            params![matching(q), weights, PAGE as i64],
        )?;
        self.records(ids)
    }

    fn all(&mut self, q: &Query) -> R<Vec<u64>> {
        self.ids(
            "SELECT f.id FROM words w CROSS JOIN facts f ON f.id = w.rowid
             WHERE w.words MATCH ? AND f.size > ? AND f.first < ?",
            params![
                matching(q),
                q.larger as i64 - i64::from(q.larger == 0),
                q.before as i64
            ],
        )
    }

    fn fetch(&mut self, hash: &[u8; 20]) -> R<Option<u64>> {
        let found: Option<(Vec<u8>, Vec<u8>, i64)> = self
            .db
            .prepare_cached(
                "SELECT r.record, l.files, f.size FROM hashes h JOIN records r USING (id) JOIN lists l USING (id)
                 JOIN facts f USING (id) WHERE h.hash = ?",
            )?
            .query_row([hash.as_slice()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((record, files, size)) = found else {
            return Ok(None);
        };
        std::hint::black_box((record, size));
        Ok(Some(paths(&(self.unzip)(&files)?).count() as u64))
    }
}
