//! redb as the store of record and Tantivy as the index beside it.
//!
//! What was chosen, and why:
//! * **redb** commits with `Durability::Immediate`, its default: on the disk when it returns. 32 MiB of cache instead of
//!   its 1 GiB. The numbers a search sorts by are in a table of their own, so that a new sighting writes a few bytes.
//! * **Quick repair** is on: redb writes down with each commit which pages are free. Without it, it reads the whole file
//!   after a kill before it opens.
//! * **Tantivy** syncs its files at each commit by itself. One thread with 64 MiB, the figure of SPEC 8.6: two that shared it
//!   made more and smaller segments for more CPU time (100,000 torrents).
//! * **Only the id and the numbers are kept in the index**, as columns; no text is stored there. Names have positions,
//!   paths only say whether a word is there.
//! * **The default merge policy**, but segments with a fifth of their torrents deleted are merged too.
//! * **The store commits first.** The index notes how far it got, and the store keeps a list of what changed since: after a
//!   kill the index catches up from there. SQLite needs none of this, so what it costs is measured with the rest.
//! * **A sighting is a delete and an insert of the whole torrent**, since Tantivy cannot change a column. Its text is
//!   made again from the store.

use crate::{
    R,
    corpus::{Class, Dictionary, Facts, Item, Key, Query, Unzip, hash, name_and_keys, paths},
    engine::{Engine, NAME_WEIGHT, PAGE, Room, Search, Sighting, boost},
    generate::searched,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::{
    collections::BTreeMap,
    ops::Bound,
    path::{Path, PathBuf},
    sync::Arc,
};
use tantivy::{
    DocAddress, Index, IndexReader, IndexWriter, Order, ReloadPolicy, Score, SegmentReader,
    TantivyDocument, Term,
    collector::{DocSetCollector, TopDocs, sort_key::SortByStaticFastValue},
    merge_policy::LogMergePolicy,
    query::{
        BooleanQuery, BoostQuery, InvertedIndexRangeQuery, Occur, PhraseQuery, Query as Asked,
        RangeQuery, TermQuery,
    },
    schema::{FAST, Field, INDEXED, IndexRecordOption, Schema, TextFieldIndexing, TextOptions},
};

const HASHES: TableDefinition<&[u8; 20], u64> = TableDefinition::new("hashes");
const RECORDS: TableDefinition<u64, &[u8]> = TableDefinition::new("records");
const LISTS: TableDefinition<u64, &[u8]> = TableDefinition::new("lists");
const KEYS: TableDefinition<(&Key, u64), ()> = TableDefinition::new("keys");
const FACTS: TableDefinition<u64, &[u8]> = TableDefinition::new("facts");
/// Torrents changed or deleted, by the number of the change, until the index has them.
const CHANGES: TableDefinition<u64, u64> = TableDefinition::new("changes");

#[derive(Clone, Copy)]
struct Fields {
    id: Field,
    names: Field,
    paths: Field,
    facts: [Field; 7],
}

fn schema() -> (Schema, Fields) {
    let text = |record| {
        TextOptions::default().set_indexing_options(
            TextFieldIndexing::default()
                .set_tokenizer("whitespace")
                .set_index_option(record),
        )
    };
    let mut b = Schema::builder();
    let fields = Fields {
        id: b.add_u64_field("id", INDEXED | FAST),
        names: b.add_text_field("names", text(IndexRecordOption::WithFreqsAndPositions)),
        paths: b.add_text_field("paths", text(IndexRecordOption::Basic)),
        facts: Facts::NAMES.map(|n| b.add_u64_field(n, FAST)),
    };
    (b.build(), fields)
}

pub struct Tantive {
    db: Arc<Database>,
    index: Index,
    path: PathBuf,
    writer: Option<IndexWriter>,
    reader: IndexReader,
    fields: Fields,
    dictionary: Dictionary,
    /// The next id and the next change, as the store has them.
    next: u64,
    change: u64,
}

fn mib(name: &str, usual: u32) -> usize {
    (crate::knob(name, usual) as usize) << 20
}

fn quick_repair() -> bool {
    crate::knob("REDB_QUICK_REPAIR", 1) == 1
}

fn writer(index: &Index) -> R<IndexWriter> {
    let threads = crate::knob("TANTIVY_THREADS", 1) as usize;
    let writer = index.writer_with_num_threads(threads, mib("TANTIVY_MIB", 64))?;
    let mut policy = LogMergePolicy::default();
    policy.set_del_docs_ratio_before_merge(0.2);
    writer.set_merge_policy(Box::new(policy));
    Ok(writer)
}

impl Tantive {
    pub fn open(dir: &Path, dictionary: Dictionary) -> R<Self> {
        let db = Database::builder()
            .set_cache_size(mib("REDB_MIB", 32))
            .create(dir.join("store.redb"))?;
        let mut tx = db.begin_write()?;
        tx.set_quick_repair(quick_repair());
        let next = tx
            .open_table(RECORDS)?
            .last()?
            .map_or(0, |(id, _)| id.value() + 1);
        let last = tx.open_table(CHANGES)?.last()?.map(|(n, _)| n.value());
        tx.open_table(HASHES)?;
        tx.open_table(LISTS)?;
        tx.open_table(KEYS)?;
        tx.open_table(FACTS)?;
        tx.commit()?;

        let at = dir.join("index");
        std::fs::create_dir_all(&at)?;
        let (schema, fields) = schema();
        let index = Index::open_or_create(tantivy::directory::MmapDirectory::open(&at)?, schema)?;
        // How far the index got: the next id and the next change
        let (had, change) = match index.load_metas()?.payload {
            Some(p) => {
                let (a, b) = p.split_once(' ').ok_or("a payload of ours")?;
                (a.parse::<u64>()?, b.parse::<u64>()?)
            }
            None => (0, 0),
        };
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let mut all = Self {
            db: Arc::new(db),
            path: dir.to_owned(),
            writer: Some(writer(&index)?),
            index,
            reader,
            fields,
            dictionary,
            next,
            change: last.map_or(change, |n| n + 1).max(change),
        };
        all.catch_up(had, change)?;
        Ok(all)
    }

    fn write(&self) -> R<redb::WriteTransaction> {
        let mut tx = self.db.begin_write()?;
        tx.set_quick_repair(quick_repair());
        Ok(tx)
    }

    fn catch_up(&mut self, had: u64, change: u64) -> R<()> {
        let read = self.db.begin_read()?;
        let mut again: Vec<u64> = Vec::new();
        for entry in read.open_table(CHANGES)?.range(change..)? {
            again.push(entry?.1.value());
        }
        // One that is newer than the index as a whole comes with the rest
        again.retain(|id| *id < had);
        again.sort_unstable();
        again.dedup();
        if again.is_empty() && had == self.next {
            return Ok(());
        }
        again.extend(had..self.next);
        self.write_again(&again)?;
        self.index()
    }

    fn writer(&self) -> &IndexWriter {
        self.writer.as_ref().expect("only settling is without one")
    }

    fn document(&self, id: u64, names: &str, paths: &str, facts: &Facts) -> TantivyDocument {
        let f = &self.fields;
        let mut doc = TantivyDocument::default();
        doc.add_u64(f.id, id);
        doc.add_text(f.names, names);
        doc.add_text(f.paths, paths);
        for (field, n) in f.facts.iter().zip(facts.all()) {
            doc.add_u64(*field, n);
        }
        doc
    }

    /// Puts these into the index as the store has them now, or takes them out if it has them no more.
    fn write_again(&mut self, ids: &[u64]) -> R<()> {
        let read = self.db.begin_read()?;
        let (records, lists) = (read.open_table(RECORDS)?, read.open_table(LISTS)?);
        let facts = read.open_table(FACTS)?;
        let mut unzip = self.dictionary.unzip()?;
        for id in ids {
            self.writer()
                .delete_term(Term::from_field_u64(self.fields.id, *id));
            let (Some(record), Some(list), Some(facts)) =
                (records.get(id)?, lists.get(id)?, facts.get(id)?)
            else {
                continue;
            };
            let list = unzip(list.value())?;
            let (names, others) = searched(name_and_keys(record.value()).0, paths(&list));
            let facts = Facts::unpack(facts.value());
            self.writer()
                .add_document(self.document(*id, &names, &others, &facts))?;
        }
        Ok(())
    }

    /// Notes the changes in the same commit as the changes themselves, and forgets those the index has.
    fn note(&mut self, tx: &redb::WriteTransaction, ids: impl Iterator<Item = u64>) -> R<()> {
        let mut changes = tx.open_table(CHANGES)?;
        for id in ids {
            changes.insert(self.change, id)?;
            self.change += 1;
        }
        Ok(())
    }
}

impl Engine for Tantive {
    fn next(&self) -> R<u64> {
        Ok(self.next)
    }

    fn add(&mut self, items: &[Item]) -> R<()> {
        let tx = self.write()?;
        {
            let mut by_hash: Vec<_> = items.iter().map(|i| (&i.hash, i.id)).collect();
            by_hash.sort_unstable();
            let mut keys: Vec<_> = items
                .iter()
                .flat_map(|i| i.keys.iter().map(|k| (k, i.id)))
                .collect();
            keys.sort_unstable();
            let mut table = tx.open_table(HASHES)?;
            for (hash, id) in by_hash {
                table.insert(hash, id)?;
            }
            let mut table = tx.open_table(KEYS)?;
            for key in keys {
                table.insert(key, ())?;
            }
            let mut records = tx.open_table(RECORDS)?;
            for i in items {
                records.insert(i.id, i.record.as_slice())?;
            }
            let mut lists = tx.open_table(LISTS)?;
            for i in items {
                lists.insert(i.id, i.files.as_slice())?;
            }
            let mut facts = tx.open_table(FACTS)?;
            for i in items {
                facts.insert(i.id, i.facts.pack().as_slice())?;
            }
        }
        tx.commit()?;
        for i in items {
            self.writer()
                .add_document(self.document(i.id, &i.names, &i.paths, &i.facts))?;
            self.next = i.id + 1;
        }
        Ok(())
    }

    fn index(&mut self) -> R<()> {
        let done = format!("{} {}", self.next, self.change);
        let writer = self.writer.as_mut().expect("only settling is without one");
        let mut commit = writer.prepare_commit()?;
        commit.set_payload(&done);
        commit.commit()?;
        self.reader.reload()?;
        // Without a commit of its own when there is nothing to forget
        if self.db.begin_read()?.open_table(CHANGES)?.is_empty()? {
            return Ok(());
        }
        let tx = self.write()?;
        tx.open_table(CHANGES)?.retain(|_, _| false)?;
        Ok(tx.commit()?)
    }

    fn settle(&mut self) -> R<()> {
        self.index()?;
        self.writer
            .take()
            .expect("there but here")
            .wait_merging_threads()?;
        self.writer = Some(writer(&self.index)?);
        self.writer().garbage_collect_files().wait()?;
        Ok(self.reader.reload()?)
    }

    fn compact(&mut self) -> R<()> {
        self.purge()?;
        let db = Arc::get_mut(&mut self.db).ok_or("a searcher is still open")?;
        while db.compact(redb::CompactionMode::Maximum)? {}
        Ok(())
    }

    fn sight(&mut self, these: &[Sighting]) -> R<()> {
        let tx = self.write()?;
        {
            let mut table = tx.open_table(FACTS)?;
            for s in these {
                let mut facts = Facts::unpack(table.get(s.id)?.ok_or("unknown id")?.value());
                (facts.seen, facts.swarm) = (s.seen, s.swarm);
                table.insert(s.id, facts.pack().as_slice())?;
            }
        }
        self.note(&tx, these.iter().map(|s| s.id))?;
        tx.commit()?;
        self.write_again(&these.iter().map(|s| s.id).collect::<Vec<_>>())
    }

    fn delete(&mut self, ids: &[u64]) -> R<()> {
        let tx = self.write()?;
        {
            let mut keys = tx.open_table(KEYS)?;
            let mut hashes = tx.open_table(HASHES)?;
            let mut records = tx.open_table(RECORDS)?;
            let mut lists = tx.open_table(LISTS)?;
            let mut facts = tx.open_table(FACTS)?;
            for id in ids {
                let record = records.remove(id)?.ok_or("unknown id")?;
                for key in name_and_keys(record.value()).1 {
                    keys.remove((key, *id))?;
                }
                hashes.remove(hash(record.value()))?;
                lists.remove(id)?;
                facts.remove(id)?;
            }
        }
        self.note(&tx, ids.iter().copied())?;
        tx.commit()?;
        for id in ids {
            self.writer()
                .delete_term(Term::from_field_u64(self.fields.id, *id));
        }
        Ok(())
    }

    fn purge(&mut self) -> R<()> {
        self.settle()?;
        let old = self.index.searchable_segment_ids()?;
        if !old.is_empty() {
            self.writer
                .as_mut()
                .expect("just made")
                .merge(&old)
                .wait()?;
        }
        self.settle()
    }

    fn searcher(&self) -> R<Box<dyn Search + Send>> {
        Ok(Box::new(Searcher {
            db: self.db.clone(),
            reader: self.reader.clone(),
            fields: self.fields,
            unzip: self.dictionary.unzip()?,
        }))
    }

    fn rooms(&self) -> R<Vec<Room>> {
        let read = self.db.begin_read()?;
        let mut all: Vec<Room> = Vec::new();
        let mut add = |name: &str, s: redb::TableStats| {
            let data = s.stored_bytes();
            let room = data + s.metadata_bytes() + s.fragmented_bytes();
            all.push((name.to_owned(), data, room));
        };
        add("hashes", read.open_table(HASHES)?.stats()?);
        add("records", read.open_table(RECORDS)?.stats()?);
        add("lists", read.open_table(LISTS)?.stats()?);
        add("keys", read.open_table(KEYS)?.stats()?);
        add("facts", read.open_table(FACTS)?.stats()?);
        let mut kinds = BTreeMap::new();
        for (kind, size) in crate::measure::kinds(&self.path.join("index"))? {
            *kinds.entry(kind).or_insert(0) += size;
        }
        all.extend(
            kinds
                .into_iter()
                .map(|(k, size)| (format!("index .{k}"), 0, size)),
        );
        all.sort_by_key(|(_, _, room)| std::cmp::Reverse(*room));
        Ok(all)
    }

    fn numbers(&self, from: u64) -> R<BTreeMap<u64, (u64, u64)>> {
        let read = self.db.begin_read()?;
        let mut all = BTreeMap::new();
        for entry in read.open_table(FACTS)?.range(from..)? {
            let (id, facts) = entry?;
            let facts = Facts::unpack(facts.value());
            all.insert(id.value(), (facts.seen, facts.swarm));
        }
        Ok(all)
    }

    fn check(&mut self) -> R<()> {
        self.index()?;
        let bad = self.index.validate_checksum()?;
        if !bad.is_empty() {
            return Err("a damaged index file".into());
        }
        let read = self.db.begin_read()?;
        let (hashes, keys) = (read.open_table(HASHES)?, read.open_table(KEYS)?);
        let lists = read.open_table(LISTS)?;
        let (mut torrents, mut keyed) = (0, 0);
        for entry in read.open_table(RECORDS)?.iter()? {
            let (id, record) = entry?;
            let (id, record) = (id.value(), record.value());
            if hashes.get(hash(record))?.map(|at| at.value()) != Some(id) {
                return Err("a hash leads to another torrent".into());
            }
            if lists.get(id)?.is_none() {
                return Err("a list is missing".into());
            }
            for key in name_and_keys(record).1 {
                if keys.get((key, id))?.is_none() {
                    return Err("a key is missing".into());
                }
                keyed += 1;
            }
            torrents += 1;
        }
        let stored = self.numbers(0)?;
        let counts = [hashes.len()?, lists.len()?, stored.len() as u64];
        if counts != [torrents; 3] || keys.len()? != keyed {
            return Err("a table has more or less than the torrents do".into());
        }
        // One by one, as a torrent that is there twice would be one in a map
        let (mut indexed, searcher) = (0, self.reader.searcher());
        for segment in searcher.segment_readers() {
            let column = |name| R::Ok(segment.fast_fields().u64(name)?.first_or_default_col(0));
            let (ids, seen, swarm) = (column("id")?, column("seen")?, column("swarm")?);
            for doc in segment.doc_ids_alive() {
                let numbers = (seen.get_val(doc), swarm.get_val(doc));
                if stored.get(&ids.get_val(doc)) != Some(&numbers) {
                    return Err("the index has a torrent otherwise than the store".into());
                }
                indexed += 1;
            }
        }
        if indexed != torrents {
            return Err("store and index do not have the same torrents".into());
        }
        Ok(())
    }
}

/// The ids of every match.
fn ids(reader: &IndexReader, query: &dyn Asked) -> R<Vec<u64>> {
    let searcher = reader.searcher();
    let found = searcher.search(query, &DocSetCollector)?;
    read_ids(&searcher, found.into_iter())
}

fn read_ids(searcher: &tantivy::Searcher, found: impl Iterator<Item = DocAddress>) -> R<Vec<u64>> {
    let columns: Vec<_> = searcher
        .segment_readers()
        .iter()
        .map(|s| Ok(s.fast_fields().u64("id")?.first_or_default_col(0)))
        .collect::<R<_>>()?;
    Ok(found
        .map(|d| columns[d.segment_ord as usize].get_val(d.doc_id))
        .collect())
}

struct Searcher {
    db: Arc<Database>,
    reader: IndexReader,
    fields: Fields,
    unzip: Unzip,
}

impl Searcher {
    fn query(&self, q: &Query) -> Box<dyn Asked> {
        let f = &self.fields;
        let either = |a: Box<dyn Asked>, b: Box<dyn Asked>| -> Box<dyn Asked> {
            Box::new(BooleanQuery::new(vec![
                (Occur::Should, a),
                (Occur::Should, b),
            ]))
        };
        let term = |field, word: &str| Term::from_field_text(field, word);
        match q.class {
            Class::Phrase => {
                let words = q.words.iter().map(|w| term(f.names, w)).collect();
                return Box::new(PhraseQuery::new(words));
            }
            Class::Prefix => {
                let from = &q.words[0];
                // The last byte is one of ASCII: `Class::Prefix` asks for nothing else
                let mut end = from.clone().into_bytes();
                *end.last_mut().expect("not empty") += 1;
                let end = String::from_utf8(end).expect("ASCII");
                let [a, b] = [f.names, f.paths].map(|field| -> Box<dyn Asked> {
                    Box::new(InvertedIndexRangeQuery::new(
                        Bound::Included(term(field, from)),
                        Bound::Excluded(term(field, &end)),
                    ))
                });
                return either(a, b);
            }
            _ => {}
        }
        let mut all: Vec<(Occur, Box<dyn Asked>)> = q
            .words
            .iter()
            .map(|w| {
                let name = TermQuery::new(term(f.names, w), IndexRecordOption::WithFreqs);
                let path = TermQuery::new(term(f.paths, w), IndexRecordOption::Basic);
                let name = BoostQuery::new(Box::new(name), NAME_WEIGHT);
                (Occur::Must, either(Box::new(name), Box::new(path)))
            })
            .collect();
        if q.class == Class::Filtered {
            let number = |field, n| Term::from_field_u64(field, n);
            let [size, _, first, ..] = f.facts;
            all.push((
                Occur::Must,
                Box::new(RangeQuery::new(
                    Bound::Excluded(number(size, q.larger)),
                    Bound::Unbounded,
                )),
            ));
            all.push((
                Occur::Must,
                Box::new(RangeQuery::new(
                    Bound::Unbounded,
                    Bound::Excluded(number(first, q.before)),
                )),
            ));
        }
        Box::new(BooleanQuery::new(all))
    }

    fn records(&self, ids: Vec<u64>) -> R<Vec<u64>> {
        let read = self.db.begin_read()?;
        let records = read.open_table(RECORDS)?;
        for id in &ids {
            let record = records
                .get(id)?
                .ok_or("the index has an id that the store lacks")?;
            std::hint::black_box(record.value().to_vec());
        }
        Ok(ids)
    }
}

impl Search for Searcher {
    fn page(&mut self, q: &Query) -> R<Vec<u64>> {
        let query = self.query(q);
        let searcher = self.reader.searcher();
        let top = TopDocs::with_limit(PAGE);
        let found: Vec<DocAddress> = match q.class {
            Class::Prefix | Class::Filtered => {
                let by = |name: &str| (SortByStaticFastValue::<u64>::for_field(name), Order::Desc);
                let found = searcher.search(&query, &top.order_by((by("seen"), by("id"))))?;
                found.into_iter().map(|(_, d)| d).collect()
            }
            _ => {
                let raised = top.tweak_score(|segment: &SegmentReader| {
                    let column = |name| {
                        let column = segment.fast_fields().u64(name).expect("in the schema");
                        column.first_or_default_col(0)
                    };
                    let (seen, swarm) = (column("seen"), column("swarm"));
                    move |doc, score: Score| score * boost(seen.get_val(doc), swarm.get_val(doc))
                });
                let found = searcher.search(&query, &raised)?;
                found.into_iter().map(|(_, d)| d).collect()
            }
        };
        self.records(read_ids(&searcher, found.into_iter())?)
    }

    fn plain(&mut self, q: &Query) -> R<Vec<u64>> {
        let searcher = self.reader.searcher();
        let found = searcher.search(&self.query(q), &TopDocs::with_limit(PAGE).order_by_score())?;
        self.records(read_ids(&searcher, found.into_iter().map(|(_, d)| d))?)
    }

    fn all(&mut self, q: &Query) -> R<Vec<u64>> {
        ids(&self.reader, &self.query(q))
    }

    fn fetch(&mut self, hash: &[u8; 20]) -> R<Option<u64>> {
        let read = self.db.begin_read()?;
        let (hashes, records) = (read.open_table(HASHES)?, read.open_table(RECORDS)?);
        let (facts, lists) = (read.open_table(FACTS)?, read.open_table(LISTS)?);
        let Some(id) = hashes.get(hash)?.map(|id| id.value()) else {
            return Ok(None);
        };
        let record = records.get(id)?.ok_or("no record")?;
        std::hint::black_box(record.value().to_vec());
        let facts = facts.get(id)?.ok_or("no facts")?;
        std::hint::black_box(Facts::unpack(facts.value()));
        let list = lists.get(id)?.ok_or("no list")?;
        Ok(Some(paths(&(self.unzip)(list.value())?).count() as u64))
    }
}
