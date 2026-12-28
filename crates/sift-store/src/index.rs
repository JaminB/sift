//! The search index (SPEC 8.6): a copy of the store in the form that a search needs, made with Tantivy.
//!
//! **Only a copy.** Nothing gets in but what stands in the store, read from there by its id, and the store holds only what
//! the filter let through. So the index can be lost or damaged at any moment: whoever has it throws it away and makes it
//! anew ([`Fault::Damaged`], [`Fault::Behind`]). It has no text to show, only words, numbers and ids.
//!
//! **How far it is** stands in each of its commits: the [`Mark`] of the store, and the versions of all that its content
//! follows from. The store commits first and this one after it, so a kill at any point leaves an index that is behind and
//! says by how much. [`Writer::follow`] goes on from there. What it does twice comes out as once.
//!
//! **What was deleted** is found no more after the next commit. Its words stay in the files until Tantivy merges those, or
//! [`Writer::purge`] makes it.
//!
//! **Tantivy is not believed.** It trusts its files and can panic at a damaged one. So [`check`] holds every file to its
//! checksum before one is used, the two lists of files too ([`sealed`]), and all work with it is in [`survived`], after which nothing it held is used again. It has
//! threads of its own, whose panics nobody here can catch: that is for the process. Its errors can quote paths and what
//! was read, so only a [`Fault`] gets out.
//!
//! Nothing here opens a file. The keeper hands over a [`Directory`].

mod sealed;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
pub mod words;

use crate::records::{self, Id, Mark, Seen, Shelf, Snapshot};
use sealed::Sealed;
use sift_core::{
    caught::caught,
    code::{self, Label},
    guess::{Kind, Resolution},
    record::Record,
    risk::{self, Band, Risk},
};
use std::{
    collections::{BTreeSet, HashSet},
    fmt, io,
    ops::Bound,
    path::{Component, Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
};
use tantivy::{
    HasLen, IndexReader, IndexSettings, IndexWriter, ReloadPolicy, Searcher, TantivyDocument,
    TantivyError, Term,
    collector::TopDocs,
    directory::{
        Directory,
        error::{LockError, OpenDirectoryError, OpenReadError, OpenWriteError},
        footer::Footer,
    },
    index::SegmentComponent,
    indexer::{IndexWriterOptions, LogMergePolicy, NoMergePolicy},
    query::{BooleanQuery, Query, RangeQuery, TermQuery},
    schema::{
        Document, FAST, Field, INDEXED, IndexRecordOption, Schema, TextFieldIndexing, TextOptions,
    },
};
use words::Asked;

/// The form of the index: its fields and what is put into them. Goes up with every change to either.
pub const FORM: u32 = 1;

/// Different words of the paths of one torrent, and the bytes of them. A name is always taken whole: it is short.
pub const MOST_PATH_WORDS: usize = 32_768;
pub const MOST_PATH_BYTES: usize = 256 << 10;
/// Text that one [`Writer::follow`] writes anew because numbers changed. What is left keeps its old numbers until the next.
/// New torrents and deletions are not held to it.
pub const RENEWED: usize = if cfg!(test) { 2_000 } else { 8 << 20 };
/// So many bytes of names and paths take as long to read and compare as one takes to be written anew.
const READING: usize = 12;

/// Memory for torrents that are not in a file yet. When it is full they are written out, so more of it makes fewer and
/// larger pieces to merge.
pub const MEMORY: usize = 32 << 20;
/// Text that may wait for Tantivy's thread. It would take 10,000 torrents of any length.
const WAITING: usize = 4 << 20;
/// Ids read from one state of the store. It is let go in between, since the store cannot use its old pages before that.
const PAGE: usize = if cfg!(test) { 7 } else { 1_000 };
/// Torrents in one commit. Each that was changed is held in memory until then.
const CHANGED_TOGETHER: usize = if cfg!(test) { 20 } else { 20_000 };
const NEW_TOGETHER: usize = if cfg!(test) { 40 } else { 200_000 };
/// A torrent that was only seen again is indexed anew when this much later: Tantivy cannot change a number, so it means all
/// of its text again.
pub const SEEN_AGAIN: u64 = 24 * 3600;
/// Of the torrents in one file, how many may be deleted before it is written anew.
const DELETED: f32 = 0.2;

/// Why the index cannot go on. No case has room for anything that is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The disk: worth another try.
    Io(io::ErrorKind),
    /// Not what Sift wrote. To be made anew.
    Damaged,
    /// Whole, but of another store, of a state the store cannot go on from, or in the form of another Sift. To be made anew.
    Behind,
    /// The store could not be read. The index is as it was.
    Store(records::Fault),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Io(kind) => kind.fmt(f),
            Fault::Damaged => f.write_str("damaged"),
            Fault::Behind => f.write_str("of another state of the store"),
            Fault::Store(fault) => write!(f, "the store: {fault}"),
        }
    }
}

impl std::error::Error for Fault {}

impl From<records::Fault> for Fault {
    fn from(fault: records::Fault) -> Self {
        Fault::Store(fault)
    }
}

impl From<&io::Error> for Fault {
    fn from(e: &io::Error) -> Self {
        match e.kind() {
            // Shorter than it says, no text, and what Tantivy says of a file it does not know
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::InvalidData
            | io::ErrorKind::InvalidInput => Fault::Damaged,
            kind => Fault::Io(kind),
        }
    }
}

impl From<OpenReadError> for Fault {
    fn from(e: OpenReadError) -> Self {
        match e {
            OpenReadError::IoError { io_error, .. } => (&*io_error).into(),
            OpenReadError::FileDoesNotExist(_) | OpenReadError::IncompatibleIndex(_) => {
                Fault::Damaged
            }
        }
    }
}

impl From<TantivyError> for Fault {
    /// Drops the text, which can have a path in it or a piece of what was read.
    fn from(e: TantivyError) -> Self {
        use TantivyError as E;
        const OTHER: Fault = Fault::Io(io::ErrorKind::Other);
        match e {
            E::IoError(e) => (&*e).into(),
            E::OpenReadError(e) => e.into(),
            E::OpenWriteError(OpenWriteError::IoError { io_error, .. })
            | E::LockFailure(LockError::IoError(io_error), _)
            | E::OpenDirectoryError(OpenDirectoryError::IoError { io_error, .. }) => {
                (&*io_error).into()
            }
            // Out of threads, or its own were ended by an error that was told before
            E::SystemError(_) | E::LockFailure(..) | E::OpenDirectoryError(_) => OTHER,
            // Of an error of the disk it sometimes keeps only the words. If a file is damaged, the next start sees it
            E::InternalError(_) => OTHER,
            _ => Fault::Damaged,
        }
    }
}

/// Runs what works with Tantivy. `None` if that panicked: what it worked with is not used again.
fn survived<T>(work: impl FnOnce() -> T) -> Option<T> {
    caught(work)
}

fn guarded<T>(work: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
    survived(work).unwrap_or(Err(Fault::Damaged))
}

/// What a search can ask for. All but the three texts are numbers in columns, and a sort or a range reads those.
#[derive(Debug, Clone, Copy)]
pub struct Fields {
    pub id: Field,
    /// Words of the name with their places, so that a phrase can be found.
    pub name: Field,
    /// Words of the paths, each once and without a place. Not there for a torrent of one file, which has its name.
    pub paths: Field,
    /// The endings of [`Derived::extensions`](sift_core::record::Derived::extensions).
    pub extensions: Field,
    /// Bytes.
    pub size: Field,
    pub files: Field,
    /// When it was first and last seen, in seconds since 1970. The second can be up to [`SEEN_AGAIN`] behind the store.
    pub first: Field,
    pub seen: Field,
    /// [`kind_number`].
    pub kind: Field,
    /// Guessed. Not there when nothing was.
    pub year: Field,
    /// Lines. Guessed too.
    pub resolution: Field,
    /// 0 or 1.
    pub private: Field,
    /// The score of [`Snapshot::risk_of`] and its band, 0 to 2. A copy: what is shown is worked out from what the store has
    /// at that moment. This one follows when the store says that it may be another.
    pub score: Field,
    pub band: Field,
    /// [`RUNS_CODE`] and [`HAS_SHORTCUT`].
    pub code: Field,
}

pub const RUNS_CODE: u64 = 1;
pub const HAS_SHORTCUT: u64 = 2;

/// The number of a kind in the index. Not its place in the enum, which may change.
pub fn kind_number(kind: Kind) -> u64 {
    match kind {
        Kind::Other => 0,
        Kind::Video => 1,
        Kind::Audio => 2,
        Kind::Book => 3,
        Kind::Software => 4,
        Kind::Archive => 5,
        Kind::Image => 6,
    }
}

fn lines(resolution: Resolution) -> u64 {
    match resolution {
        Resolution::P480 => 480,
        Resolution::P576 => 576,
        Resolution::P720 => 720,
        Resolution::P1080 => 1080,
        Resolution::P1440 => 1440,
        Resolution::P2160 => 2160,
    }
}

/// Tantivy would pack the documents in a thread of its own, in which a panic ends the process. There is nothing to pack.
fn settings() -> IndexSettings {
    IndexSettings {
        docstore_compress_dedicated_thread: false,
        ..IndexSettings::default()
    }
}

fn schema() -> (Schema, Fields) {
    // The words are made here (`words`) and stand between spaces
    let text = |record| {
        let how = TextFieldIndexing::default().set_tokenizer("whitespace");
        TextOptions::default().set_indexing_options(how.set_index_option(record))
    };
    let mut b = Schema::builder();
    let fields = Fields {
        id: b.add_u64_field("id", INDEXED | FAST),
        name: b.add_text_field("name", text(IndexRecordOption::WithFreqsAndPositions)),
        paths: b.add_text_field("paths", text(IndexRecordOption::Basic)),
        extensions: b.add_text_field("ext", text(IndexRecordOption::Basic)),
        size: b.add_u64_field("size", FAST),
        files: b.add_u64_field("files", FAST),
        first: b.add_u64_field("first", FAST),
        seen: b.add_u64_field("seen", FAST),
        kind: b.add_u64_field("kind", FAST),
        year: b.add_u64_field("year", FAST),
        resolution: b.add_u64_field("resolution", FAST),
        private: b.add_u64_field("private", FAST),
        score: b.add_u64_field("score", FAST),
        band: b.add_u64_field("band", FAST),
        code: b.add_u64_field("code", FAST),
    };
    (b.build(), fields)
}

/// What the index has of one torrent.
struct Made {
    doc: TantivyDocument,
    /// Of its text.
    bytes: usize,
    /// Some words of its paths were left out.
    cut: bool,
}

/// What the store has of a torrent.
struct Torrent {
    record: Record,
    risk: Risk,
    seen: Option<Seen>,
}

/// The numbers of a torrent in the index that can become others while it is stored. All the rest is its record, which never
/// changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Moving {
    first: u64,
    last: u64,
    score: u64,
    band: u64,
}

impl Moving {
    fn of(risk: &Risk, seen: Option<Seen>) -> Self {
        Self {
            first: seen.map_or(0, |s| s.first),
            last: seen.map_or(0, |s| s.last),
            score: risk.score().into(),
            band: match risk.band() {
                Band::None => 0,
                Band::Unusual => 1,
                Band::Suspicious => 2,
            },
        }
    }

    /// Whether the index can keep this for what the store says now.
    fn will_do_for(&self, now: &Self) -> bool {
        let last = now.last;
        *self
            == Self {
                last: self.last,
                ..*now
            }
            && last.abs_diff(self.last) < SEEN_AGAIN
    }
}

fn document(f: &Fields, id: Id, torrent: &Torrent) -> Made {
    let Torrent {
        record: r,
        risk,
        seen,
    } = torrent;
    let mut doc = TantivyDocument::new();
    let mut name = String::new();
    words::words(&r.name, |word| {
        spaced(&mut name, word);
        true
    });
    let (paths, cut) = if r.single {
        (String::new(), false)
    } else {
        path_words(r.files.iter().map(|f| f.path.as_str()))
    };
    let mut endings = String::new();
    r.derived
        .extensions
        .iter()
        .for_each(|e| spaced(&mut endings, &e.name));
    let bytes = name.len() + paths.len() + endings.len();
    doc.add_text(f.name, name);
    doc.add_text(f.paths, paths);
    doc.add_text(f.extensions, endings);

    let moving = Moving::of(risk, *seen);
    let code = code::kinds(&r.files).iter().fold(0, |all, kind| {
        all | match kind.code.label() {
            Label::RunsCode => RUNS_CODE,
            Label::HasShortcut => HAS_SHORTCUT,
        }
    });
    for (field, n) in [
        (f.id, id.0),
        (f.size, r.derived.total),
        (f.files, r.files.len() as u64),
        (f.first, moving.first),
        (f.seen, moving.last),
        (f.kind, kind_number(r.derived.guesses.kind)),
        (f.private, r.private.into()),
        (f.score, moving.score),
        (f.band, moving.band),
        (f.code, code),
    ] {
        doc.add_u64(field, n);
    }
    if let Some(year) = r.derived.guesses.year {
        doc.add_u64(f.year, year.into());
    }
    if let Some(resolution) = r.derived.guesses.resolution {
        doc.add_u64(f.resolution, lines(resolution));
    }
    Made { doc, bytes, cut }
}

fn spaced(to: &mut String, word: &str) {
    if !to.is_empty() {
        to.push(' ');
    }
    to.push_str(word);
}

/// Each word once, and whether there were more than may be.
fn path_words<'a>(paths: impl Iterator<Item = &'a str>) -> (String, bool) {
    let mut out = String::new();
    let mut there = HashSet::new();
    let mut before: Vec<&str> = Vec::new();
    for path in paths {
        let parts: Vec<_> = path.split('/').collect();
        for (n, part) in parts.iter().enumerate() {
            // Files that stand together have the same folders
            if before.get(n) == Some(part) {
                continue;
            }
            let mut cut = false;
            words::words(part, |word| {
                if there.contains(word) {
                    return true;
                }
                cut = there.len() >= MOST_PATH_WORDS || out.len() + word.len() >= MOST_PATH_BYTES;
                if !cut {
                    there.insert(word.to_owned());
                    spaced(&mut out, word);
                }
                !cut
            });
            if cut {
                return (out, true);
            }
        }
        before = parts;
    }
    (out, false)
}

/// What stands in a commit beside the torrents: all that decides whether they are still right.
fn label(mark: &Mark) -> String {
    let mark: String = mark.bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("{FORM} {} {} {mark}", words::VERSION, risk::RULES)
}

fn read_label(text: &str) -> Option<Mark> {
    let (_, hex) = text.rsplit_once(' ')?;
    let digits: Option<Vec<u8>> = hex
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let bytes: Vec<u8> = digits?
        .chunks(2)
        .map(|two| two.iter().fold(0, |all, d| all << 4 | d))
        .collect();
    let mark = Mark::read(&bytes)?;
    // Also refuses another form, other words and other rules
    (label(&mark) == text).then_some(mark)
}

/// Reads all files of an index and holds them to their checksums. Gives the names of those that belong to it; what else is
/// in the folder is left from a commit or a merge that was cut off.
///
/// `dir` should read with calls that can fail, and not map the files: a page that the disk cannot give ends a process that
/// has it mapped. `go_on` is asked before each MiB: with many torrents this takes a while. `None` after a `false`.
pub fn check(
    dir: Box<dyn Directory>,
    mut go_on: impl FnMut() -> bool,
) -> Result<Option<BTreeSet<PathBuf>>, Fault> {
    guarded(|| {
        let index = tantivy::Index::open(Sealed::new(dir.clone()))?;
        // It removes what this list names, and its checksum keeps nobody from writing another
        let listed = index.directory().list_managed_files();
        if !listed.iter().all(|path| is_name(path)) {
            return Err(Fault::Damaged);
        }
        let files = files(&index)?;
        for path in files.iter().filter(|p| !is_list(p)) {
            match sound(&*dir, path, &mut go_on)? {
                None => return Ok(None),
                Some(false) => return Err(Fault::Damaged),
                Some(true) => {}
            }
        }
        Ok(Some(files))
    })
}

/// Whether this is the name of a file in the folder, and leads nowhere else.
pub fn is_name(path: &Path) -> bool {
    let mut parts = path.components();
    let one = matches!(parts.next(), Some(Component::Normal(name)) if name == path.as_os_str());
    one && parts.next().is_none()
}

/// Whether an index makes files with such a name. Others in the folder are somebody else's.
pub fn is_own(path: &Path) -> bool {
    let Some(name) = path.to_str().filter(|_| !is_list(path)) else {
        return is_list(path);
    };
    let Some((id, end)) = name.split_once('.') else {
        return false;
    };
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let kind = match end.strip_suffix(".del") {
        Some(n) => !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
        None => ENDS.contains(&end),
    };
    id.len() == 32 && id.bytes().all(hex) && kind
}

/// Of the files of Tantivy's, but for the one of what was deleted, which has a number in its name.
const ENDS: [&str; 7] = [
    "term",
    "idx",
    "pos",
    "fieldnorm",
    "fast",
    "store",
    "store.temp",
];

const LISTS: [&str; 2] = ["meta.json", ".managed.json"];

/// Those have a checksum of ours, and were read when the index was opened.
fn is_list(path: &Path) -> bool {
    LISTS.iter().any(|list| path == Path::new(list))
}

/// All that belongs to the last commit.
fn files(index: &tantivy::Index) -> Result<BTreeSet<PathBuf>, Fault> {
    let mut all = BTreeSet::from(LISTS.map(PathBuf::from));
    for segment in index.load_metas()?.segments {
        use SegmentComponent as Part;
        let deleted = segment.has_deletes().then_some(Part::Delete);
        let parts = [
            Part::Terms,
            Part::Postings,
            Part::Positions,
            Part::FieldNorms,
            Part::FastFields,
            Part::Store,
        ];
        let parts = parts.into_iter().chain(deleted);
        all.extend(parts.map(|part| segment.relative_path(part)));
    }
    Ok(all)
}

fn sound(
    dir: &dyn Directory,
    path: &Path,
    go_on: &mut dyn FnMut() -> bool,
) -> Result<Option<bool>, Fault> {
    const PIECE: usize = 1 << 20;
    let (footer, body) =
        Footer::extract_footer(dir.open_read(path)?).map_err(|e| Fault::from(&e))?;
    let mut sum = crc32fast::Hasher::new();
    for from in (0..body.len()).step_by(PIECE) {
        if !go_on() {
            return Ok(None);
        }
        let piece = body.read_bytes_slice(from..body.len().min(from + PIECE));
        sum.update(&piece.map_err(|e| Fault::from(&e))?);
    }
    Ok(Some(sum.finalize() == footer.crc))
}

/// An open index, for all who search. Cheap to clone. What it sees is the last commit, and nobody waits for the writer.
#[derive(Clone)]
pub struct Index {
    /// Only to read. Each writer has one of its own.
    index: tantivy::Index,
    dir: Sealed,
    reader: IndexReader,
    fields: Fields,
}

impl fmt::Debug for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Index")
    }
}

impl Index {
    /// Begins an empty one in an empty directory.
    pub fn make(dir: Box<dyn Directory>) -> Result<Self, Fault> {
        guarded(|| {
            let dir = Sealed::new(dir);
            Self::of(
                tantivy::Index::create(dir.clone(), schema().0, settings())?,
                dir,
            )
        })
    }

    /// Opens one that [`check`] found whole.
    pub fn open(dir: Box<dyn Directory>) -> Result<Self, Fault> {
        guarded(|| {
            let dir = Sealed::new(dir);
            let index = Self::of(tantivy::Index::open(dir.clone())?, dir)?;
            if index.index.schema() != schema().0 || *index.index.settings() != settings() {
                return Err(Fault::Behind);
            }
            index.mark()?;
            Ok(index)
        })
    }

    fn of(index: tantivy::Index, dir: Sealed) -> Result<Self, Fault> {
        let reader = index.reader_builder().reload_policy(ReloadPolicy::Manual);
        Ok(Self {
            reader: reader.try_into()?,
            index,
            dir,
            fields: schema().1,
        })
    }

    /// How far it is. `None` when it has nothing yet.
    fn mark(&self) -> Result<Option<Mark>, Fault> {
        let meta = self.index.load_metas()?;
        match meta.payload {
            Some(label) => read_label(&label).map(Some).ok_or(Fault::Behind),
            None if meta.segments.is_empty() => Ok(None),
            None => Err(Fault::Behind),
        }
    }

    /// The names of the files that the last commit needs.
    pub fn files(&self) -> Result<BTreeSet<PathBuf>, Fault> {
        guarded(|| files(&self.index))
    }

    /// One state of the index for whoever searches (#47, #48). A search that panics is [`Fault::Damaged`], and then the
    /// index is to be opened anew, which checks it.
    pub fn look<T>(
        &self,
        work: impl FnOnce(&Searcher, &Fields) -> tantivy::Result<T>,
    ) -> Result<T, Fault> {
        guarded(|| Ok(work(&self.reader.searcher(), &self.fields)?))
    }

    /// How many torrents it has.
    pub fn count(&self) -> Result<u64, Fault> {
        self.look(|searcher, _| Ok(searcher.num_docs()))
    }

    /// The torrents that have all of these words, in the name or in a path, the best first by Tantivy's own order. Only so
    /// that there is a search to test and to measure; what a user may ask is #47, and the order is #48.
    ///
    /// No words find nothing.
    pub fn find(&self, text: &str, most: usize) -> Result<Vec<Id>, Fault> {
        let asked = words::asked(text);
        if asked.is_empty() || most == 0 {
            return Ok(Vec::new());
        }
        self.look(|searcher, fields| {
            let anywhere = |asked: &Asked| {
                let each = [fields.name, fields.paths].map(|field| asks(field, asked));
                Box::new(BooleanQuery::union(each.into())) as Box<dyn Query>
            };
            let all = BooleanQuery::intersection(asked.iter().map(anywhere).collect());
            let found = searcher.search(&all, &TopDocs::with_limit(most).order_by_score())?;
            let id = |(_, at): (f32, tantivy::DocAddress)| {
                let ids = searcher
                    .segment_reader(at.segment_ord)
                    .fast_fields()
                    .u64("id")?;
                Ok(Id(ids.first(at.doc_id).unwrap_or(u64::MAX)))
            };
            found.into_iter().map(id).collect()
        })
    }

    /// What the index says of this torrent, if it has it.
    fn moving(&self, searcher: &Searcher, id: Id) -> tantivy::Result<Option<Moving>> {
        let term = Term::from_field_u64(self.fields.id, id.0);
        for segment in searcher.segment_readers() {
            let postings = segment
                .inverted_index(self.fields.id)?
                .read_postings(&term, IndexRecordOption::Basic)?;
            let Some(mut postings) = postings else {
                continue;
            };
            use tantivy::DocSet;
            while postings.doc() != tantivy::TERMINATED {
                if !segment.is_deleted(postings.doc()) {
                    let doc = postings.doc();
                    // Each has all of them. Without one it is indexed anew
                    let at = |name| {
                        let column = segment.fast_fields().u64(name)?;
                        Ok::<_, TantivyError>(column.first(doc).unwrap_or(u64::MAX))
                    };
                    return Ok(Some(Moving {
                        first: at("first")?,
                        last: at("seen")?,
                        score: at("score")?,
                        band: at("band")?,
                    }));
                }
                postings.advance();
            }
        }
        Ok(None)
    }
}

/// One word or the start of one, in this field.
pub fn asks(field: Field, asked: &Asked) -> Box<dyn Query> {
    match asked {
        Asked::Word(word) => {
            let term = Term::from_field_text(field, word);
            Box::new(TermQuery::new(term, IndexRecordOption::WithFreqs))
        }
        Asked::Start(start) => {
            // Its own query for this stops after 50 words. No word has the last of all characters in it
            let [from, to] = ["", "\u{10ffff}"].map(|end| start.clone() + end);
            let [from, to] = [from, to].map(|text| Term::from_field_text(field, &text));
            Box::new(RangeQuery::new(Bound::Included(from), Bound::Excluded(to)))
        }
    }
}

/// How much text waits for Tantivy's thread.
#[derive(Default)]
struct Room {
    used: Mutex<usize>,
    less: Condvar,
}

impl Room {
    /// Waits until there is room. One that is larger than all there is gets in when nothing else waits.
    fn take(self: &Arc<Self>, bytes: usize) -> Taken {
        let used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let full = |used: &mut usize| *used > 0 && *used + bytes > WAITING;
        let used = self.less.wait_while(used, full);
        *used.unwrap_or_else(PoisonError::into_inner) += bytes;
        Taken(self.clone(), bytes)
    }
}

struct Taken(Arc<Room>, usize);

impl Drop for Taken {
    fn drop(&mut self) {
        *self.0.used.lock().unwrap_or_else(PoisonError::into_inner) -= self.1;
        self.0.less.notify_one();
    }
}

/// A torrent on its way to Tantivy's thread, which gives the room back when it takes it, and also when it ends and throws
/// away what waits.
struct Waiting(TantivyDocument, #[expect(dead_code, reason = "held")] Taken);

impl Document for Waiting {
    type Value<'a> = <TantivyDocument as Document>::Value<'a>;
    type FieldsValuesIter<'a> = <TantivyDocument as Document>::FieldsValuesIter<'a>;

    fn iter_fields_and_values(&self) -> Self::FieldsValuesIter<'_> {
        self.0.iter_fields_and_values()
    }

    fn into_tantivy_document(self) -> TantivyDocument {
        self.0
    }
}

/// How far a [`Writer::follow`] has come: the next torrent, and the first that it will leave to the next time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    pub next: Id,
    pub end: Id,
}

/// What a [`Writer::follow`] came to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Followed {
    /// For [`Records::indexed`](crate::records::Store::indexed): the store can forget what changed before this. `None` when
    /// it has nothing to forget.
    pub mark: Option<Mark>,
    /// It has each torrent that was in the store when it began, and none that was deleted before. If not, it was told to stop.
    pub all: bool,
    pub added: u64,
    pub changed: u64,
    /// Some torrents still have older numbers ([`RENEWED`]), and the next call goes on with them.
    pub later: bool,
    /// Torrents of which some path words were left out ([`MOST_PATH_WORDS`], [`MOST_PATH_BYTES`]).
    pub cut: u64,
    /// Torrents that the store has and cannot read. They are not found.
    pub unreadable: u64,
}

/// The one writer of an index.
///
/// It has three threads of Tantivy's: one that makes words into files, one that merges files, and one that keeps the list of
/// them. A fourth is turned off ([`settings`]). The first two end their work with an error when they panic. **The third ends the process**, whoever waits for it.
pub struct Writer {
    index: Index,
    /// The same index behind a gate, which is closed when this writer goes.
    own: tantivy::Index,
    gate: Sealed,
    /// Not there after an error: only a new `Writer` goes on.
    writer: Option<IndexWriter<Waiting>>,
    mark: Option<Mark>,
    room: Arc<Room>,
    /// Not there when the last follow came to the end of the changes.
    pass: Option<Pass>,
    /// Bytes of text, those only read by their share. For [`RENEWED`].
    spent: usize,
}

/// A way through the changes that takes more than one [`Writer::follow`]. Only in memory: a new writer begins it again and
/// sees what is right already.
#[derive(Debug, Clone, Copy)]
struct Pass {
    /// The state of the store when it began, which the index has when it ends. What changed later is for the next one, also
    /// before the place it has come to.
    began: Mark,
    /// Up to there the index is rid of all that was deleted.
    rid: Mark,
    /// The last torrent it came to.
    after: Id,
}

/// How a way through the changes ended.
enum End {
    All,
    /// It was told to stop.
    Told,
    /// Enough was written, and this was the last torrent.
    Full(Id),
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Writer")
    }
}

impl Drop for Writer {
    /// Waits for Tantivy's first thread. What was not committed is gone.
    fn drop(&mut self) {
        self.end();
    }
}

fn writer(index: &tantivy::Index, merges: bool) -> Result<IndexWriter<Waiting>, Fault> {
    let options = IndexWriterOptions::builder()
        .memory_budget_per_thread(MEMORY)
        .num_worker_threads(1)
        .num_merge_threads(1)
        .build();
    let writer = index.writer_with_options(options)?;
    // Tantivy counts what is done, and a new writer begins with the number of the last commit. A merge applies what was
    // deleted up to the last commit, so it would take the first deletion of this writer for an older one. Then it is lost:
    // a file that lost something in that commit already is passed over, since it says that it is at this number, while the
    // merged file goes on behind the deletion, as another file of the merge does (`advance_deletes`, `merge`). A merge can
    // begin with any commit, the one that was cut off with the last process first of all.
    //
    // So that number is used up here, for nothing. Every other one that a writer gives is given once and is higher than any in
    // the files: those of its own commits come from the same count, and one that failed is in no file that counts. All
    // writers begin here, also after an error and for a purge; `rollback` and `delete_all_documents`, which set the count
    // back, are not used. And a purge looks at what it made.
    writer.run(Vec::new())?;
    if merges {
        let mut policy = LogMergePolicy::default();
        policy.set_del_docs_ratio_before_merge(DELETED);
        writer.set_merge_policy(Box::new(policy));
    } else {
        writer.set_merge_policy(Box::new(NoMergePolicy));
    }
    Ok(writer)
}

impl Writer {
    /// There may be only one at a time for an [`Index`] and its clones: a second is refused with [`Fault::Io`]. One that is
    /// opened anew from the same folder does not know of it. That is for whoever has the folder: the keeper opens it once.
    pub fn new(index: &Index) -> Result<Self, Fault> {
        guarded(|| {
            let gate = index.dir.another();
            let own = tantivy::Index::open(gate.clone())?;
            let writer = writer(&own, true)?;
            // A writer that was cut off can have left files under the names that this one takes next
            writer.garbage_collect_files().wait()?;
            // One that failed after its commit was on the disk did not tell those who search
            index.reader.reload()?;
            Ok(Self {
                own,
                gate,
                writer: Some(writer),
                mark: index.mark()?,
                index: index.clone(),
                room: Arc::default(),
                pass: None,
                spent: 0,
            })
        })
    }

    /// Takes over what is new in the store, and commits it if there is anything. `go_on` is asked before each torrent and
    /// told how far it is. After a `false` it commits what it has, and the next call goes on from there.
    ///
    /// After an error this writer is of no use any more, and the index is as the last commit left it.
    pub fn follow(
        &mut self,
        shelf: &Shelf,
        mut go_on: impl FnMut(Way) -> bool,
    ) -> Result<Followed, Fault> {
        self.with(|this| this.followed(shelf, &mut go_on))
    }

    fn with<T>(&mut self, work: impl FnOnce(&mut Self) -> Result<T, Fault>) -> Result<T, Fault> {
        let done = guarded(|| work(self));
        if done.is_err() {
            self.end();
        }
        done
    }

    fn end(&mut self) {
        self.gate.close();
        let _ = survived(|| drop(self.writer.take()));
    }

    fn writer(&mut self) -> Result<&mut IndexWriter<Waiting>, Fault> {
        self.writer
            .as_mut()
            .ok_or(Fault::Io(io::ErrorKind::NotConnected))
    }

    fn followed(
        &mut self,
        shelf: &Shelf,
        go_on: &mut dyn FnMut(Way) -> bool,
    ) -> Result<Followed, Fault> {
        // What changes from here on is for the next time, though some of it is read already. That does no harm: a torrent
        // that is taken over twice is there once
        let now = shelf.snapshot()?.mark()?;
        self.writer()?;
        let mut done = Followed::default();
        let since = self.mark.unwrap_or(now.before(Id(0)));
        if since == now && self.mark.is_some() {
            done.all = true;
            return Ok(done);
        }
        let Some(had) = self.changed(shelf, since, now, go_on, &mut done)? else {
            self.commit(since)?;
            return Ok(done);
        };
        // With all torrents, and the changes it has
        let (all, now) = (now, now.with_changes_of(&had));
        done.later = now != all;
        let mut next = since.next();
        let mut together = 0;
        while next < now.next() {
            let snapshot = shelf.snapshot()?;
            let ids = snapshot.ids(next, PAGE)?;
            // The last page is short, or goes on behind the end
            if ids.is_empty() {
                break;
            }
            for id in ids {
                if id >= now.next() {
                    next = now.next();
                    break;
                }
                let way = Way {
                    next: id,
                    end: now.next(),
                };
                if !go_on(way) {
                    self.commit(now.before(id))?;
                    done.mark = Some(now.before(id));
                    return Ok(done);
                }
                if let Some(torrent) = torrent(&snapshot, id, &mut done)? {
                    self.add(id, &torrent, &mut done)?;
                    done.added += 1;
                }
                next = Id(id.0.saturating_add(1));
                together += 1;
            }
            if together >= NEW_TOGETHER {
                self.commit(now.before(next))?;
                together = 0;
            }
        }
        self.commit(now)?;
        done.mark = Some(now);
        done.all = true;
        Ok(done)
    }

    /// What it has and what was seen again, was deleted or may have other marks since. Gives the state of the store whose
    /// changes it has then, which is an older one when there was more to write than [`RENEWED`]. `None` when it was told to
    /// stop.
    ///
    /// What was deleted goes at once, all of it: a purge counts on that.
    fn changed(
        &mut self,
        shelf: &Shelf,
        since: Mark,
        now: Mark,
        go_on: &mut dyn FnMut(Way) -> bool,
        done: &mut Followed,
    ) -> Result<Option<Mark>, Fault> {
        let way = Way {
            next: since.next(),
            end: now.next(),
        };
        let mut go_on = || go_on(way);
        self.spent = 0;
        let pass = self.pass.take();
        let rid = pass.map_or(since, |pass| pass.rid.before(since.next()));
        let end = self.each(shelf, since, rid, None, &mut go_on, done, Self::rid)?;
        if matches!(end, End::Told) {
            return Ok(None);
        }
        let after = pass.map(|pass| pass.after);
        let began = pass.map_or(now, |pass| pass.began);
        let end = self.each(shelf, since, since, after, &mut go_on, done, Self::renew)?;
        Ok(match end {
            End::All => Some(began),
            End::Told => None,
            End::Full(after) => {
                self.pass = Some(Pass {
                    began,
                    rid: now,
                    after,
                });
                Some(since)
            }
        })
    }

    /// Does this with every torrent behind `after` that changed after `from`. Commits in between say `since`, as if nothing
    /// were done: what was done is seen to be right the next time.
    #[expect(clippy::too_many_arguments, reason = "two callers, side by side")]
    fn each(
        &mut self,
        shelf: &Shelf,
        since: Mark,
        from: Mark,
        mut after: Option<Id>,
        go_on: &mut dyn FnMut() -> bool,
        done: &mut Followed,
        work: impl Fn(&mut Self, &Snapshot, &Searcher, Id, &mut Followed) -> Result<bool, Fault>,
    ) -> Result<End, Fault> {
        let mut together = 0;
        loop {
            let snapshot = shelf.snapshot()?;
            let ids = snapshot.changed(&from, after, PAGE)?;
            let ids = ids.ok_or(Fault::Behind)?;
            let searcher = self.index.reader.searcher();
            for id in &ids {
                if !go_on() {
                    return Ok(End::Told);
                }
                if work(self, &snapshot, &searcher, *id, done)? {
                    done.changed += 1;
                    together += 1;
                }
                if self.spent >= RENEWED {
                    return Ok(End::Full(*id));
                }
            }
            drop(searcher);
            if ids.len() < PAGE {
                return Ok(End::All);
            }
            after = ids.last().copied();
            if together >= CHANGED_TOGETHER {
                self.commit(since)?;
                together = 0;
            }
        }
    }

    /// Takes out a torrent that the store does not have any more. `false` when there was nothing to do.
    fn rid(
        &mut self,
        from: &Snapshot,
        searcher: &Searcher,
        id: Id,
        _: &mut Followed,
    ) -> Result<bool, Fault> {
        if from.has(id)? || self.index.moving(searcher, id)?.is_none() {
            return Ok(false);
        }
        self.delete(id)?;
        Ok(true)
    }

    fn delete(&mut self, id: Id) -> Result<(), Fault> {
        let term = Term::from_field_u64(self.index.fields.id, id.0);
        self.writer()?.delete_term(term);
        Ok(())
    }

    /// Brings a torrent up to date that the index has. `false` when there was no need to: the store tells of all whose marks
    /// may be others, and in a round (`crowd.rs`) that is every torrent, of which few did change.
    fn renew(
        &mut self,
        from: &Snapshot,
        searcher: &Searcher,
        id: Id,
        done: &mut Followed,
    ) -> Result<bool, Fault> {
        // Gone already, or it is told of again
        if !from.has(id)? {
            return Ok(false);
        }
        let now = torrent(from, id, done)?;
        if let Some(Torrent { record, .. }) = &now {
            let paths: usize = record.files.iter().map(|f| f.path.len()).sum();
            self.spent += (record.name.len() + paths) / READING;
        }
        let good = match (self.index.moving(searcher, id)?, &now) {
            (Some(has), Some(now)) => has.will_do_for(&Moving::of(&now.risk, now.seen)),
            (has, now) => has.is_none() && now.is_none(),
        };
        if good {
            return Ok(false);
        }
        self.delete(id)?;
        if let Some(now) = now {
            self.add(id, &now, done)?;
        }
        Ok(true)
    }

    fn add(&mut self, id: Id, torrent: &Torrent, done: &mut Followed) -> Result<(), Fault> {
        let made = document(&self.index.fields, id, torrent);
        done.cut += u64::from(made.cut);
        self.spent += made.bytes;
        let room = self.room.take(made.bytes);
        let writer = self.writer()?;
        if writer.add_document(Waiting(made.doc, room)).is_err() {
            // Its thread has ended, and why is only said to who asks for a commit
            let why = writer.prepare_commit().err().map(Fault::from);
            return Err(why.unwrap_or(Fault::Io(io::ErrorKind::Other)));
        }
        Ok(())
    }

    fn commit(&mut self, mark: Mark) -> Result<(), Fault> {
        let mut commit = self.writer()?.prepare_commit()?;
        commit.set_payload(&label(&mark));
        commit.commit()?;
        self.mark = Some(mark);
        Ok(self.index.reader.reload()?)
    }

    /// Writes every file anew that has something of a torrent that the index was rid of, and removes the old ones. So for a
    /// torrent that is to go, the store has to be rid of it first, then a [`follow`](Self::follow) has to say
    /// [`all`](Followed::all), then this comes. What the store deletes later is for the next purge.
    ///
    /// `true` when the words of such a torrent are in no file that this index knows of. Files that a process left behind when
    /// it was cut off it may not know: whoever has the folder removes what [`Index::files`] does not name. `false` when an
    /// old file is still there, since another program holds it, or for a moment a thread of Tantivy's that has just merged:
    /// ask [`swept`](Self::swept) a little later. The old blocks on the disk are not written over.
    ///
    /// How Tantivy counts what is deleted is not promised by it, so the result is held against the store. If the index still
    /// has a torrent that it should not, or one twice, that is [`Fault::Damaged`], and it is to be made anew.
    ///
    /// Needs room for the largest file once more. Searching goes on meanwhile, following does not.
    pub fn purge(&mut self, shelf: &Shelf) -> Result<bool, Fault> {
        self.with(|this| {
            // A merge that is under way has read what is to go. It ends first, and none begins
            let old = this.writer()?;
            old.set_merge_policy(Box::new(NoMergePolicy));
            if let Some(old) = this.writer.take() {
                old.wait_merging_threads()?;
            }
            let mut alone = writer(&this.own, false)?;
            for segment in this.own.searchable_segment_metas()? {
                if segment.has_deletes() {
                    alone.merge(&[segment.id()]).wait()?;
                }
            }
            alone.wait_merging_threads()?;
            this.writer = Some(writer(&this.own, true)?);
            this.index.reader.reload()?;
            if !this.is_rid(shelf)? {
                return Err(Fault::Damaged);
            }
            this.sweep()
        })
    }

    /// Whether every torrent in the files is there once and in the store too, or was deleted from that after the last
    /// [`follow`](Self::follow). One bit for each id, and no torrent is read.
    fn is_rid(&self, shelf: &Shelf) -> Result<bool, Fault> {
        let end = self.mark.map_or(0, |mark| mark.next().0);
        // While a pass is open, the mark still has the changes from before it. Whatever was deleted since then and is there all the
        // same would count as deleted later
        let rid = match (self.mark, &self.pass) {
            (Some(mark), Some(pass)) => Some(pass.rid.before(mark.next())),
            (mark, _) => mark,
        };
        let mut there = vec![0_u64; (end / 64 + 1) as usize];
        let of = |id: u64| ((id / 64) as usize, 1 << (id % 64));
        for segment in self.index.reader.searcher().segment_readers() {
            let ids = segment.fast_fields().u64("id")?;
            for doc in 0..segment.max_doc() {
                let id = ids.first(doc).filter(|id| *id < end);
                let Some((at, bit)) = id.map(of) else {
                    return Ok(false);
                };
                if segment.is_deleted(doc) || there[at] & bit != 0 {
                    return Ok(false);
                }
                there[at] |= bit;
            }
        }
        let mut next = Id(0);
        while next.0 < end {
            let ids = shelf.snapshot()?.ids(next, PAGE)?;
            let Some(last) = ids.last() else { break };
            next = Id(last.0.saturating_add(1));
            for (at, bit) in ids.iter().filter(|id| id.0 < end).map(|id| of(id.0)) {
                there[at] &= !bit;
            }
        }
        // After the ids, so that one that goes in this moment is in the one or the other
        let mut after = None;
        while let Some(rid) = &rid {
            let ids = shelf.snapshot()?.changed(rid, after, PAGE)?;
            let ids = ids.ok_or(Fault::Behind)?;
            for (at, bit) in ids.iter().map(|id| of(id.0)) {
                there[at] &= !bit;
            }
            after = ids.last().copied();
            if ids.len() < PAGE {
                break;
            }
        }
        Ok(there.iter().all(|bits| *bits == 0))
    }

    /// Removes files that the index does not need any more. `true` when none is left.
    pub fn swept(&mut self) -> Result<bool, Fault> {
        self.with(Self::sweep)
    }

    fn sweep(&mut self) -> Result<bool, Fault> {
        self.writer()?.garbage_collect_files().wait()?;
        let needed = files(&self.own)?;
        let there = self.own.directory().list_managed_files();
        Ok(there.iter().all(|f| needed.contains(f)))
    }
}

/// `None` when it is not there, or cannot be read, which is counted. Signals that cannot be worked out are trouble of the
/// whole store and no reason to leave a mark out.
fn torrent(from: &Snapshot, id: Id, done: &mut Followed) -> Result<Option<Torrent>, Fault> {
    let Some(record) = readable(from.record(id))? else {
        done.unreadable += 1;
        return Ok(None);
    };
    let Some(record) = record else {
        return Ok(None);
    };
    Ok(Some(Torrent {
        risk: from.risk_of(&record)?,
        seen: readable(from.seen(id))?.flatten(),
        record,
    }))
}

/// What a read of the store gave, with `None` for something damaged: that one is left out, and the others go on.
fn readable<T>(read: Result<T, records::Fault>) -> Result<Option<T>, Fault> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(records::Fault::Damaged) => Ok(None),
        Err(fault) => Err(fault.into()),
    }
}

#[cfg(test)]
mod tests;
