//! Which files of a torrent are the same as files of other torrents, whatever they are called (SPEC 5.1).
//!
//! **What equality proves**, and for whom. A client checks what it downloads against the hashes of one kind, or of both.
//!
//! * The same [`Print::V1`]: clients that check the v1 hashes end up with the same bytes from either torrent.
//! * The same [`Print::V2`]: clients that check the v2 hashes do.
//!
//! One says nothing about the other. A hybrid can have the root of a well-known file and the piece hashes of another one of
//! the same length. Then it shares the v2 print of the genuine file, and a client that knows only v1 gets the other bytes.
//! Between two hybrids that shows: see [`halves_differ`] for one torrent and SPEC 5.1 for two. Between a hybrid and a
//! torrent of one kind it does not.
//!
//! Beyond that, somebody who makes both files can make two different ones with one print: v1 rests on SHA-1, for which
//! that can be done, and 128 bits can be met after about 2^64 tries. To make one that has the print of a file somebody else
//! made is not known to be possible.
//!
//! **What it does not prove.** That there is such a file. The hashes are what the torrent says, and nobody here has
//! the file: anyone can write the hashes of a well-known file into a torrent, at no cost. So the number of torrents with a
//! print is a number of claims. And no equality is not a proof of difference: the same file cut at another piece length, or
//! once at the end of a torrent and once with padding behind it, has another v1 print.

use crate::{
    code::worst,
    info::{BLOCK, Cleared, Span},
    pipe::frame::{Reader, TooLong, Writer},
    record::{File, Hashes, Record},
};
use sha2::{Digest, Sha256};
use std::{cmp::Reverse, fmt, hint::black_box};

/// Files of a torrent that keep their identities. A file of a hybrid has one of each kind and counts once.
pub const MAX_FILES_KNOWN: usize = 64;
/// A smaller file keeps one only if it can run code.
pub const LARGE: u64 = 1 << 20;

/// v1, v2 and SHA-256 for each file, and SHA-1 for the one that is alone in its torrent.
pub(crate) const MAX_IDENTITIES: usize = 3 * MAX_FILES_KNOWN + 1;
/// All of them on the pipe, at most.
pub(crate) const MAX_BYTES: usize = 1 + MAX_FILES_KNOWN * (3 * HEAD + 16 + 16 + 32) + HEAD + 20;
/// The kind and the file.
const HEAD: usize = 1 + 4;

/// One thing by which a file is known elsewhere.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// The place of the file in [`Record::files`](crate::record::Record::files).
    pub file: u32,
    pub id: Print,
}

/// Each kind is a case of its own, so none is ever equal to another. The digests of the first two are taken over a
/// text that begins with their kind, so their bytes alone do not mix either.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Print {
    /// Piece length, length and the v1 piece hashes.
    V1([u8; 16]),
    /// Length and the v2 root, which does not depend on the piece length.
    V2([u8; 16]),
    /// Of the whole file as it is, as hash sets have it. Used for a v1 torrent of one file and one piece, and nowhere
    /// else: other files that fill the last piece alone have theirs in `pieces` too.
    Sha1([u8; 20]),
    /// The same: a v2 file of one block.
    Sha256([u8; 32]),
}

// Of the same length and different, so nothing that begins with one can begin with the other
const V1: &[u8; 16] = b"sift file id v1\n";
const V2: &[u8; 16] = b"sift file id v2\n";

impl Print {
    /// `pieces` are all hashes that cover the file, 20 bytes each. Everything before them has a fixed length, so no two
    /// inputs give the same text.
    fn v1(piece_length: u64, length: u64, pieces: &[u8]) -> Self {
        let of = Sha256::new()
            .chain_update(V1)
            .chain_update(piece_length.to_le_bytes())
            .chain_update(length.to_le_bytes())
            .chain_update(pieces);
        Print::V1(first(of))
    }

    /// As it stands on the pipe and in the store.
    pub fn kind(&self) -> u8 {
        match self {
            Print::V1(_) => 1,
            Print::V2(_) => 2,
            Print::Sha1(_) => 3,
            Print::Sha256(_) => 4,
        }
    }

    pub(crate) fn read(kind: u8, r: &mut Reader) -> Option<Self> {
        Some(match kind {
            1 => Print::V1(r.array()?),
            2 => Print::V2(r.array()?),
            3 => Print::Sha1(r.array()?),
            4 => Print::Sha256(r.array()?),
            _ => return None,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        match self {
            Print::V1(b) | Print::V2(b) => b,
            Print::Sha1(b) => b,
            Print::Sha256(b) => b,
        }
    }

    fn v2(length: u64, root: &[u8; 32]) -> Self {
        let of = Sha256::new()
            .chain_update(V2)
            .chain_update(length.to_le_bytes())
            .chain_update(root);
        Print::V2(first(of))
    }
}

fn first(of: Sha256) -> [u8; 16] {
    let all: [u8; 32] = of.finalize().into();
    *all.first_chunk().expect("16 of 32 bytes")
}

/// The identities of a torrent that the filter has passed, by file and kind, and whether its [halves
/// differ](halves_differ). `files` are those of its record, and `largest` is the place of the one it calls the largest.
pub(crate) fn of(torrent: &Cleared, files: &[File], largest: u32) -> (Vec<Identity>, bool) {
    let mut hashes: Vec<Known> = torrent
        .roots()
        .map(|root| Known {
            root,
            ..Known::default()
        })
        .collect();
    if let Some(pieces) = torrent.piece_hashes() {
        let piece = torrent.piece_length();
        let total = torrent.spans().last().map_or(0, |s| s.offset + s.length);
        for s in own_pieces(torrent.spans(), files, piece) {
            let from = (s.offset / piece) as usize * 20;
            let to = (s.offset + s.length).div_ceil(piece) as usize * 20;
            if let Some(file) = s.file {
                let known = &mut hashes[file as usize];
                known.pieces = Some(&pieces[from..to]);
                known.filled = to as u64 / 20 * piece <= total;
            }
        }
    }
    let alone = torrent.spans().len() == 1;
    let differ = halves_differ(files, &hashes);
    let chosen = choose(files, &hashes, largest);
    // At once: a vector that grows leaves copies behind that nobody wipes
    let mut out = Vec::with_capacity(3 * chosen.len() + 1);
    for n in chosen {
        let length = files[n as usize].length;
        let mut add = |id| out.push(Identity { file: n, id });
        let Known { pieces, root, .. } = hashes[n as usize];
        if let Some(pieces) = pieces {
            add(Print::v1(torrent.piece_length(), length, pieces));
        }
        if let Some(root) = root {
            add(Print::v2(length, root));
        }
        if let Some(whole) = pieces.filter(|_| alone).and_then(|p| p.try_into().ok()) {
            add(Print::Sha1(whole));
        }
        if let Some(root) = root.filter(|_| length <= BLOCK) {
            add(Print::Sha256(*root));
        }
    }
    (out, differ)
}

/// How the largest file of a torrent lies in its v1 pieces. This is counted, to see whether a weaker kind of identity is worth
/// having, one that leaves the last piece out (SPEC 5.1). The record does not say it: where padding stood is not in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lies {
    /// It has a v1 identity.
    Own,
    /// It begins a piece, is longer than one, and shares its last piece and no other.
    ButTheEnd,
    /// It does not begin a piece.
    Inside,
    /// It begins one and is no longer, or it is of those that keep no identity: a small file, a link.
    Other,
}

/// `record` is that of the torrent. `None` when it has no v1 hashes, or no file with anything in it.
pub fn lies(torrent: &Cleared, record: &Record) -> Option<Lies> {
    torrent.piece_hashes()?;
    let largest = record.derived.largest;
    let of_it = |i: &Identity| i.file == largest && matches!(i.id, Print::V1(_));
    if record.identities.iter().any(of_it) {
        return Some(Lies::Own);
    }
    let (piece, spans) = (torrent.piece_length(), torrent.spans());
    let at = spans.iter().find(|s| s.file == Some(largest))?;
    if at.length == 0 {
        return None;
    }
    let kept = keeps_one(record.files.get(largest as usize)?);
    Some(match at.offset % piece {
        // The largest one is always among those that are kept, so what it lacks is a last piece of its own
        0 if kept && at.length > piece => Lies::ButTheEnd,
        0 => Lies::Other,
        _ => Lies::Inside,
    })
}

/// What a torrent says about the bytes of one file. In this order, two files of the same length compare the same way in
/// every torrent of the same kind.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Known<'a> {
    root: Option<&'a [u8; 32]>,
    /// Only if no byte of another file is in them.
    pieces: Option<&'a [u8]>,
    /// Whether the last of them is a full one, with padding or without. Only the last piece of a torrent need not be.
    filled: bool,
}

/// Whether the v1 and v2 hashes of a hybrid contradict each other: two of its files have the same root and other pieces,
/// or the same pieces and another root. Then not both kinds of client can get what the other one gets.
///
/// Nothing else shows it. The two kinds hash different things, so whether one file's root and pieces go together
/// takes the file. False says that no contradiction was found, not that there is none.
fn halves_differ(files: &[File], hashes: &[Known]) -> bool {
    let mut both: Vec<_> = files
        .iter()
        .zip(hashes)
        .filter(|(_, h)| h.filled)
        .filter_map(|(f, h)| Some((f.length, h.root?, h.pieces?)))
        .collect();
    // A root is of one length only
    both.sort_unstable_by_key(|(_, root, pieces)| (*root, *pieces));
    let mut pairs = both.windows(2);
    if pairs.any(|w| w[0].1 == w[1].1 && w[0].2 != w[1].2) {
        return true;
    }
    both.sort_unstable_by_key(|(length, root, pieces)| (*length, *pieces, *root));
    let mut pairs = both.windows(2);
    pairs.any(|w| (w[0].0, w[0].2) == (w[1].0, w[1].2) && w[0].1 != w[1].1)
}

/// The files that share no v1 piece with another one: they begin a piece, and behind them comes nothing but padding, up
/// to the end of the piece or of the torrent.
///
/// Padding is what the parser left out, and also what it kept because it only claims to be padding. If that is another
/// file after all, its first bytes are in the last piece and the print is one that nothing else has: missed, not wrong.
fn own_pieces<'s>(
    spans: &'s [Span],
    files: &'s [File],
    piece: u64,
) -> impl Iterator<Item = &'s Span> {
    // Seen from behind: whether there is only padding from here to the end of the piece or of the torrent
    let mut free = true;
    spans.iter().rev().filter(move |s| {
        let end = s.offset + s.length;
        let own = s.length > 0 && s.offset % piece == 0 && (free || end % piece == 0);
        let padding = s.file.is_none_or(|n| files[n as usize].attributes.padding);
        if s.length > 0 {
            let to_the_end = end / piece > s.offset / piece;
            free = padding && (free || to_the_end);
        }
        own
    })
}

/// Which files keep their identities, in the order of the list.
///
/// First the one that the record calls the largest, since families and campaigns go by it; then what a person starts or
/// installs; then the rest of what can run code, so that the many libraries of an honest program do not take the place of
/// its installer; then the others. The larger first each time, and files of one length by their hashes. So names do not
/// matter, and the order of the files only where several are the largest.
///
/// Nobody can crowd out the main file. A program or installer can be crowded out only by 63 others that are at least as
/// large. That stays possible, since lengths are claims and cost nothing: a file that can run code and has no print says
/// nothing by that. A symlink has none: what it leads to is another file.
fn choose(files: &[File], hashes: &[Known], largest: u32) -> Vec<u32> {
    let mut all: Vec<_> = (0_u32..)
        .zip(files.iter().zip(hashes))
        .filter(|(_, (f, h))| **h != Known::default() && keeps_one(f))
        .map(|(n, (f, h))| {
            let rank = match worst(f) {
                _ if n == largest => 0,
                Some(code) if code.is_started() => 1,
                Some(_) => 2,
                None => 3,
            };
            (rank, Reverse(f.length), *h, n)
        })
        .collect();
    if all.len() > MAX_FILES_KNOWN {
        all.select_nth_unstable(MAX_FILES_KNOWN - 1);
        all.truncate(MAX_FILES_KNOWN);
    }
    let mut chosen: Vec<_> = all.into_iter().map(|(.., n)| n).collect();
    chosen.sort_unstable();
    chosen
}

fn keeps_one(f: &File) -> bool {
    f.length > 0 && !f.attributes.symlink && (f.length >= LARGE || worst(f).is_some())
}

pub(crate) fn write(identities: &[Identity], w: &mut Writer) -> Result<(), TooLong> {
    if identities.len() > MAX_IDENTITIES {
        return Err(TooLong);
    }
    w.u8(identities.len() as u8);
    for Identity { file, id } in identities {
        w.u8(id.kind());
        w.u32(*file);
        w.raw(id.bytes());
    }
    Ok(())
}

/// Takes in no more than a torrent can have. Whether these can be of its files, [`fit`] says.
pub(crate) fn read(r: &mut Reader) -> Option<Vec<Identity>> {
    let count = usize::from(r.u8()?);
    if count > MAX_IDENTITIES {
        return None;
    }
    let mut out: Vec<Identity> = Vec::with_capacity(count);
    for _ in 0..count {
        let (kind, file) = (r.u8()?, r.u32()?);
        let id = Print::read(kind, r)?;
        out.push(Identity { file, id });
    }
    Some(out)
}

/// What a crawler says that may have been taken over. The keeper never sees the hashes these were made of, so it cannot
/// know whether they are true, nor whether some were kept back. It holds them to what the files of the record can have.
pub(crate) fn fit(
    out: &[Identity],
    hashes: Hashes,
    files: &[File],
    padding: u32,
    piece: u64,
) -> bool {
    let (v1, v2) = match hashes {
        Hashes::V1(_) => (true, false),
        Hashes::V2(_) => (false, true),
        Hashes::Hybrid(..) => (true, true),
    };
    let rising = |i: &Identity| (i.file, i.id.kind());
    if out.len() > MAX_IDENTITIES || !out.is_sorted_by(|a, b| rising(a) < rising(b)) {
        return false;
    }
    let (mut known, mut own) = (0, Vec::new());
    for of_one in out.chunk_by(|a, b| a.file == b.file) {
        let file = of_one[0].file;
        let Some(f) = files.get(file as usize) else {
            return false;
        };
        let has = |kind| of_one.iter().any(|i| i.id.kind() == kind);
        let alone = files.len() == 1 && padding == 0;
        let good = keeps_one(f)
            && (v1 || !has(1))
            // Every file of a v2 torrent has a root
            && has(2) == v2
            && has(3) == (has(1) && alone && f.length <= piece)
            && has(4) == (v2 && f.length <= BLOCK);
        known += 1;
        if !good || known > MAX_FILES_KNOWN {
            return false;
        }
        if has(1) {
            own.push(file);
        }
    }
    gaps(files, &own, piece) <= padding
}

/// Whether two hybrids that share this v2 identity contradict each other, so that not both can be honest (SPEC 5.1): the
/// file has the same piece length in both and the same padding behind it, and still another v1 identity. Then they are not
/// one family, and by that identity no mark goes from one to the other. Which of them lies cannot be told.
///
/// False proves nothing. Between a hybrid and a torrent of one kind a contradiction never shows.
pub fn contradict(a: &Record, b: &Record, shared: &Print) -> bool {
    let hybrid = |r: &Record| matches!(r.hashes, Hashes::Hybrid(..));
    if !matches!(shared, Print::V2(_))
        || !hybrid(a)
        || !hybrid(b)
        || a.piece_length != b.piece_length
    {
        return false;
    }
    let theirs = v1_beside(b, shared);
    v1_beside(a, shared).any(|one| theirs.clone().any(|other| one != other))
}

/// Whether [`contradict`] can ever say so of this torrent: it is a hybrid, and shows the whole v1 half of such a file.
pub(crate) fn can_contradict(r: &Record, shared: &Print) -> bool {
    matches!(r.hashes, Hashes::Hybrid(..)) && v1_beside(r, shared).next().is_some()
}

/// The v1 identities of the files that have this v2 identity and a last piece that is full, with padding or without. A
/// last file may have padding behind it or not, which the record does not say, and the hash of its last piece goes by that.
fn v1_beside<'r>(r: &'r Record, shared: &'r Print) -> impl Iterator<Item = Print> + Clone + 'r {
    let behind = r
        .files
        .iter()
        .rposition(|f| f.length > 0 && !f.attributes.padding);
    r.identities
        .iter()
        .filter(move |i| i.id == *shared)
        .filter(move |i| {
            let file = i.file as usize;
            let ends = |f: &File| f.length.is_multiple_of(r.piece_length);
            behind.is_some_and(|last| file < last) || r.files.get(file).is_some_and(ends)
        })
        .flat_map(|i| r.identities.iter().filter(move |o| o.file == i.file))
        .map(|i| i.id)
        .filter(|id| matches!(id, Print::V1(_)))
}

/// How many padding files there must at least have been for these files to share no piece with another. Those that were
/// left out are only counted, so where they stood is not known. Without any it is known exactly.
fn gaps(files: &[File], own: &[u32], piece: u64) -> u32 {
    let mut own = own.iter().peekable();
    let mut gaps = 0;
    // Where in a piece the next file begins, if that is known
    let mut at = Some(0);
    // Behind a file of `own` only padding may come before the end of the piece. How much of it there was, kept
    let mut only_padding = None;
    for (n, f) in (0..).zip(files) {
        let is_own = own.next_if_eq(&&n).is_some();
        if f.length == 0 {
            continue;
        }
        if at.is_some_and(|at| at > 0) {
            if let Some(kept) = only_padding.filter(|_| !f.attributes.padding) {
                gaps += 1;
                // It may have stood before any of the padding that was kept
                at = (kept == 0).then_some(0);
            } else if is_own {
                gaps += 1;
                at = Some(0);
            }
        }
        if is_own {
            at = Some(0);
            only_padding = Some(0);
        } else {
            let more = at.is_some_and(|at| at > 0 && at + f.length < piece);
            only_padding = only_padding.filter(|_| more).map(|kept| kept + f.length);
        }
        at = at.map(|at| (at + f.length) % piece);
    }
    gaps
}

/// For a torrent that is refused after all: its files must not be known by what is left in memory (SPEC 4.1).
pub(crate) fn wipe(mut identities: Vec<Identity>) {
    identities.fill(Identity {
        file: 0,
        id: Print::Sha256([0; 32]),
    });
    #[cfg(test)]
    tests::wiped(&identities);
    black_box(&identities);
}

impl fmt::Debug for Print {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "identity of kind {}", self.kind())
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity")
    }
}

#[cfg(test)]
pub(crate) mod tests;
