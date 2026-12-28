//! What a torrent shows only beside the others in the store (SPEC 5.3): one program under many titles, and the odd one out
//! of a title.
//!
//! **A mark is worked out, not kept.** The store keeps for each torrent the [`rows`] by which it is counted, and nothing
//! about marks. What a torrent is marked for is an answer of the rows that are there now ([`verdict`]), so it cannot differ
//! from the torrents it rests on: not after a deletion, a kill, or in a file that was written anew.
//!
//! **Everything counted here is a claim.** Copying the hashes of a program into a torrent costs nothing (SPEC 5.1), and nor
//! does a name. So no number of torrents takes a warning away but one, which the spec states ([`COMMON`]), and a torrent
//! that is not itself called like media is never more than "unusual" for what others do with its files.
//!
//! **Each answer looks at a bounded number of rows**, however many torrents there are ([`Crowd`]).

use crate::{
    code::Code,
    identity::{Print, can_contradict},
    record::Record,
    risk::{self, Risk, Sign, Signal, Started},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashSet},
};

/// A campaign is one program under so many different titles that name media.
pub const TITLES: usize = 5;
/// A program that lies beside something else in more torrents than this comes with many things. It marks only the torrents
/// that are mostly it.
pub const COMMON: usize = 20;
/// With fewer torrents of one title nothing is compared.
pub const COPIES: usize = 5;
/// So many torrents of a title are counted on either side, those that hold something to start and those that hold nothing.
/// With more, the rule finds less and never more.
pub const COMPARED: usize = 1_000;

/// Torrents that are looked at together: those that claim one program, or that have one title.
pub type Group = [u8; 17];
/// By which a torrent is counted in a group: the group, what the torrent is in it, and its title where titles are counted.
pub type Row = [u8; 26];

/// Of a group, its first byte. The rest is the identity or the key of the title.
const V1: u8 = 1;
const V2: u8 = 2;
/// Of the torrents with a v2 identity only those that no hybrid can contradict.
const V2_ALONE: u8 = 3;
const TITLE: u8 = 4;

/// What a torrent is in a group of a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// It is mostly this program and is called like media.
    Posing = 0,
    /// It has the program beside something else.
    Beside = 1,
    /// It is mostly this program, and its title does not name media.
    Plain = 2,
}

/// The same in a group of a title. Those that hold something come first, since only they can be marked.
const HOLDS: u8 = 0;
const HOLDS_NOTHING: u8 = 1;

/// The rows of the store, or of a test. Neither count may look at more rows than it is asked for, one more at most.
pub trait Crowd {
    type Error;
    /// How many different titles the rows of this group and class have, up to `most`.
    fn titles(&self, group: &Group, class: u8, most: usize) -> Result<usize, Self::Error>;
    /// How many rows of this class there are, up to `most`.
    fn count(&self, group: &Group, class: u8, most: usize) -> Result<usize, Self::Error>;
}

/// What the torrents of a group are marked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Nothing,
    /// One program under many titles of media.
    Campaign,
    /// The same, and it also lies beside something else in many torrents.
    CommonCampaign,
    /// Only the second. That marks nothing, and a hybrid can have a campaign by its other half ([`risk`]).
    Common,
    /// Those of a title that hold something to start stand out.
    Odd,
}

/// A program that a torrent claims, and what the torrent is to those who claim it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stand {
    part: Part,
    file: u32,
    code: Code,
    /// The group that has a say about this torrent. Not each group that it is counted in: see [`groups`].
    heard: Group,
}

fn group(kind: u8, of: &[u8; 16]) -> Group {
    let mut out = [kind; 17];
    out[1..].copy_from_slice(of);
    out
}

fn row(group: Group, class: u8, title: &[u8; 8]) -> Row {
    let mut out = [class; 26];
    out[..17].copy_from_slice(&group);
    out[18..].copy_from_slice(title);
    out
}

/// The group a torrent listens to by this identity, and those that count it. The hashes of whole files are left out: the
/// identity beside them says the same.
///
/// By a v1 identity both are the same. By a v2 identity two hybrids can contradict each other, and then no mark may pass
/// between them (SPEC 5.1). So a hybrid that could be contradicted listens only to those of which that can never be said:
/// torrents that are v2 alone, and hybrids that do not show it. It is counted for these, and not for its like. That finds
/// less than there is. What two hybrids with one v1 identity share they find by that one.
///
/// Neither kind of identity leads to the other, so a hybrid never adds up the torrents of its two halves.
fn groups(r: &Record, id: &Print) -> Option<(Group, Vec<Group>)> {
    match id {
        Print::V1(of) => Some((group(V1, of), vec![group(V1, of)])),
        Print::V2(of) if can_contradict(r, id) => Some((group(V2_ALONE, of), vec![group(V2, of)])),
        Print::V2(of) => {
            let all = group(V2, of);
            Some((all, vec![all, group(V2_ALONE, of)]))
        }
        Print::Sha1(_) | Print::Sha256(_) => None,
    }
}

/// Each program the torrent claims once, with the groups it is counted in.
fn stands(r: &Record) -> Vec<(Stand, Vec<Group>)> {
    let posing = title(r).is_some();
    let started = Started::of(r);
    let mut all: BTreeMap<Group, (Stand, Vec<Group>)> = BTreeMap::new();
    for i in &r.identities {
        let Some(code) = started.code(i.file) else {
            continue;
        };
        let Some((heard, counted)) = groups(r, &i.id) else {
            continue;
        };
        let length = r.files[i.file as usize].length;
        let main = i.file == r.derived.largest || length >= r.derived.total.div_ceil(2);
        let part = match (main, posing) {
            (false, _) => Part::Beside,
            (true, true) => Part::Posing,
            (true, false) => Part::Plain,
        };
        let new = Stand {
            part,
            file: i.file,
            code,
            heard,
        };
        // Several files can be the same one. It counts as the main file if one of them is
        let old = all.entry(heard).or_insert((new, counted));
        if new.part != Part::Beside && old.0.part == Part::Beside {
            old.0 = new;
        }
    }
    all.into_values().collect()
}

/// The key of the title, if the torrent's own name is one of a media release.
///
/// By the strict rule of the signals ([`risk::names_media`]) and not by the guesses: a program that is called like a film is
/// not to be marked for that, and most programs are called something with a year or a version.
fn title(r: &Record) -> Option<[u8; 16]> {
    let key = r.derived.guesses.title_key()?;
    risk::names_media(&r.name).then_some(key)
}

/// What it holds that stands out among torrents of a film, if it does: files that a person would start, or archives with a
/// password beside them. Links and documents with macros do not count, even where they take the place of the film.
fn holding(r: &Record, own: &Risk) -> Option<Signal> {
    let started = Started::of(r);
    let all = (0..).zip(&r.files);
    let all = all.filter_map(|(n, f)| Some((f.length, Reverse(n), started.code(n)?)));
    let files = all.clone().count() as u32;
    if let Some((_, Reverse(file), code)) = all.max() {
        return Some(Signal {
            sign: Sign::OddOneOut,
            points: 40,
            code: Some(code),
            file: Some(file),
            files,
        });
    }
    // Of a film that is itself called "Password" this says nothing
    let password = |s: &&Signal| s.sign == Sign::Password && !risk::names_password(&r.name);
    own.signals().iter().find(password).map(|s| Signal {
        sign: Sign::OddOneOut,
        points: 40,
        ..*s
    })
}

/// By what a torrent is counted, in order and each once: at most three for each file that keeps an identity, and one for
/// its title. Only for what a person would start, and never a name: a title is eight bytes of a digest.
///
/// The store keeps these. Whatever gives other rows for any torrent needs a new schema there, as does a change of what they
/// follow from: the rules for names of media and for files that are started.
pub fn rows(r: &Record) -> Vec<Row> {
    let title = title(r);
    let short = title.map_or([0; 8], |t| *t.first_chunk().expect("8 of 16 bytes"));
    let mut out = Vec::new();
    for (stand, counted) in stands(r) {
        let of = match stand.part {
            Part::Posing => &short,
            Part::Beside | Part::Plain => &[0; 8],
        };
        out.extend(counted.iter().map(|g| row(*g, stand.part as u8, of)));
    }
    if let Some(title) = title {
        let class = match holding(r, &risk::risk(r)) {
            Some(_) => HOLDS,
            None => HOLDS_NOTHING,
        };
        out.push(row(group(TITLE, &title), class, &[0; 8]));
    }
    out.sort_unstable();
    out
}

/// The group of a row.
pub fn group_of(row: &Row) -> Group {
    *row.first_chunk().expect("17 of 26 bytes")
}

/// Whether one more or less such row can change the verdict of its group.
pub fn counts(row: &Row) -> bool {
    row[0] == TITLE || row[17] != Part::Plain as u8
}

/// The rows of the torrents whose marks can be others when this group has another verdict: those of which group, and up to
/// which class.
///
/// Who listens to [`V2_ALONE`] is counted in [`V2`], and the other way round all of the first are in the second.
pub fn touched(group: &Group) -> (Group, u8) {
    match group[0] {
        TITLE => (*group, HOLDS),
        V2_ALONE => (
            self::group(V2, group.last_chunk().expect("16 of 17 bytes")),
            u8::MAX,
        ),
        _ => (*group, u8::MAX),
    }
}

/// Looks at about [`TITLES`] and [`COMMON`] rows for a program, and at twice [`COMPARED`] for a title.
pub fn verdict<C: Crowd>(crowd: &C, group: &Group) -> Result<Verdict, C::Error> {
    if group[0] == TITLE {
        let holding = crowd.count(group, HOLDS, COMPARED)?;
        // The usual case, and the short one
        if holding == 0 {
            return Ok(Verdict::Nothing);
        }
        let without = crowd.count(group, HOLDS_NOTHING, COMPARED)?;
        return Ok(match stand_out(holding, without) {
            true => Verdict::Odd,
            false => Verdict::Nothing,
        });
    }
    // Different titles are different torrents, so there are as many of these
    let campaign = crowd.titles(group, Part::Posing as u8, TITLES)? >= TITLES;
    // Without a campaign this matters only to hybrids, and they see each other by v1
    let common = (campaign || group[0] == V1)
        && crowd.count(group, Part::Beside as u8, COMMON + 1)? > COMMON;
    Ok(match (campaign, common) {
        (true, true) => Verdict::CommonCampaign,
        (true, false) => Verdict::Campaign,
        (false, true) => Verdict::Common,
        (false, false) => Verdict::Nothing,
    })
}

/// Whether each of those that hold something is odd: there are enough torrents, and of the others at least four fifths hold
/// nothing. All of them see the same, so all or none are.
fn stand_out(holding: usize, without: usize) -> bool {
    let all = holding + without;
    holding > 0 && all >= COPIES && 5 * without >= 4 * (all - 1)
}

/// All signals of a torrent that is in this crowd: those of the torrent alone ([`risk::risk`]) and those that the others
/// bring.
///
/// A hybrid's file that is common by one of its identities is so by the other: who shares either cannot contradict it there.
pub fn risk<C: Crowd>(r: &Record, crowd: &C) -> Result<Risk, C::Error> {
    let own = risk::risk(r);
    let title = title(r);
    let (mut campaign, mut elsewhere) = (Vec::new(), Vec::new());
    let (mut said, mut common) = (Vec::new(), HashSet::new());
    for (stand, _) in stands(r) {
        let verdict = verdict(crowd, &stand.heard)?;
        if matches!(verdict, Verdict::Common | Verdict::CommonCampaign) {
            common.insert(stand.file);
        }
        if matches!(verdict, Verdict::Campaign | Verdict::CommonCampaign) {
            said.push(stand);
        }
    }
    for stand in said {
        let marked = match stand.part {
            Part::Posing => true,
            Part::Beside => title.is_some() && !common.contains(&stand.file),
            Part::Plain => false,
        };
        let these = if marked {
            &mut campaign
        } else {
            &mut elsewhere
        };
        these.push(stand);
    }
    let signal = |sign, points, mut these: Vec<Stand>| {
        // The file that shows it best first. A hybrid can claim one by both of its halves
        these.sort_unstable_by_key(|s| (s.part, s.file));
        these.dedup_by_key(|s| s.file);
        Signal {
            sign,
            points,
            code: Some(these[0].code),
            file: Some(these[0].file),
            files: these.len() as u32,
        }
    };
    let mut more = Vec::new();
    if !campaign.is_empty() {
        more.push(signal(Sign::Campaign, 60, campaign));
    } else if !elsewhere.is_empty() {
        // Shown, and no more than that: whatever the torrent has already, this does not make it suspicious
        let points = u8::from(own.score() + 1 != risk::SUSPICIOUS);
        more.push(signal(Sign::Elsewhere, points, elsewhere));
    }
    if let (Some(title), Some(held)) = (title, holding(r, &own))
        && verdict(crowd, &group(TITLE, &title))? == Verdict::Odd
    {
        more.push(held);
    }
    Ok(own.with(more))
}

#[cfg(test)]
mod tests;
