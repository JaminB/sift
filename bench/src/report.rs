//! The table, and what the rule of issue #34 makes of it: SQLite wins if it is within 20% on ingest and query time and
//! smaller on disk. Each round compares the two within itself, and a row counts only if all rounds say the same.

use crate::{
    R,
    corpus::{About, Class},
    crash::Recover,
    engine::Kind,
    measure::Cost,
    parts::{Ask, Load, Shrink, Steady},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Serialize, Deserialize)]
pub struct Run {
    /// The machine, the program and its settings.
    pub by: String,
    pub kind: Kind,
    pub load: Load,
    pub ask: Ask,
    pub steady: Steady,
    pub kills: Vec<Recover>,
    pub shrink: Option<Shrink>,
}

#[derive(Clone, Copy, PartialEq)]
enum Counts {
    Ingest,
    Query,
    Disk,
    /// Shown, and no part of the rule.
    No,
}

struct Row {
    name: String,
    of: Counts,
    /// More is better.
    more: bool,
    digits: usize,
    values: [Vec<f64>; 2],
}

fn middle(values: &[f64]) -> f64 {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => f64::NAN,
        n if n % 2 == 1 => v[n / 2],
        n => (v[n / 2 - 1] + v[n / 2]) / 2.0,
    }
}

impl Row {
    /// SQLite's cost over the other's in each round: 1.2 is a fifth worse, whichever way the row counts.
    fn ratios(&self) -> Vec<f64> {
        let pairs = self.values[0].iter().zip(&self.values[1]);
        pairs
            .map(|(a, b)| if self.more { b / a } else { a / b })
            .collect()
    }

    /// Whether every round is at `most` or below, or every one above. `None`: they differ, so nobody can say.
    fn holds(&self, most: f64) -> Option<bool> {
        let below = self.ratios().iter().filter(|r| **r <= most).count();
        match below {
            // Nothing to compare says nothing
            _ if self.ratios().is_empty() => None,
            0 => Some(false),
            n if n == self.ratios().len() => Some(true),
            _ => None,
        }
    }

    fn judged(&self) -> Option<bool> {
        self.holds(if self.of == Counts::Disk { 0.999 } else { 1.2 })
    }

    fn cell(&self, n: usize) -> String {
        spread(&self.values[n], self.digits)
    }
}

fn spread(v: &[f64], d: usize) -> String {
    let least = v.iter().copied().fold(f64::INFINITY, f64::min);
    let most = v.iter().copied().fold(0.0, f64::max);
    if v.is_empty() {
        return "not run".to_owned();
    }
    if v.len() < 2 {
        return format!("{:.d$}", middle(v));
    }
    format!("{:.d$} ({least:.d$} to {most:.d$})", middle(v))
}

type CostOf = fn(&Run) -> &Cost;

const MIB: f64 = (1 << 20) as f64;

fn rows(runs: &[Run], count: u64) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut row = |name: &str, of, more, digits, value: &dyn Fn(&Run) -> f64| {
        let values = Kind::ALL.map(|k| {
            let of = runs.iter().filter(|r| r.kind == k).map(value);
            of.filter(|v| v.is_finite()).collect()
        });
        rows.push(Row {
            name: name.to_owned(),
            of,
            more,
            digits,
            values,
        });
    };
    use Counts::{Disk, Ingest, No, Query};
    row(
        "Load, torrents/s, settling included",
        Ingest,
        true,
        0,
        &|r| r.load.rate,
    );
    let tenth = count as f64 / 10.0;
    row("Load, first tenth", No, true, 0, &|r| {
        tenth / r.load.tenths[0]
    });
    row("Load, last tenth", No, true, 0, &|r| {
        tenth / r.load.tenths[9]
    });
    row("Load, CPU seconds", No, false, 0, &|r| {
        r.load.cost.cpu_ms as f64 / 1e3
    });
    row(
        "25 to a commit, torrents/s, settling included",
        Ingest,
        true,
        0,
        &|r| r.steady.rate,
    );
    row("One such commit, p50 ms", No, false, 1, &|r| {
        r.steady.commit_ms.p50
    });
    row("One such commit, p95 ms", No, false, 1, &|r| {
        r.steady.commit_ms.p95
    });
    row("25 to a commit, CPU ms a torrent", No, false, 2, &|r| {
        r.steady.cpu_ms
    });
    row("Met again, torrents/s", No, true, 0, &|r| {
        r.steady.sight_rate
    });
    row("Deleted, torrents/s", No, true, 0, &|r| {
        r.steady.delete_rate
    });
    for class in Class::ALL {
        row(&format!("{class:?}, warm p50 ms"), Query, false, 2, &|r| {
            r.ask.warm[&class].p50
        });
        row(&format!("{class:?}, warm p95 ms"), No, false, 2, &|r| {
            r.ask.warm[&class].p95
        });
        row(&format!("{class:?}, cold p50 ms"), No, false, 1, &|r| {
            r.ask.cold[&class].p50
        });
        row(
            &format!("{class:?}, while 100/s come in, p50 ms"),
            No,
            false,
            2,
            &|r| r.ask.during[&class].p50,
        );
        row(
            &format!("{class:?}, while 100/s come in, p95 ms"),
            No,
            false,
            2,
            &|r| r.ask.during[&class].p95,
        );
        if !matches!(class, Class::Prefix | Class::Filtered) {
            row(
                &format!("{class:?}, by text score alone, warm p50 ms"),
                No,
                false,
                2,
                &|r| r.ask.plain[&class].p50,
            );
        }
    }
    row(
        "One torrent with its files, warm p50 ms",
        No,
        false,
        3,
        &|r| r.ask.fetch_warm_ms.p50,
    );
    row("Open, cold, p50 ms", No, false, 1, &|r| {
        r.ask.open_cold_ms.p50
    });
    row("Open, warm, p50 ms", No, false, 1, &|r| {
        r.ask.open_warm_ms.p50
    });
    row("Open after a kill, slowest ms", No, false, 1, &|r| {
        r.kills.iter().map(|k| k.open_ms).fold(0.0, f64::max)
    });
    let per = count as f64;
    row(
        "Disk after loading, bytes a torrent",
        Disk,
        false,
        0,
        &|r| r.load.size as f64 / per,
    );
    row("Of that the store", No, false, 0, &|r| {
        r.load.store_size as f64 / per
    });
    row(
        "Disk after compacting, bytes a torrent",
        No,
        false,
        0,
        &|r| shrunk(r, |s| s.size as f64 / s.torrents as f64),
    );
    row(
        "Written while loading, times the size",
        No,
        false,
        1,
        &|r| r.load.cost.written as f64 / r.load.size as f64,
    );
    row(
        "Written for a new torrent, 25 to a commit, KiB",
        No,
        false,
        1,
        &|r| r.steady.written / 1024.0,
    );
    row("Written for one met again, KiB", No, false, 1, &|r| {
        r.steady.sight_written / 1024.0
    });
    let costs: [(&str, CostOf); 3] = [
        ("loading", |r| &r.load.cost),
        ("25 to a commit", |r| &r.steady.cost),
        ("asking", |r| &r.ask.cost),
    ];
    for (when, cost) in costs {
        row(
            &format!("Most memory of its own, {when}, MiB"),
            No,
            false,
            0,
            &|r| cost(r).own as f64 / MIB,
        );
        row(
            &format!("Most memory with mapped files, {when}, MiB"),
            No,
            false,
            0,
            &|r| cost(r).resident as f64 / MIB,
        );
    }
    row("Index written anew after a purge, s", No, false, 1, &|r| {
        shrunk(r, |s| s.purge_s)
    });
    row("Compacting, s", No, false, 1, &|r| {
        shrunk(r, |s| s.compact_s)
    });
    rows.insert(
        1,
        Row {
            name: "Load, each tenth as fast as in its best round".to_owned(),
            of: No,
            more: true,
            digits: 0,
            values: Kind::ALL.map(|k| vec![count as f64 / undisturbed(runs, k)]),
        },
    );
    rows
}

/// Seconds to load if every tenth took what it took in its quickest round, and settling likewise. Other programs stop an
/// engine for many seconds now and then, and seldom twice at the same place.
fn undisturbed(runs: &[Run], kind: Kind) -> f64 {
    let loads = || runs.iter().filter(|r| r.kind == kind).map(|r| &r.load);
    let least = |of: &dyn Fn(&Load) -> f64| loads().map(of).fold(f64::INFINITY, f64::min);
    (0..10).map(|n| least(&|l| l.tenths[n])).sum::<f64>() + least(&|l| l.settle_s)
}

/// No number where that part was left out.
fn shrunk(r: &Run, what: fn(&Shrink) -> f64) -> f64 {
    r.shrink.as_ref().map_or(f64::NAN, what)
}

/// Every run must have found the same torrents for the same question.
pub fn same_answers(runs: &[Run]) -> R<usize> {
    let mut all = runs.iter();
    let Some(first) = all.next() else {
        return Err("no runs".into());
    };
    for r in all {
        for (n, (a, b)) in first.ask.answers.iter().zip(&r.ask.answers).enumerate() {
            if a != b {
                return Err(format!(
                    "question {n}: {} finds {} torrents, {} finds {}, or in another order",
                    first.kind.name(),
                    a.0,
                    r.kind.name(),
                    b.0
                )
                .into());
            }
        }
        if first.ask.answers.len() != r.ask.answers.len() {
            return Err("not the same questions".into());
        }
    }
    Ok(first.ask.answers.len())
}

pub fn write(runs: &[Run], about: &About, count: u64) -> R<String> {
    let same = same_answers(runs)?;
    let rows = rows(runs, count);
    let mut out = String::new();
    let of = |k| runs.iter().filter(|r| r.kind == k).count();
    writeln!(out, "{}\n", runs[0].by)?;
    writeln!(
        out,
        "{count} torrents, {:.1} files each on average, {} at most; seed {}, unique {}, mean {}. Rounds: {}. \
         Medians, with the least and the most. Warm: of each question its \
         quickest answer.\n",
        about.files as f64 / about.torrents as f64,
        about.most_files,
        about.seed,
        about.unique,
        about.mean,
        of(Kind::Sqlite),
    )?;
    let per = about.torrents as f64;
    writeln!(
        out,
        "Bytes a torrent before an engine adds anything: record {:.0}, file list {:.0}, keys {:.0} (in the record once \
         already), searched text {:.0} (not stored).\n",
        about.record_bytes as f64 / per,
        about.list_bytes as f64 / per,
        about.key_bytes as f64 / per,
        about.text_bytes as f64 / per,
    )?;
    write!(out, "Matches of a question, p50 and p95:")?;
    for (class, m) in &runs[0].ask.matches {
        write!(out, " {class:?} {} / {};", m.p50, m.p95)?;
    }
    writeln!(
        out,
        "\n\nAll {same} questions had the same answers in every run. Kills survived: {}, each after {} steps \
         or more.\n",
        runs.iter().map(|r| r.kills.len()).sum::<usize>(),
        runs.iter()
            .flat_map(|r| &r.kills)
            .map(|k| k.steps)
            .min()
            .unwrap_or(0)
    )?;
    for kind in Kind::ALL {
        let Some(run) = runs.iter().find(|r| r.kind == kind) else {
            continue;
        };
        write!(
            out,
            "Bytes a torrent in {}, on the disk (and put in):",
            kind.name()
        )?;
        for (name, data, room) in &run.load.rooms {
            let [data, room] = [data, room].map(|n| *n as f64 / count as f64);
            if room >= 1.0 {
                write!(out, " {name} {room:.0} ({data:.0});")?;
            }
        }
        writeln!(out, "\n")?;
    }
    writeln!(
        out,
        "| | SQLite + FTS5 | redb + Tantivy | SQLite's cost, times the other's in the same round | Within 20% |"
    )?;
    writeln!(out, "| --- | --- | --- | --- | --- |")?;
    for r in &rows {
        let within = match (r.of, r.judged()) {
            (Counts::No, _) => "",
            (_, None) => "not clear",
            (Counts::Disk, Some(true)) => "smaller",
            (Counts::Disk, Some(false)) => "**not smaller**",
            (_, Some(true)) => "yes",
            (_, Some(false)) => "**no**",
        };
        writeln!(
            out,
            "| {} | {} | {} | {} | {within} |",
            r.name,
            r.cell(0),
            r.cell(1),
            spread(&r.ratios(), 2)
        )?;
    }
    let holds = |of| {
        let mut all = Some(true);
        for r in rows.iter().filter(|r| r.of == of) {
            match r.judged() {
                Some(true) => {}
                Some(false) => return Some(false),
                None => all = None,
            }
        }
        all
    };
    let three = [Counts::Ingest, Counts::Query, Counts::Disk].map(holds);
    let [ingest, query, smaller] = three.map(|h| match h {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not clear",
    });
    let so = if three.contains(&Some(false)) {
        "redb + Tantivy"
    } else if three.contains(&None) {
        "these rounds do not say"
    } else {
        "SQLite + FTS5"
    };
    writeln!(
        out,
        "\nThe rule: within 20% on ingest: {ingest}; on every kind of query: {query}; smaller on disk: {smaller}. \
         So: **{so}**."
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(more: bool, sqlite: f64, other: f64) -> Row {
        Row {
            name: String::new(),
            of: Counts::Query,
            more,
            digits: 1,
            values: [vec![sqlite; 3], vec![other, other, 900.0]],
        }
    }

    #[test]
    fn a_ratio_over_one_is_worse_for_sqlite_either_way() {
        assert_eq!(row(false, 12.0, 10.0).ratios()[0], 1.2);
        assert_eq!(row(true, 50.0, 100.0).ratios()[0], 2.0);
        assert_eq!(row(false, 1.0, 10.0).cell(1), "10.0 (10.0 to 900.0)");
        assert_eq!(middle(&[4.0, 1.0]), 2.5);
    }

    #[test]
    fn rounds_that_differ_decide_nothing() {
        assert_eq!(row(false, 12.0, 10.0).judged(), Some(true));
        // The last round has 900
        assert_eq!(row(false, 13.0, 10.0).judged(), None);
        assert_eq!(row(true, 10.0, 13.0).judged(), Some(false));
        let mut disk = row(false, 10.0, 10.0);
        disk.values[1] = vec![10.0; 3];
        disk.of = Counts::Disk;
        assert_eq!(disk.judged(), Some(false));
        disk.values = [vec![1.0], Vec::new()];
        assert_eq!(disk.judged(), None);
    }
}
