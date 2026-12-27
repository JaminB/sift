//! The table, and what the rule of issue #34 makes of it: SQLite wins if it is within 20% on ingest and query time and
//! smaller on disk. It is applied to each row as it stands.

use crate::{
    R,
    corpus::{About, Class},
    engine::Kind,
    measure::Cost,
    parts::{Ask, Load, Recover, Shrink, Steady},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Serialize, Deserialize)]
pub struct Run {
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
    /// SQLite's cost over the other's: 1.2 is a fifth worse, whichever way the row counts.
    fn ratio(&self) -> f64 {
        let [sqlite, other] = [0, 1].map(|n| middle(&self.values[n]));
        if self.more {
            other / sqlite
        } else {
            sqlite / other
        }
    }

    fn cell(&self, n: usize) -> String {
        let (v, d) = (&self.values[n], self.digits);
        let least = v.iter().copied().fold(f64::INFINITY, f64::min);
        let most = v.iter().copied().fold(0.0, f64::max);
        format!("{:.d$} ({least:.d$} to {most:.d$})", middle(v))
    }
}

type CostOf = fn(&Run) -> &Cost;

const MIB: f64 = (1 << 20) as f64;

fn rows(runs: &[Run], count: u64) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut row = |name: &str, of, more, digits, value: &dyn Fn(&Run) -> f64| {
        let values = Kind::ALL.map(|k| runs.iter().filter(|r| r.kind == k).map(value).collect());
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
    row("Load, first tenth", No, true, 0, &|r| r.load.first);
    row("Load, last tenth", No, true, 0, &|r| r.load.last);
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
    rows
}

/// Zero where that part was left out.
fn shrunk(r: &Run, what: fn(&Shrink) -> f64) -> f64 {
    r.shrink.as_ref().map_or(0.0, what)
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

pub fn write(runs: &[Run], about: &About, count: u64, machine: &str) -> R<String> {
    let same = same_answers(runs)?;
    let rows = rows(runs, count);
    let mut out = String::new();
    let of = |k| runs.iter().filter(|r| r.kind == k).count();
    writeln!(out, "{machine}\n")?;
    writeln!(
        out,
        "{count} torrents, {:.1} files each on average, {} at most; seed {}, unique {}, mean {}. Runs: {} and {}. \
         Medians, with the least and the most.\n",
        about.files as f64 / about.torrents as f64,
        about.most_files,
        about.seed,
        about.unique,
        about.mean,
        of(Kind::Sqlite),
        of(Kind::Tantivy),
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
    write!(out, "Matches of a question, p50 and most:")?;
    for (class, m) in &runs[0].ask.matches {
        write!(out, " {class:?} {} / {};", m.p50, m.p95)?;
    }
    writeln!(
        out,
        "\n\nAll {same} questions had the same answers in every run. Kills survived: {}.\n",
        runs.iter().map(|r| r.kills.len()).sum::<usize>()
    )?;
    writeln!(
        out,
        "| | SQLite + FTS5 | redb + Tantivy | SQLite's cost, times the other's | Within 20% |"
    )?;
    writeln!(out, "| --- | --- | --- | --- | --- |")?;
    for r in &rows {
        let within = match r.of {
            Counts::No => "",
            Counts::Disk if r.ratio() < 1.0 => "smaller",
            Counts::Disk => "**not smaller**",
            _ if r.ratio() <= 1.2 => "yes",
            _ => "**no**",
        };
        writeln!(
            out,
            "| {} | {} | {} | {:.2} | {within} |",
            r.name,
            r.cell(0),
            r.cell(1),
            r.ratio()
        )?;
    }
    let holds = |of| rows.iter().filter(|r| r.of == of).all(|r| r.ratio() <= 1.2);
    let smaller = rows
        .iter()
        .filter(|r| r.of == Counts::Disk)
        .all(|r| r.ratio() < 1.0);
    let (ingest, query) = (holds(Counts::Ingest), holds(Counts::Query));
    let yes = |b| if b { "yes" } else { "no" };
    writeln!(
        out,
        "\nThe rule: within 20% on ingest: {}; on every kind of query: {}; smaller on disk: {}. So: **{}**.",
        yes(ingest),
        yes(query),
        yes(smaller),
        if ingest && query && smaller {
            "SQLite + FTS5"
        } else {
            "redb + Tantivy"
        },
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
        assert_eq!(row(false, 12.0, 10.0).ratio(), 1.2);
        assert_eq!(row(true, 50.0, 100.0).ratio(), 2.0);
        assert_eq!(row(false, 1.0, 10.0).cell(1), "10.0 (10.0 to 900.0)");
        assert_eq!(middle(&[4.0, 1.0]), 2.5);
    }
}
