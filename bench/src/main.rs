//! The benchmark of issue #34: SQLite with FTS5 against redb with Tantivy, on torrents that nobody made.
//!
//! `cargo run --release -- all` does everything; `README.md` has the options, what is compared, and the choices.

mod corpus;
mod engine;
mod generate;
mod measure;
mod parts;
mod report;
mod sqlite;
mod tantive;
mod words;

use engine::Kind;
use generate::Shape;
use parts::{MORE, Place};
use report::Run;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A setting of an engine that a trial may change through the environment. A run that counts leaves them alone.
fn knob(name: &str, usual: u32) -> u32 {
    std::env::var(name).map_or(usual, |v| v.parse().expect("a number"))
}

struct Options {
    data: PathBuf,
    count: u64,
    runs: u64,
    kills: u64,
    floor: u64,
    shape: Shape,
    engine: Option<Kind>,
    run: u64,
    /// The longest that one kind of question is asked, in seconds.
    seconds: u64,
    /// Before each part, wait until the whole machine is less busy than this, in percent, but not for ever.
    quiet: f32,
    compact: bool,
}

const USAGE: &str = "sift-bench all|make|run|report [--torrents N] [--runs N] [--kills N] [--data DIR] \
    [--floor GB] [--seed N] [--unique SHARE] [--mean FILES] [--engine sqlite|tantivy --run N] \
    [--seconds N] [--quiet PERCENT] [--compact yes|no]";

fn options(args: &[String]) -> R<Options> {
    let mut o = Options {
        data: "data".into(),
        count: 1_000_000,
        runs: 3,
        kills: 5,
        floor: 20,
        shape: Shape {
            seed: 34,
            count: 0,
            unique: 0.05,
            mean: 33.0,
        },
        engine: None,
        run: 1,
        seconds: 12,
        quiet: 100.0,
        compact: true,
    };
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(USAGE.into());
        };
        match name.as_str() {
            "--data" => o.data = value.into(),
            "--torrents" => o.count = value.parse()?,
            "--runs" => o.runs = value.parse()?,
            "--kills" => o.kills = value.parse()?,
            "--floor" => o.floor = value.parse()?,
            "--seed" => o.shape.seed = value.parse()?,
            "--unique" => o.shape.unique = value.parse()?,
            "--mean" => o.shape.mean = value.parse()?,
            "--seconds" => o.seconds = value.parse()?,
            "--compact" => o.compact = value != "no",
            "--quiet" => o.quiet = value.parse()?,
            "--run" => o.run = value.parse()?,
            "--engine" => {
                let kind = Kind::ALL.into_iter().find(|k| k.name() == value);
                o.engine = Some(kind.ok_or(USAGE)?);
            }
            _ => return Err(USAGE.into()),
        }
    }
    // The load is timed by tenths
    if o.count < 10_000 {
        return Err("at least 10000 torrents".into());
    }
    o.shape.count = o.count + MORE;
    Ok(o)
}

impl Options {
    fn corpus(&self) -> PathBuf {
        self.data.join("corpus")
    }

    fn result(&self, kind: Kind, run: u64) -> PathBuf {
        self.data
            .join(format!("results/{}-{run}.json", kind.name()))
    }

    /// Makes the torrents, unless the ones asked for are there.
    fn make(&self) -> R<()> {
        let s = self.shape;
        if let Ok(a) = corpus::about(&self.corpus()) {
            return if (a.torrents, a.seed, a.unique, a.mean) == (s.count, s.seed, s.unique, s.mean)
            {
                Ok(())
            } else {
                Err(
                    "the data folder is of a run with other options: delete it or name another"
                        .into(),
                )
            };
        }
        eprintln!("making {} torrents", s.count);
        corpus::make(&self.corpus(), s)
    }

    fn part(&self, what: &str, kind: Kind) -> R<Command> {
        let mut c = Command::new(std::env::current_exe()?);
        above_others(&mut c);
        c.args(["part", what, "--engine", kind.name()]);
        c.args(["--seconds", &self.seconds.to_string()]);
        c.args(["--compact", if self.compact { "yes" } else { "no" }]);
        c.arg("--data").arg(&self.data);
        c.args([
            "--torrents",
            &self.count.to_string(),
            "--floor",
            &self.floor.to_string(),
        ]);
        Ok(c)
    }

    fn ask<T: serde::de::DeserializeOwned>(&self, what: &str, kind: Kind) -> R<T> {
        let busy = calm(self.quiet);
        eprintln!("  {what} (the machine was {busy:.0}% busy)");
        let out = self
            .part(what, kind)?
            .stderr(std::process::Stdio::inherit())
            .output()?;
        if !out.status.success() {
            return Err(format!("{} {what} failed", kind.name()).into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// One engine once, from nothing. Its files are deleted afterwards.
    fn run(&self, kind: Kind, run: u64) -> R<()> {
        eprintln!("{} run {run}", kind.name());
        let db = self.db(kind);
        clear(&db)?;
        std::fs::create_dir_all(&db)?;
        let (load, ask) = (self.ask("load", kind)?, self.ask("ask", kind)?);
        let steady = self.ask("steady", kind)?;
        eprintln!("  kills");
        let mut rng = words::Rng::new(run, 99);
        let mut kills = Vec::new();
        for _ in 0..self.kills {
            let said = parts::kill(self.part("crash", kind)?, &mut rng)?;
            let found: parts::Recover = self.ask("recover", kind)?;
            // One commit can be on the disk without having been told
            if !(said..=said + 25).contains(&found.next) && said > 0 {
                return Err(format!("said {said} and has {}", found.next).into());
            }
            kills.push(found);
        }
        let shrink = self.ask("shrink", kind)?;
        clear(&db)?;
        let result = Run {
            kind,
            load,
            ask,
            steady,
            kills,
            shrink,
        };
        let to = self.result(kind, run);
        std::fs::create_dir_all(self.data.join("results"))?;
        Ok(std::fs::write(to, serde_json::to_vec(&result)?)?)
    }

    fn db(&self, kind: Kind) -> PathBuf {
        self.data.join(kind.name())
    }

    fn report(&self) -> R<()> {
        let mut runs: Vec<Run> = Vec::new();
        for run in 1..=self.runs {
            for kind in Kind::ALL {
                if let Ok(bytes) = std::fs::read(self.result(kind, run)) {
                    runs.push(serde_json::from_slice(&bytes)?);
                }
            }
        }
        let text = report::write(
            &runs,
            &corpus::about(&self.corpus())?,
            self.count,
            &machine(),
        )?;
        std::fs::write(self.data.join("report.md"), &text)?;
        println!("{text}");
        Ok(())
    }

    /// The engines take turns, and who goes first changes, so that what else the machine does hits both. Runs whose
    /// results are there are not repeated.
    fn all(&self) -> R<()> {
        self.make()?;
        for run in 1..=self.runs {
            let mut order = Kind::ALL;
            if run % 2 == 0 {
                order.reverse();
            }
            for kind in order {
                if !self.result(kind, run).exists() {
                    self.run(kind, run)?;
                }
            }
        }
        self.report()
    }
}

/// A little ahead of other programs, both engines alike: on a shared machine the queue for a core would be measured else.
#[cfg(windows)]
fn above_others(c: &mut Command) {
    use std::os::windows::process::CommandExt;
    const ABOVE_NORMAL: u32 = 0x8000;
    c.creation_flags(ABOVE_NORMAL);
}

#[cfg(not(windows))]
fn above_others(_: &mut Command) {}

/// How busy the machine is, after waiting up to two minutes for it to be less so than `most`.
fn calm(most: f32) -> f32 {
    let start = std::time::Instant::now();
    let mut s = sysinfo::System::new();
    loop {
        s.refresh_cpu_usage();
        std::thread::sleep(std::time::Duration::from_secs(if most < 100.0 {
            3
        } else {
            1
        }));
        s.refresh_cpu_usage();
        let busy = s.global_cpu_usage();
        if busy <= most || start.elapsed().as_secs() > 120 {
            return busy;
        }
    }
}

fn clear(dir: &Path) -> R<()> {
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    Ok(())
}

fn machine() -> String {
    let mut s = sysinfo::System::new();
    s.refresh_memory();
    s.refresh_cpu_all();
    let cpu = s.cpus().first().map_or("", |c| c.brand().trim()).to_owned();
    format!(
        "{cpu}, {} threads, {} GiB, {}. SQLite {}, redb 5.0.1, Tantivy 0.27.0.",
        s.cpus().len(),
        s.total_memory() >> 30,
        sysinfo::System::long_os_version().unwrap_or_default(),
        rusqlite::version(),
    )
}

fn part(what: &str, o: &Options) -> R<()> {
    let kind = o.engine.ok_or(USAGE)?;
    let (corpus, db) = (o.corpus(), o.db(kind));
    let place = Place {
        corpus: &corpus,
        db: &db,
        kind,
        count: o.count,
        floor: o.floor * measure::GB,
        long: std::time::Duration::from_secs(o.seconds),
        compact: o.compact,
    };
    let said = match what {
        "load" => serde_json::to_string(&parts::load(&place)?)?,
        "ask" => serde_json::to_string(&parts::ask(&place)?)?,
        "steady" => serde_json::to_string(&parts::steady(&place)?)?,
        "recover" => serde_json::to_string(&parts::recover(&place)?)?,
        "shrink" => serde_json::to_string(&parts::shrink(&place)?)?,
        "crash" => return parts::crash(&place),
        _ => return Err(USAGE.into()),
    };
    println!("{said}");
    Ok(())
}

fn main() -> R<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (what, rest) = args.split_first().ok_or(USAGE)?;
    match what.as_str() {
        "all" => options(rest)?.all(),
        "make" => options(rest)?.make(),
        "report" => options(rest)?.report(),
        "run" => {
            let o = options(rest)?;
            o.make()?;
            o.run(o.engine.ok_or(USAGE)?, o.run)
        }
        "part" => {
            let (what, rest) = rest.split_first().ok_or(USAGE)?;
            part(what, &options(rest)?)
        }
        _ => Err(USAGE.into()),
    }
}
