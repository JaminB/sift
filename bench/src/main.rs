//! The benchmark of issue #34: SQLite with FTS5 against redb with Tantivy, on torrents that nobody made.
//!
//! `cargo run --release -- all` does everything; `README.md` has the options, what is compared, and the choices.

mod corpus;
mod crash;
mod crowd;
mod engine;
mod generate;
mod index;
mod measure;
mod parts;
mod report;
mod rounds;
mod sqlite;
mod store;
mod tantive;
mod variants;
mod words;

use engine::Kind;
use generate::Shape;
use parts::{MORE, Place};
use report::Run;
use std::{
    fs::File,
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
    rounds: u64,
    kills: u64,
    floor: u64,
    shape: Shape,
    engine: Option<Kind>,
    /// What a killed process said, for the one that looks after it.
    said: crash::Said,
    /// The longest that one kind of question is asked, in seconds.
    seconds: u64,
    /// Before each part, wait until the whole machine is less busy than this, in percent, but not for ever.
    quiet: f32,
    compact: bool,
}

const USAGE: &str = "sift-bench all|make|report|variants|store|index|rounds|large [--torrents N] [--rounds N] [--kills N] [--data DIR] \
    [--floor GB] [--seed N] [--unique SHARE] [--mean FILES] \
    [--seconds N] [--quiet PERCENT] [--compact yes|no]";

fn options(args: &[String]) -> R<Options> {
    let mut o = Options {
        data: "data".into(),
        count: 1_000_000,
        rounds: 3,
        kills: 5,
        floor: 20,
        shape: Shape {
            seed: 34,
            count: 0,
            unique: 0.05,
            mean: 33.0,
        },
        engine: None,
        said: crash::Said::default(),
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
            "--rounds" => o.rounds = value.parse()?,
            "--kills" => o.kills = value.parse()?,
            "--floor" => o.floor = value.parse()?,
            "--seed" => o.shape.seed = value.parse()?,
            "--unique" => o.shape.unique = value.parse()?,
            "--mean" => o.shape.mean = value.parse()?,
            "--seconds" => o.seconds = value.parse()?,
            "--compact" => o.compact = value != "no",
            "--from" => o.said.from = value.parse()?,
            "--steps" => o.said.steps = value.parse()?,
            "--quiet" => o.quiet = value.parse()?,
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

    fn result(&self, kind: Kind, round: u64) -> PathBuf {
        self.data
            .join(format!("results/{}-{round}.json", kind.name()))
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
        corpus::make(&self.corpus(), s, self.floor * measure::GB)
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
        self.answer(what, kind, self.part(what, kind)?)
    }

    fn answer<T: serde::de::DeserializeOwned>(
        &self,
        what: &str,
        kind: Kind,
        mut part: Command,
    ) -> R<T> {
        let busy = calm(self.quiet);
        eprintln!("  {} {what} (the machine was {busy:.0}% busy)", kind.name());
        let out = part.stderr(std::process::Stdio::inherit()).output()?;
        if !out.status.success() {
            return Err(format!("{} {what} failed", kind.name()).into());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// Both engines once, from nothing, one part of one and the same part of the other. So what else the machine does hits
    /// both, and the two are never compared across more time than a part takes.
    fn round(&self, round: u64) -> R<()> {
        // Who goes first changes
        let mut order = Kind::ALL;
        if round.is_multiple_of(2) {
            order.reverse();
        }
        for kind in order {
            clear(&self.db(kind))?;
            std::fs::create_dir_all(self.db(kind))?;
        }
        eprintln!("round {round}");
        let load = self.both("load", order)?;
        let ask = self.both("ask", order)?;
        let steady = self.both("steady", order)?;
        let mut kills = [Vec::new(), Vec::new()];
        let mut rng = words::Rng::new(round, 99);
        for _ in 0..self.kills {
            for (kind, kills) in order.into_iter().zip(&mut kills) {
                kills.push(self.kill(kind, &mut rng)?);
            }
        }
        // How small they get does not change from round to round, and it takes long
        let shrink = if round == 1 && self.compact {
            self.both("shrink", order)?.map(Some)
        } else {
            [None, None]
        };
        std::fs::create_dir_all(self.data.join("results"))?;
        let parts = load.into_iter().zip(ask).zip(steady).zip(kills).zip(shrink);
        for (kind, ((((load, ask), steady), kills), shrink)) in order.into_iter().zip(parts) {
            clear(&self.db(kind))?;
            let result = Run {
                by: self.by()?,
                kind,
                load,
                ask,
                steady,
                kills,
                shrink,
            };
            std::fs::write(self.result(kind, round), serde_json::to_vec(&result)?)?;
        }
        Ok(())
    }

    fn both<T: serde::de::DeserializeOwned>(&self, what: &str, order: [Kind; 2]) -> R<[T; 2]> {
        Ok([self.ask(what, order[0])?, self.ask(what, order[1])?])
    }

    fn kill(&self, kind: Kind, rng: &mut words::Rng) -> R<crash::Recover> {
        let said = crash::kill(self.part("crash", kind)?, rng)?;
        let mut look = self.part("recover", kind)?;
        look.args(["--from", &said.from.to_string()]);
        look.args(["--steps", &said.steps.to_string()]);
        self.answer("recover", kind, look)
    }

    fn db(&self, kind: Kind) -> PathBuf {
        self.data.join(kind.name())
    }

    fn report(&self) -> R<()> {
        let mut runs: Vec<Run> = Vec::new();
        for round in 1..=self.rounds {
            // One engine alone has nothing to be compared with
            if self.has(round) {
                for kind in Kind::ALL {
                    let bytes = std::fs::read(self.result(kind, round))?;
                    runs.push(serde_json::from_slice(&bytes)?);
                }
            }
        }
        if runs.iter().any(|r| r.by != runs[0].by) {
            return Err(OTHERS.into());
        }
        let about = corpus::about(&self.corpus())?;
        let text = report::write(&runs, &about, about.torrents - MORE)?;
        std::fs::write(self.data.join("report.md"), &text)?;
        println!("{text}");
        Ok(())
    }

    /// What the result does not depend on. The results go to the terminal only.
    fn variants(&self) -> R<()> {
        self.make()?;
        for kind in Kind::ALL {
            clear(&self.db(kind))?;
            let _: parts::Load = self.ask("load", kind)?;
        }
        variants::variants(&Place {
            corpus: &self.corpus(),
            db: &self.data,
            kind: Kind::Sqlite,
            count: self.count,
            floor: self.floor * measure::GB,
            long: std::time::Duration::from_secs(self.seconds),
            compact: false,
        })?;
        Kind::ALL.iter().try_for_each(|k| clear(&self.db(*k)))
    }

    fn has(&self, round: u64) -> bool {
        Kind::ALL.iter().all(|k| self.result(*k, round).exists())
    }

    /// What a result depends on, besides the torrents.
    fn by(&self) -> R<String> {
        let program = std::fs::read(std::env::current_exe()?)?;
        let mut hash = std::hash::DefaultHasher::new();
        std::hash::Hasher::write(&mut hash, &program);
        Ok(format!(
            "{} Program {:016x}, {} torrents, {} kills, {} s a kind of question, less than {} % busy.",
            machine(),
            std::hash::Hasher::finish(&hash),
            self.count,
            self.kills,
            self.seconds,
            self.quiet
        ))
    }

    /// Rounds whose results are there are not repeated.
    fn all(&self) -> R<()> {
        if self.seconds == 0 {
            return Err("no time to ask anything".into());
        }
        self.make()?;
        let by = self.by()?;
        for round in 1..=self.rounds {
            if !self.has(round) {
                self.round(round)?;
            }
            let first = std::fs::read(self.result(Kind::Sqlite, round))?;
            if serde_json::from_slice::<Run>(&first)?.by != by {
                return Err(OTHERS.into());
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

const OTHERS: &str =
    "there are results of another program or other settings: delete them or name another folder";

/// Nobody else gets this until the file is dropped. A process that was killed may hold it a moment longer.
fn alone(data: &Path, name: &str) -> R<File> {
    std::fs::create_dir_all(data)?;
    let file = File::create(data.join(name))?;
    for _ in 0..100 {
        if file.try_lock().is_ok() {
            return Ok(file);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!("another run uses {}", data.display()).into())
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
    let _alone = alone(&o.data, "part.lock")?;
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
    std::fs::create_dir_all(&db)?;
    place.room()?;
    let said = match what {
        "load" => serde_json::to_string(&parts::load(&place)?)?,
        "ask" => serde_json::to_string(&parts::ask(&place)?)?,
        "steady" => serde_json::to_string(&parts::steady(&place)?)?,
        "recover" => serde_json::to_string(&crash::recover(&place, o.said)?)?,
        "shrink" => serde_json::to_string(&parts::shrink(&place)?)?,
        "crash" => {
            // Not the code of a process that was killed
            let e = crash::crash(&place).expect_err("it works until it is killed");
            eprintln!("{e}");
            std::process::exit(2);
        }
        _ => return Err(USAGE.into()),
    };
    println!("{said}");
    Ok(())
}

fn main() -> R<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (what, rest) = args.split_first().ok_or(USAGE)?;
    match what.as_str() {
        "all" | "make" | "report" | "variants" => {
            let o = options(rest)?;
            let _alone = alone(&o.data, "run.lock")?;
            // Nor may a part still work that an earlier run left behind
            drop(alone(&o.data, "part.lock")?);
            match what.as_str() {
                "all" => o.all(),
                "make" => o.make(),
                "report" => o.report(),
                _ => o.variants(),
            }
        }
        "part" => {
            let (what, rest) = rest.split_first().ok_or(USAGE)?;
            part(what, &options(rest)?)
        }
        "store" => {
            let o = options(rest)?;
            let _alone = alone(&o.data, "run.lock")?;
            store::measure(&o)
        }
        "index" => {
            let o = options(rest)?;
            let _alone = alone(&o.data, "run.lock")?;
            index::measure(&o)
        }
        "large" => {
            let o = options(rest)?;
            let _alone = alone(&o.data, "run.lock")?;
            rounds::large(&o)
        }
        "rounds" => {
            let o = options(rest)?;
            let _alone = alone(&o.data, "run.lock")?;
            rounds::measure(&o)
        }
        "index-read" => index::read(&options(rest)?),
        _ => Err(USAGE.into()),
    }
}
