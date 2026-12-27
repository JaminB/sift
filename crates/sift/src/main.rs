//! The `sift` command (SPEC 8.9).

#![forbid(unsafe_code)]

mod cli;
mod signals;

use sift_keeper::{
    crawler::Crawler,
    places::{self, System},
    setup, sign,
};
use sift_sys::sandbox;
use std::{
    error::Error,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    sift_keeper::run::end_on_panic();
    match cli::parse(std::env::args_os().skip(1)) {
        cli::Action::Version => println!("sift {}", env!("CARGO_PKG_VERSION")),
        cli::Action::Help => print!("{}", cli::HELP),
        cli::Action::Setup(file) => {
            let places = places::find(System::HERE, |name| std::env::var_os(name));
            let (mut input, mut out) = (io::stdin().lock(), io::stdout().lock());
            if let Err(e) = setup::run(&file, places, &mut input, &mut out) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        cli::Action::GoOn => {
            let places = places::find(System::HERE, |name| std::env::var_os(name));
            match sign::go_on(places) {
                Ok(said) => println!("{said}"),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        cli::Action::Usage(why) => {
            eprintln!("{why}\n\n{}", cli::HELP);
            return ExitCode::from(2);
        }
        cli::Action::Run => {
            if let Err(why) = run() {
                let _ = writeln!(io::stderr(), "sift: {why}");
                return ExitCode::FAILURE;
            }
        }
        cli::Action::Crawler => return crawler(),
    }
    ExitCode::SUCCESS
}

/// The keeper.
fn run() -> Result<(), Box<dyn Error>> {
    let places = places::find(System::HERE, |name| std::env::var_os(name))
        .ok_or("the environment does not say where this user's files are")?;
    let crawler = Crawler::default();
    signals::stop(crawler.stopper())?;
    // A keeper whose output was closed goes on all the same
    let _ = writeln!(
        io::stdout(),
        "Sift is running. It does not crawl yet and sends nothing. Ctrl+C ends it."
    );
    let program = std::env::current_exe()?;
    sift_keeper::run::run(&places, crawler, &program, cli::CRAWLER)
}

fn crawler() -> ExitCode {
    // Whoever types this by hand gets an answer; the keeper gives a pipe
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        eprintln!("sift starts its crawler by itself: use \"sift run\"");
        return ExitCode::from(2);
    }
    // Before anything else, since later there are more threads and files
    let held = sandbox::enter();
    // Ctrl+C, or a system that stops every process of Sift, also reaches the keeper, which then asks the crawler to stop
    // in order. Without this the crawler would die at once.
    if held.is_ok() && signals::each(|_| {}).is_err() {
        return ExitCode::FAILURE;
    }
    sift_crawler::pipe::process(held, sift_crawler::work)
}
