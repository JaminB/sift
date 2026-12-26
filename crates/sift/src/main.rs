//! The `sift` command (SPEC 8.9).

#![forbid(unsafe_code)]

mod cli;
mod signals;

use sift_keeper::{
    crawler::Crawler,
    places::{self, System},
    setup,
};
use std::{
    error::Error,
    io::{self, IsTerminal},
    process::{self, ExitCode},
};

fn main() -> ExitCode {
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
        cli::Action::Usage(why) => {
            eprintln!("{why}\n\n{}", cli::HELP);
            return ExitCode::from(2);
        }
        cli::Action::Run => {
            if let Err(why) = run() {
                eprintln!("sift: {why}");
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
    let stopper = crawler.stopper();
    signals::each(move || stopper.stop())?;
    println!("Sift is running. It does not crawl yet and sends nothing. Ctrl+C ends it.");
    let program = std::env::current_exe()?;
    sift_keeper::run::run(&places, crawler, &program, cli::CRAWLER)
}

fn crawler() -> ExitCode {
    // Whoever types this by hand gets an answer; the keeper gives a pipe
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        eprintln!("sift starts its crawler by itself: use \"sift run\"");
        return ExitCode::from(2);
    }
    // A panic message can hold what a stranger sent, and an abort can leave a memory dump with all of it on the disk
    // (SPEC 4.1). So a panic only ends the process, and the keeper sees that it is gone.
    std::panic::set_hook(Box::new(|_| process::exit(101)));
    // Ctrl+C, or a system that stops every process of Sift, also reaches the keeper, which then asks the crawler to stop
    // in order. Without this the crawler would die at once.
    if signals::each(|| {}).is_err() {
        return ExitCode::FAILURE;
    }
    let ended = sift_crawler::pipe::run(
        io::stdin(),
        io::stdout(),
        || process::exit(1),
        sift_crawler::work,
    );
    // The reason has nowhere to go: the keeper is gone, or knows
    if ended.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
