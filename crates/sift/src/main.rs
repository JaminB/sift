//! The `sift` command (SPEC 8.9).

#![forbid(unsafe_code)]

mod cli;

use sift_keeper::{
    places::{self, System},
    setup,
};
use std::{io, process::ExitCode};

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
    }
    ExitCode::SUCCESS
}
