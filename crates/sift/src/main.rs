//! The `sift` command (SPEC 8.9).

#![forbid(unsafe_code)]

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        cli::Action::Version => println!("sift {}", env!("CARGO_PKG_VERSION")),
        cli::Action::Help => print!("{}", cli::HELP),
        cli::Action::Usage(why) => {
            eprintln!("{why}\n\n{}", cli::HELP);
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
