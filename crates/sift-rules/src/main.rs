//! `sift-rules` makes the rule set that Sift ships: it compiles the readable entries and signs what comes out (SPEC 4.3,
//! 16.3). Only the owner of the rules runs it, in the private repository. It is a program of its own so that `sift` holds
//! no way to make rules or to read readable ones, and a scan in `workspace.rs` keeps it so.
//!
//! What it says names entries by their id. It says no text of theirs, and writes none anywhere.

#![forbid(unsafe_code)]

mod tool;

use std::{io, panic, process::ExitCode};

fn main() -> ExitCode {
    // The message of a panic can quote a rule
    panic::set_hook(Box::new(|info| {
        let at = info.location().map(|at| (at.file(), at.line()));
        let (file, line) = at.unwrap_or(("?", 0));
        eprintln!("sift-rules: ended by a mistake in the program at {file}:{line}");
        std::process::exit(101);
    }));
    match tool::run(std::env::args_os().skip(1), &mut io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(why.code())
        }
    }
}
