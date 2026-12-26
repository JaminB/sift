//! What the arguments ask for. Pure, so every case is a test.

use std::{ffi::OsString, path::PathBuf};

pub const HELP: &str = "\
Usage: sift setup <file>
       sift <option>

  setup <file>   import the WireGuard config in this file. Nothing is sent
  --version      print the version
  --help         print this text

Nothing else is built yet: see https://github.com/JaminB/sift/issues/73
";

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Version,
    Help,
    /// Import this file.
    Setup(PathBuf),
    /// Something that is not understood, and why. Exit code 2.
    Usage(&'static str),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Action {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Action::Usage("No option given.");
    };
    if first == "setup" {
        return match (args.next(), args.next()) {
            // An option, not a file: there is none for `setup`
            (Some(file), None) if !file.as_encoded_bytes().starts_with(b"-") => {
                Action::Setup(file.into())
            }
            _ => Action::Usage("setup takes one file: the WireGuard config to import."),
        };
    }
    if args.next().is_some() {
        return Action::Usage("Too many options.");
    }
    match first.to_str() {
        Some("--version" | "-V") => Action::Version,
        Some("--help" | "-h") => Action::Help,
        // The argument is not repeated: it could hold terminal control characters
        _ => Action::Usage("Unknown option."),
    }
}

#[cfg(test)]
mod tests;
