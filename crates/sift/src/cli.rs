//! What the arguments ask for. Pure, so every case is a test.

use std::{ffi::OsString, path::PathBuf};

pub const HELP: &str = "\
Usage: sift run
       sift setup <file>
       sift go-on
       sift <option>

  run            start Sift; Ctrl+C ends it. It crawls the DHT through the way out that sift.toml
                 names and stores what passes the filter; without a way out it sends nothing.
                 Without a signed rule set it does not start, and there is none yet
  setup <file>   import the WireGuard config in this file. Nothing is sent
  go-on          send again after a VPN that was seen is gone (mode \"direct\"). Holds until
                 a VPN is seen again
  --version      print the version
  --help         print this text

The rest is not built yet: see https://github.com/JaminB/sift/issues/73
";

/// How the keeper asks for the crawler.
pub const CRAWLER: &str = "crawler";

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Run,
    /// The keeper starts this program again as its crawler. Not in the help: it is of no use by hand.
    Crawler,
    Version,
    Help,
    /// The owner does without the VPN that was seen.
    GoOn,
    /// Import this file.
    Setup(PathBuf),
    /// Something that is not understood, and why. Exit code 2.
    Usage(&'static str),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Action {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Action::Usage("No command given.");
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
        return Action::Usage("Too many arguments.");
    }
    match first.to_str() {
        Some("run") => Action::Run,
        Some("go-on") => Action::GoOn,
        Some(CRAWLER) => Action::Crawler,
        Some("--version" | "-V") => Action::Version,
        Some("--help" | "-h") => Action::Help,
        // The argument is not repeated: it could hold terminal control characters
        _ => Action::Usage("Unknown command or option."),
    }
}

#[cfg(test)]
mod tests;
