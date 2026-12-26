//! What the arguments ask for. Pure, so every case is a test.

use std::ffi::OsString;

pub const HELP: &str = "\
Usage: sift <option>

  --version   print the version
  --help      print this text

Nothing else is built yet: see https://github.com/JaminB/sift/issues/73
";

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Version,
    Help,
    /// Something that is not understood, and why. Exit code 2.
    Usage(&'static str),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Action {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Action::Usage("No option given.");
    };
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
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Action {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn known_options() {
        assert_eq!(p(&["--version"]), Action::Version);
        assert_eq!(p(&["-V"]), Action::Version);
        assert_eq!(p(&["--help"]), Action::Help);
        assert_eq!(p(&["-h"]), Action::Help);
    }

    #[test]
    fn anything_else_is_refused() {
        for args in [
            &[][..],
            &[""],
            &["version"],
            &["--Version"],
            &["run"],
            &["--version", "--help"],
        ] {
            assert!(matches!(p(args), Action::Usage(_)), "{args:?}");
        }
    }
}
