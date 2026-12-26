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
