use super::*;
use std::path::Path;

const ROOT: &str = if cfg!(windows) { "C:\\" } else { "/" };

fn at(system: System, vars: &[(&str, &str)]) -> Option<(PathBuf, PathBuf)> {
    let found = find(system, |name| {
        let (_, v) = vars.iter().find(|(n, _)| *n == name)?;
        // `~` stands for an absolute path of the system the test runs on
        Some(v.replace('~', ROOT).into())
    })?;
    Some((found.config, found.data))
}

fn want(config: &str, data: &str) -> Option<(PathBuf, PathBuf)> {
    let root = Path::new(ROOT);
    Some((root.join(config).join("sift.toml"), root.join(data)))
}

#[test]
fn each_system_has_its_places() {
    assert_eq!(
        at(
            System::Windows,
            &[("APPDATA", "~r"), ("LOCALAPPDATA", "~l")]
        ),
        want("r/sift", "l/sift")
    );
    let mac = "h/Library/Application Support/sift";
    assert_eq!(at(System::Mac, &[("HOME", "~h")]), want(mac, mac));
    assert_eq!(
        at(System::Other, &[("HOME", "~h")]),
        want("h/.config/sift", "h/.local/share/sift")
    );
    assert_eq!(
        at(
            System::Other,
            &[("XDG_CONFIG_HOME", "~c"), ("XDG_DATA_HOME", "~d")]
        ),
        want("c/sift", "d/sift")
    );
}

#[test]
fn a_path_that_is_not_absolute_is_passed_over() {
    assert_eq!(
        at(
            System::Other,
            &[
                ("HOME", "~h"),
                ("XDG_CONFIG_HOME", "c"),
                ("XDG_DATA_HOME", "")
            ]
        ),
        want("h/.config/sift", "h/.local/share/sift")
    );
    assert_eq!(at(System::Other, &[("HOME", "h")]), None);
    assert_eq!(at(System::Mac, &[]), None);
    assert_eq!(at(System::Windows, &[("APPDATA", "~r")]), None);
}

#[cfg(windows)]
#[test]
fn a_profile_on_another_machine_is_refused() {
    let share = r"\\host\share\roam";
    assert_eq!(
        at(
            System::Windows,
            &[("APPDATA", share), ("LOCALAPPDATA", "~l")]
        ),
        None
    );
    assert_eq!(
        at(
            System::Windows,
            &[("APPDATA", "~r"), ("LOCALAPPDATA", share)]
        ),
        None
    );
}
