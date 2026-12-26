use super::*;
use std::{
    fs,
    io::{ErrorKind, Read, Seek, Write},
    path::PathBuf,
};

/// A folder of the test's own, gone afterwards.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("sift-sys-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_new_file_is_owner_only_and_works() {
    let dir = Dir::new("new");
    let path = dir.0.join("key");
    let mut f = create(&path).unwrap();
    assert!(is(&f).unwrap());
    f.write_all(b"plum").unwrap();
    f.rewind().unwrap();
    let mut back = String::new();
    f.read_to_string(&mut back).unwrap();
    assert_eq!(back, "plum");
    // As it is found by the next start
    assert!(is(&File::open(&path).unwrap()).unwrap());
}

#[test]
fn a_file_that_is_there_is_never_taken_over() {
    let dir = Dir::new("there");
    let path = dir.0.join("key");
    fs::write(&path, "old").unwrap();
    assert_eq!(create(&path).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"old");
    assert_eq!(
        create(&dir.0.join("no/key")).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

#[cfg(unix)]
#[test]
fn a_file_others_may_open_is_seen() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("loose");
    let path = dir.0.join("key");
    let f = create(&path).unwrap();
    for (mode, tight) in [
        (0o600, true),
        (0o400, true),
        (0o640, false),
        (0o604, false),
        (0o620, false),
        (0o601, false),
    ] {
        f.set_permissions(fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(is(&f).unwrap(), tight, "{mode:o}");
    }
    assert!(system::tight(0o100600, 501, 501));
    assert!(system::tight(0o100600, 0, 501));
    assert!(!system::tight(0o100600, 502, 501));
}

#[cfg(windows)]
#[test]
fn a_file_others_may_open_is_seen() {
    let dir = Dir::new("loose");
    let path = dir.0.join("key");
    drop(create(&path).unwrap());
    let icacls = |args: &[&str]| {
        let out = std::process::Command::new("icacls")
            .arg(&path)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        is(&File::open(&path).unwrap()).unwrap()
    };
    // The system and the administrators, as in every folder of a user's profile
    assert!(icacls(&["/grant", "*S-1-5-18:F", "*S-1-5-32-544:F"]));
    // An entry that takes something away
    assert!(icacls(&["/deny", "*S-1-1-0:(X)"]));
    // Everyone, and the ordinary users of this machine
    assert!(!icacls(&["/grant", "*S-1-1-0:R"]));
    assert!(icacls(&["/remove:g", "*S-1-1-0"]));
    assert!(!icacls(&["/grant", "*S-1-5-32-545:R"]));
}

#[cfg(windows)]
#[test]
fn a_name_with_a_zero_in_it_is_refused() {
    let dir = Dir::new("zero");
    let bad = dir.0.join("key\0.txt");
    assert_eq!(create(&bad).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert!(!dir.0.join("key").exists());
}

#[cfg(windows)]
#[test]
fn unusual_access_lists_count_as_open_to_others() {
    let dir = Dir::new("lists");
    for (i, (rule, tight)) in [
        // Nobody at all: the owner can still change that, others cannot
        ("D:P", true),
        ("D:P(A;;FA;;;SY)", true),
        // No list, which means everybody
        ("D:NO_ACCESS_CONTROL", false),
        // An entry with a condition
        ("D:P(XA;;FR;;;SY;(Member_of {SID(SY)}))", false),
        ("D:P(A;;FA;;;SY)(A;;FR;;;WD)", false),
    ]
    .into_iter()
    .enumerate()
    {
        let f = system::create_with(&dir.0.join(i.to_string()), rule).unwrap();
        assert_eq!(is(&f).unwrap(), tight, "{rule}");
    }
    assert!(system::create_with(&dir.0.join("bad"), "plum").is_err());
}
