use super::*;
use std::time::Duration;

/// A folder of the test's own, gone afterwards. Never the real data directory.
pub(crate) struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("sift-keeper-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    pub fn names(&self) -> Vec<String> {
        let mut all: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        all.sort();
        all
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Lets every account on this machine read the file.
pub(crate) fn loosen(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap();
        assert!(out.status.success());
    }
}

const NOW: SystemTime = UNIX_EPOCH;

fn plum(bytes: &[u8]) -> Option<String> {
    let text = str::from_utf8(bytes).ok()?;
    text.starts_with("plum").then(|| text.to_owned())
}

fn put(data: &Data, file: Kept, text: &str) -> Result<(), Error> {
    data.save(file, |f| f.write_all(text.as_bytes()))
}

fn get(data: &Data, file: Kept) -> Result<Loaded<String>, Error> {
    data.load(file, NOW, plum)
}

#[test]
fn every_file_comes_back_as_written() {
    let dir = Dir::new("back");
    let data = Data::open(&dir.0.join("a/b")).unwrap();
    for file in Kept::ALL {
        assert_eq!(get(&data, file), Ok(Loaded::Missing), "{file:?}");
        put(&data, file, "plum 1").unwrap();
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 1".into())));
        let secret = owner_only::is(&File::open(data.dir().join(file.name())).unwrap()).unwrap();
        // The others may or may not be, as the folder has it
        assert!(secret || !file.owner_only(), "{file:?}");
        if file == Kept::InstallKey {
            assert_eq!(
                put(&data, file, "plum 2"),
                Err(Error::Exists("install.key"))
            );
            assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 1".into())));
        } else {
            put(&data, file, "plum 2").unwrap();
            assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 2".into())));
        }
    }
}

#[test]
fn which_files_are_secret_and_which_are_never_set_aside() {
    let which = |ask: fn(Kept) -> bool| {
        Kept::ALL
            .into_iter()
            .filter(|k| ask(*k))
            .map(Kept::name)
            .collect::<Vec<_>>()
    };
    assert_eq!(which(Kept::owner_only), ["install.key", "endpoint.json"]);
    assert_eq!(
        which(|k| !k.replaceable()),
        ["rules/rules.bin", "install.key", "deny.bin", "files.bin"]
    );
}

#[test]
fn an_unreadable_file_is_set_aside_or_left_alone() {
    let dir = Dir::new("damaged");
    let data = Data::open(&dir.0).unwrap();
    fs::create_dir(dir.0.join("rules")).unwrap();
    for file in Kept::ALL {
        let path = dir.0.join(file.name());
        for damage in [&b"pl"[..], b"", b"\xff\xff"] {
            // Made owner-only, so that it is the damage that is seen
            let _ = fs::remove_file(&path);
            owner_only::create(&path)
                .unwrap()
                .write_all(damage)
                .unwrap();
            if file.replaceable() {
                assert_eq!(get(&data, file), Ok(Loaded::SetAside), "{file:?}");
                assert_eq!(get(&data, file), Ok(Loaded::Missing));
            } else {
                assert_eq!(get(&data, file), Err(Error::Unreadable(file.name())));
                assert_eq!(fs::read(&path).unwrap(), damage, "{file:?}");
            }
        }
    }
    // Three of each within one second, and every one is still there
    let aside: Vec<_> = dir
        .names()
        .into_iter()
        .filter(|n| n.contains("unusable"))
        .collect();
    assert_eq!(
        aside,
        [
            "endpoint.json.unusable-0",
            "endpoint.json.unusable-0-2",
            "endpoint.json.unusable-0-3",
            "nodes.bin.unusable-0",
            "nodes.bin.unusable-0-2",
            "nodes.bin.unusable-0-3",
        ]
    );
}

#[test]
fn a_file_set_aside_carries_the_time() {
    let dir = Dir::new("time");
    let data = Data::open(&dir.0).unwrap();
    fs::write(dir.0.join("nodes.bin"), "pear").unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(data.load(Kept::Nodes, now, plum), Ok(Loaded::SetAside));
    assert_eq!(dir.names(), ["nodes.bin.unusable-1700000000", "sift.lock"]);
}

#[test]
fn a_folder_or_too_much_in_place_of_a_file_is_unreadable() {
    let dir = Dir::new("folder");
    let data = Data::open(&dir.0).unwrap();
    fs::create_dir(dir.0.join("nodes.bin")).unwrap();
    assert_eq!(get(&data, Kept::Nodes), Ok(Loaded::SetAside));
    fs::create_dir(dir.0.join("deny.bin")).unwrap();
    assert_eq!(get(&data, Kept::Deny), Err(Error::Unreadable("deny.bin")));

    let max = Kept::Rules.max() as usize;
    let full = |n| format!("plum{}", "m".repeat(n - 4));
    put(&data, Kept::Rules, &full(max)).unwrap();
    assert!(matches!(get(&data, Kept::Rules), Ok(Loaded::Fine(_))));
    put(&data, Kept::Rules, &full(max + 1)).unwrap();
    assert_eq!(
        get(&data, Kept::Rules),
        Err(Error::Unreadable("rules/rules.bin"))
    );
}

#[test]
fn a_write_cut_off_half_way_leaves_the_old_file() {
    let dir = Dir::new("cut");
    let data = Data::open(&dir.0).unwrap();
    for file in [Kept::Nodes, Kept::Endpoint] {
        let temporary = format!("{}.tmp", file.name());
        put(&data, file, "plum 1").unwrap();
        // The disk fills up
        let cut = data.save(file, |f| {
            f.write_all(b"plu")?;
            Err(io::ErrorKind::StorageFull.into())
        });
        assert_eq!(cut, Err(Error::Io(file.name(), io::ErrorKind::StorageFull)));
        assert!(!dir.names().contains(&temporary));
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 1".into())));
        // The machine stops: the half stays, is never read, and is in nobody's way
        fs::write(dir.0.join(&temporary), "plu").unwrap();
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 1".into())));
        put(&data, file, "plum 2").unwrap();
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plum 2".into())));
        assert!(!dir.names().contains(&temporary));
    }
}

/// The half that was left could be open to others. The next secret must not go into it.
#[test]
fn a_secret_is_never_written_into_a_file_that_was_there() {
    let dir = Dir::new("reuse");
    let data = Data::open(&dir.0).unwrap();
    let temporary = dir.0.join("endpoint.json.tmp");
    fs::write(&temporary, "").unwrap();
    loosen(&temporary);
    put(&data, Kept::Endpoint, "plum").unwrap();
    assert_eq!(get(&data, Kept::Endpoint), Ok(Loaded::Fine("plum".into())));
    // Something in the way that cannot be removed is an error
    fs::create_dir(&temporary).unwrap();
    assert!(matches!(
        put(&data, Kept::Endpoint, "plum 2"),
        Err(Error::Io("endpoint.json", _))
    ));
    assert_eq!(get(&data, Kept::Endpoint), Ok(Loaded::Fine("plum".into())));
}

#[test]
fn a_secret_others_can_open_is_refused_and_left() {
    let dir = Dir::new("loose");
    let data = Data::open(&dir.0).unwrap();
    for file in [Kept::InstallKey, Kept::Endpoint] {
        put(&data, file, "plum").unwrap();
        loosen(&dir.0.join(file.name()));
        assert_eq!(get(&data, file), Err(Error::Loose(file.name())));
        assert!(dir.0.join(file.name()).exists());
    }
    // A file without a secret may be
    put(&data, Kept::Nodes, "plum").unwrap();
    loosen(&dir.0.join("nodes.bin"));
    assert_eq!(get(&data, Kept::Nodes), Ok(Loaded::Fine("plum".into())));
}

#[test]
fn the_tunnel_config_is_owner_only_too() {
    let dir = Dir::new("tunnel");
    let path = dir.0.join("t.conf");
    let missing = Err(Error::Io(TUNNEL, io::ErrorKind::NotFound));
    assert_eq!(load_tunnel(&path), missing);
    save_tunnel(&path, b"plum").unwrap();
    assert_eq!(load_tunnel(&path), Ok(b"plum".to_vec()));
    save_tunnel(&path, &[0; TUNNEL_MAX as usize + 1]).unwrap();
    let large = Err(Error::Io(TUNNEL, io::ErrorKind::FileTooLarge));
    assert_eq!(load_tunnel(&path), large);
    loosen(&path);
    assert_eq!(load_tunnel(&path), Err(Error::Loose(TUNNEL)));
    assert!(matches!(load_tunnel(&dir.0), Err(Error::Io(TUNNEL, _))));
}

#[test]
fn a_second_instance_is_refused_until_the_first_ends() {
    let dir = Dir::new("second");
    let first = Data::open(&dir.0).unwrap();
    assert_eq!(Data::open(&dir.0).unwrap_err(), Error::Busy);
    let other = Data::open(&dir.0.join("other")).unwrap();
    drop(first);
    // The file is still there and stops nobody
    assert!(dir.names().contains(&"sift.lock".into()));
    Data::open(&dir.0).unwrap();
    drop(other);
}

#[test]
fn a_data_directory_that_cannot_be_made_is_an_error() {
    let dir = Dir::new("nowhere");
    let file = dir.0.join("file");
    fs::write(&file, "").unwrap();
    assert!(matches!(
        Data::open(&file),
        Err(Error::Io("the data directory", _))
    ));
    let taken = dir.0.join("taken");
    fs::create_dir_all(taken.join("sift.lock")).unwrap();
    assert!(matches!(Data::open(&taken), Err(Error::Io("sift.lock", _))));
}

#[cfg(unix)]
#[test]
fn a_new_data_directory_is_the_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("mode");
    let data = Data::open(&dir.0.join("new")).unwrap();
    let mode = fs::metadata(data.dir()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn errors_are_plain_words() {
    for (e, said) in [
        (
            Error::Busy,
            "Sift is already running with this data directory",
        ),
        (
            Error::Unreadable("deny.bin"),
            "deny.bin is damaged; it was left as it is",
        ),
        (
            Error::Exists("install.key"),
            "install.key is there already and is never replaced",
        ),
        (
            Error::Io("nodes.bin", io::ErrorKind::StorageFull),
            "nodes.bin: no storage space",
        ),
    ] {
        assert_eq!(e.to_string(), said);
    }
    let loose = Error::Loose("install.key").to_string();
    assert!(loose.starts_with("other accounts on this machine can open install.key"));
}
