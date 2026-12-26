use super::*;
use std::time::Duration;

/// A folder of the test's own, gone afterwards. Never the real data directory.
pub(crate) struct Dir(pub PathBuf);

impl Dir {
    pub fn new(name: &str) -> Dir {
        // All in one place, where the next run removes what a run that was cut short left behind
        let all = std::env::temp_dir().join("sift-tests");
        fs::create_dir_all(&all).unwrap();
        for old in fs::read_dir(&all).unwrap().flatten() {
            let age = old.metadata().and_then(|m| m.modified());
            if age.is_ok_and(|t| t.elapsed().is_ok_and(|e| e.as_secs() > 3600)) {
                let _ = fs::remove_dir_all(old.path());
            }
        }
        let dir = all.join(format!("keeper-{}-{name}", std::process::id()));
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
    grant(path, "*S-1-1-0:R");
}

#[cfg(windows)]
pub(crate) fn grant(path: &Path, what: &str) {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/grant", what])
        .output()
        .unwrap();
    assert!(out.status.success());
}

/// Makes a good file impossible to open until this is dropped, as another program can.
struct Held {
    #[cfg(windows)]
    _file: File,
    #[cfg(unix)]
    path: PathBuf,
}

impl Held {
    #[cfg(windows)]
    fn new(path: &Path) -> Held {
        use std::os::windows::fs::OpenOptionsExt;
        let file = OpenOptions::new().read(true).share_mode(0).open(path);
        Held {
            _file: file.unwrap(),
        }
    }

    /// Does nothing for root, which these tests are not run as.
    #[cfg(unix)]
    fn new(path: &Path) -> Held {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        Held { path: path.into() }
    }
}

#[cfg(unix)]
impl Drop for Held {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A link to a folder. On Windows a junction, which needs no special right.
fn link(from: &Path, to: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, from).unwrap();
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([from, to])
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
fn a_good_file_that_is_held_is_an_error_and_stays() {
    let dir = Dir::new("held");
    let data = Data::open(&dir.0).unwrap();
    for file in [Kept::InstallKey, Kept::Deny, Kept::Endpoint, Kept::Nodes] {
        let path = dir.0.join(file.name());
        owner_only::create(&path)
            .unwrap()
            .write_all(b"plum")
            .unwrap();
        let held = Held::new(&path);
        let got = get(&data, file);
        assert!(
            matches!(got, Err(Error::Io(name, _)) if name == file.name()),
            "{got:?}"
        );
        drop(held);
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plum".into())));
    }
    assert!(!dir.names().iter().any(|n| n.contains("unusable")));
}

#[test]
fn a_file_held_for_a_moment_is_waited_for() {
    let dir = Dir::new("moment");
    let data = Data::open(&dir.0).unwrap();
    put(&data, Kept::Nodes, "plum 1").unwrap();
    let path = dir.0.join("nodes.bin");
    let soon = |held: Held| {
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            drop(held);
        })
    };
    let end = soon(Held::new(&path));
    assert_eq!(get(&data, Kept::Nodes), Ok(Loaded::Fine("plum 1".into())));
    end.join().unwrap();
    let end = soon(Held::new(&path));
    put(&data, Kept::Nodes, "plum 2").unwrap();
    end.join().unwrap();
    assert_eq!(get(&data, Kept::Nodes), Ok(Loaded::Fine("plum 2".into())));
}

#[test]
fn trying_again_has_an_end() {
    let mut tries = 0;
    let busy = Error::Io("plum", io::ErrorKind::ResourceBusy);
    let got: Result<(), _> = patient(|| {
        tries += 1;
        Err(Error::Io("plum", io::ErrorKind::ResourceBusy))
    });
    assert_eq!((got, tries), (Err(busy), 4));
    // Waiting would change nothing about these
    for e in [
        Error::Loose("plum"),
        Error::Io("plum", io::ErrorKind::NotFound),
    ] {
        let (mut tries, mut e) = (0, Some(e));
        let got: Result<(), _> = patient(|| {
            tries += 1;
            Err(e.take().unwrap())
        });
        assert!(got.is_err() && tries == 1);
    }
}

/// A disk that is not mounted must not look like a first start (SPEC 4.9).
#[test]
fn a_link_to_nothing_is_not_a_missing_file() {
    let dir = Dir::new("link");
    let data = Data::open(&dir.0).unwrap();
    let nowhere = dir.0.join("nowhere");
    fs::create_dir(&nowhere).unwrap();
    for name in ["deny.bin", "files.bin", "nodes.bin", "rules"] {
        link(&dir.0.join(name), &nowhere);
    }
    fs::remove_dir(&nowhere).unwrap();
    for file in [Kept::Deny, Kept::Files, Kept::Nodes, Kept::Rules] {
        let gone = Err(Error::Io(file.name(), io::ErrorKind::NotFound));
        assert_eq!(get(&data, file), gone);
    }
    for file in [Kept::Deny, Kept::Files] {
        assert_eq!(put(&data, file, "plum"), Err(Error::NotRead(file.name())));
    }
    assert_eq!(
        put(&data, Kept::InstallKey, "plum"),
        Err(Error::KeyGone("deny.bin"))
    );
    assert!(fs::symlink_metadata(dir.0.join("deny.bin")).is_ok());
}

#[test]
fn marks_are_replaced_only_after_they_were_read() {
    let dir = Dir::new("marks");
    let data = Data::open(&dir.0).unwrap();
    for file in [Kept::Deny, Kept::Files] {
        let not_read = || Error::NotRead(file.name());
        assert_eq!(put(&data, file, "plum"), Err(not_read()));
        assert_eq!(get(&data, file), Ok(Loaded::Missing));
        // There is nothing to change in yet, and that makes nothing
        let none = Error::Io(file.name(), io::ErrorKind::NotFound);
        assert_eq!(data.reopen(file).unwrap_err(), none);
        put(&data, file, "plum").unwrap();
        data.reopen(file).unwrap().write_all(b"plums").unwrap();
        assert_eq!(get(&data, file), Ok(Loaded::Fine("plums".into())));
        // Damaged behind our back: once that is known, nothing goes over it
        fs::write(dir.0.join(file.name()), "pear").unwrap();
        assert_eq!(get(&data, file), Err(Error::Unreadable(file.name())));
        assert_eq!(put(&data, file, "plum"), Err(not_read()));
        assert_eq!(data.reopen(file).unwrap_err(), not_read());
        assert_eq!(fs::read(dir.0.join(file.name())).unwrap(), b"pear");
    }
    // A damaged rule set is what a new one is for
    put(&data, Kept::Rules, "pear").unwrap();
    assert!(get(&data, Kept::Rules).is_err());
    put(&data, Kept::Rules, "plum").unwrap();
}

#[test]
fn no_new_key_is_made_beside_old_marks() {
    for marks in [Kept::Deny, Kept::Files] {
        let dir = Dir::new(marks.name());
        let data = Data::open(&dir.0).unwrap();
        fs::write(dir.0.join(marks.name()), "").unwrap();
        let gone = Err(Error::KeyGone(marks.name()));
        assert_eq!(put(&data, Kept::InstallKey, "plum"), gone);
        assert_eq!(get(&data, Kept::InstallKey), Ok(Loaded::Missing));
    }
}

#[test]
fn no_answer_about_permissions_is_not_a_yes() {
    assert_eq!(owners_alone(Ok(true), "plum"), Ok(()));
    assert_eq!(owners_alone(Ok(false), "plum"), Err(Error::Loose("plum")));
    let failed = Err(io::ErrorKind::PermissionDenied.into());
    let error = Error::Io("plum", io::ErrorKind::PermissionDenied);
    assert_eq!(owners_alone(failed, "plum"), Err(error));
}

/// The sizes the spec gives (4.4, 6.5, 13) have to fit.
#[test]
fn the_caps_leave_room_for_what_the_spec_allows() {
    let mb = |k: Kept| k.max() / 1_000_000;
    // Four generations of 14 MiB, twice, within the 256 MiB of SPEC 8.4
    for marks in [Kept::Deny, Kept::Files] {
        assert!((56..=64).contains(&(marks.max() >> 20)));
    }
    // A million entries of three numbers of 8 bytes, and 2,000 addresses
    assert!(mb(Kept::Nodes) >= 25);
    assert_eq!(Kept::Rules.max(), 4 << 20);
}

/// Whether the disk has the bytes cannot be seen from here, so the calls are looked for.
#[test]
fn a_file_is_durable_before_it_gets_its_name() {
    let source = include_str!("../files.rs");
    let body = source.split_once("\nfn replace(").unwrap().1;
    let at = |what: &str| body.find(what).expect(what);
    assert!(at("fill(&mut file)") < at("file.sync_all()"));
    assert!(at("file.sync_all()") < at("rename(&temporary, path, name)"));
    assert!(at("rename(&temporary, path, name)") < at("sync_folder"));
}

/// The folder hands an entry for everybody down to what is made in it.
#[cfg(windows)]
#[test]
fn a_secret_inherits_nothing_from_its_folder() {
    let dir = Dir::new("inherit");
    grant(&dir.0, "*S-1-1-0:(OI)(CI)R");
    let data = Data::open(&dir.0).unwrap();
    put(&data, Kept::Endpoint, "plum").unwrap();
    assert_eq!(get(&data, Kept::Endpoint), Ok(Loaded::Fine("plum".into())));
    drop(crate::log::Log::open(&data).unwrap());
    // The folder does do that
    put(&data, Kept::Nodes, "plum").unwrap();
    let open = File::open(dir.0.join("nodes.bin")).unwrap();
    assert!(!owner_only::is(&open).unwrap());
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
    assert_eq!(load_tunnel(&path).as_deref(), Ok(&b"plum"[..]));
    // It has all its room from the start: moving would leave a key behind
    let room = load_tunnel(&path).unwrap().capacity();
    save_tunnel(&path, &[1; TUNNEL_MAX as usize]).unwrap();
    let most = load_tunnel(&path).unwrap();
    assert_eq!((most.len(), most.capacity()), (TUNNEL_MAX as usize, room));
    assert!(room > TUNNEL_MAX as usize);
    save_tunnel(&path, &[0; TUNNEL_MAX as usize + 1]).unwrap();
    let large = Err(Error::Unreadable(TUNNEL));
    assert_eq!(load_tunnel(&path), large);
    loosen(&path);
    assert_eq!(load_tunnel(&path), Err(Error::Loose(TUNNEL)));
    assert_eq!(load_tunnel(&dir.0), Err(Error::Unreadable(TUNNEL)));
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

/// The second handle stands for a child between its making and the start of its program: it has the same open file.
#[test]
fn a_child_that_still_has_the_lock_file_does_not_stop_the_next_start() {
    let dir = Dir::new("inherited");
    let data = Data::open(&dir.0).unwrap();
    let childs = data.lock.try_clone().unwrap();
    assert_eq!(Data::open(&dir.0).err(), Some(Error::Busy));
    drop(data);
    let next = Data::open(&dir.0).unwrap();
    // When the child closes it at last, the next one keeps its own
    drop(childs);
    assert_eq!(Data::open(&dir.0).err(), Some(Error::Busy));
    drop(next);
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
    let loose = |name| Error::Loose(name).to_string();
    assert!(loose("endpoint.json").ends_with("Delete it: Sift then makes a new token"));
    assert!(loose("install.key").contains("do not delete it"));
    assert!(loose(TUNNEL).ends_with("may be known. Make it yours alone"));
    assert!(
        Error::KeyGone("deny.bin")
            .to_string()
            .contains("Put the key back")
    );
    let not_read = Error::NotRead("deny.bin").to_string();
    assert_eq!(not_read, "deny.bin was not read, so it is not replaced");
}

/// TEMPORARY, issue 98: how often the lock is still held after the keeper let go, and for how long.
#[cfg(unix)]
#[test]
#[ignore = "temporary"]
fn temporary_count() {
    use std::process::{Command, Stdio};
    use std::time::Instant;
    let dir = Dir::new("count");
    for (what, program) in [("failed start", "/no-such-program"), ("child alive", "/bin/sleep")] {
        let (mut busy, mut longest) = (0, Duration::ZERO);
        for _ in 0..1000 {
            let data = Data::open(&dir.0).unwrap();
            let mut command = Command::new(program);
            command.arg("20").env_clear().current_dir("/");
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
            let child = command.spawn();
            assert_eq!(child.is_ok(), what == "child alive");
            drop(data);
            let begun = Instant::now();
            if Data::open(&dir.0).is_err() {
                busy += 1;
                while Data::open(&dir.0).is_err() {}
                longest = longest.max(begun.elapsed());
            }
            if let Ok(mut child) = child {
                assert!(child.try_wait().unwrap().is_none());
                child.kill().unwrap();
                child.wait().unwrap();
            }
        }
        println!("{what}: busy {busy} of 1000, longest {longest:?}");
    }
}
