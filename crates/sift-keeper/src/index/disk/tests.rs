use super::*;
use crate::files::tests::{Dir, link};
use std::sync::atomic::{AtomicU32, Ordering};

const FILE: &str = "0123456789abcdef0123456789abcdef.term";

fn put(dir: &Path, names: &[&str]) {
    for name in names {
        fs::write(dir.join(name), "mine").unwrap();
    }
}

fn there(dir: &Path) -> Vec<String> {
    let names = names(dir).unwrap().0;
    let mut names: Vec<_> = names.iter().map(|n| n.display().to_string()).collect();
    names.sort_unstable();
    names
}

#[test]
fn a_folder_is_sifts_when_it_made_it_or_found_it_empty() {
    let dir = Dir::new("disk-ours");
    let own = dir.0.join("index");
    assert!(make(&own).unwrap() && make(&own).unwrap());
    assert_eq!(there(&own), [OURS]);
    let empty = dir.0.join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(make(&empty).unwrap());

    // Also one with files that are called like those of an index
    for (n, name) in ["thesis.txt", FILE, "meta.json"].into_iter().enumerate() {
        let theirs = dir.0.join(format!("theirs{n}"));
        fs::create_dir(&theirs).unwrap();
        put(&theirs, &[name]);
        assert!(!make(&theirs).unwrap());
        assert!(!keep_only(&theirs, |_| false).unwrap());
        assert_eq!(there(&theirs), [name]);
    }
    // A folder that is called like the mark is none
    let theirs = dir.0.join("folder");
    fs::create_dir_all(theirs.join(OURS)).unwrap();
    assert!(!make(&theirs).unwrap());

    assert!(make(&dir.0.join("none").join("index")).is_err());
    put(&dir.0, &["file"]);
    let kind = make(&dir.0.join("file")).unwrap_err().kind();
    assert_eq!(kind, io::ErrorKind::AlreadyExists);
}

/// Even to a folder that Sift made.
#[test]
fn a_link_is_never_followed() {
    let dir = Dir::new("disk-link");
    let (out, at) = (dir.0.join("out"), dir.0.join("index"));
    for marked in [false, true] {
        if marked {
            assert!(make(&out).unwrap());
        } else {
            fs::create_dir(&out).unwrap();
        }
        put(&out, &["letter.txt", FILE]);
        link(&at, &out);
        assert!(!make(&at).unwrap());
        assert!(!keep_only(&at, |_| false).unwrap());
        assert_eq!(there(&out).len(), 2 + usize::from(marked));
        fs::remove_dir(&at)
            .or_else(|_| fs::remove_file(&at))
            .unwrap();
        fs::remove_dir_all(&out).unwrap();
    }
}

#[test]
fn only_files_of_an_index_go() {
    let dir = Dir::new("disk-names");
    let own = dir.0.join("index");
    make(&own).unwrap();
    let kept = FILE.replace("term", "idx");
    let theirs = ["notes.txt", "stray.idx", "x.tmp"];
    put(&own, &theirs);
    put(
        &own,
        &[FILE, &kept, "meta.json", "meta.json.tmp", ".managed.json"],
    );
    // Nor a folder, whatever its name
    let folders = ["sub".to_owned(), FILE.replace("term", "pos")];
    for name in &folders {
        fs::create_dir(own.join(name)).unwrap();
    }
    assert!(keep_only(&own, |name| name == Path::new(&kept)).unwrap());
    let mut left: Vec<_> = theirs.map(str::to_owned).into();
    left.extend([OURS.to_owned(), kept]);
    left.extend(folders);
    left.sort_unstable();
    assert_eq!(there(&own), left);
}

/// `terminate` is Tantivy's word for "it has to be on the disk now".
#[test]
fn a_file_is_on_the_disk_when_it_is_done() {
    static SYNCED: AtomicU32 = AtomicU32::new(0);
    let sync = |bytes: &Vec<u8>| {
        assert_eq!(bytes, b"plum");
        SYNCED.fetch_add(1, Ordering::Relaxed);
        Ok(())
    };
    let mut file: WritePtr = io::BufWriter::new(Box::new(Writing(Vec::new(), sync)));
    file.write_all(b"plum").unwrap();
    assert_eq!(SYNCED.load(Ordering::Relaxed), 0);
    file.terminate().unwrap();
    assert_eq!(SYNCED.load(Ordering::Relaxed), 1);
    // And a disk that cannot is heard
    let full = |_: &Vec<u8>| Err(io::ErrorKind::StorageFull.into());
    let file: WritePtr = io::BufWriter::new(Box::new(Writing(Vec::new(), full)));
    assert_eq!(
        file.terminate().unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
}
