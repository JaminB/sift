use super::*;
use std::{io::Write, sync::mpsc, thread, time::Duration};
use tantivy::HasLen;
use tantivy::directory::{INDEX_WRITER_LOCK, META_LOCK, RamDirectory, TerminatingWrite};

fn sealed() -> Sealed {
    Sealed::new(Box::new(RamDirectory::create()))
}

#[test]
fn a_list_is_read_only_as_it_was_written() {
    let dir = sealed();
    let list = Path::new("meta.json");
    dir.atomic_write(list, b"plum").unwrap();
    assert_eq!(dir.atomic_read(list).unwrap(), b"plum");
    let bytes = dir.dir.atomic_read(list).unwrap();
    for bad in [&bytes[1..], &bytes[..7], &bytes[..3], &[]] {
        dir.dir.atomic_write(list, bad).unwrap();
        assert!(dir.atomic_read(list).is_err());
    }
}

/// Or a merge that ends in the wrong moment takes the files away that a reader is about to open.
#[test]
fn a_lock_is_held_by_one_and_over_all_gates() {
    let dir = sealed();
    let other = dir.another();
    let first = dir.acquire_lock(&META_LOCK).unwrap();
    // Another lock is another matter. This one is refused at once
    let writes = other.acquire_lock(&INDEX_WRITER_LOCK).unwrap();
    let busy = dir.acquire_lock(&INDEX_WRITER_LOCK).err();
    assert!(matches!(busy, Some(LockError::LockBusy)));
    drop(writes);
    drop(dir.acquire_lock(&INDEX_WRITER_LOCK).unwrap());

    let (tell, told) = mpsc::channel();
    thread::scope(|s| {
        s.spawn(move || {
            let second = other.acquire_lock(&META_LOCK).unwrap();
            tell.send(()).unwrap();
            drop(second);
        });
        assert!(told.recv_timeout(Duration::from_millis(50)).is_err());
        drop(first);
        told.recv().unwrap();
    });
}

#[test]
fn behind_a_closed_gate_nothing_changes() {
    let dir = sealed();
    let (one, two) = (Path::new("one"), Path::new("two"));
    let write = |dir: &Sealed, path: &Path| {
        let mut file = dir.open_write(path)?;
        file.write_all(b"plum").unwrap();
        file.terminate().unwrap();
        Ok::<_, OpenWriteError>(())
    };
    write(&dir, one).unwrap();
    let (old, new) = (dir.another(), dir.another());
    let clone = old.clone();
    old.close();
    for old in [&old, &clone] {
        assert!(write(old, two).is_err());
        assert!(old.atomic_write(two, b"plum").is_err());
        assert!(old.delete(one).is_err());
        // Reading goes on
        assert!(old.exists(one).unwrap() && !old.exists(two).unwrap());
        assert_eq!(old.open_read(one).unwrap().len(), 4);
    }
    write(&new, two).unwrap();
    new.delete(one).unwrap();
    assert!(dir.exists(two).unwrap() && !dir.exists(one).unwrap());
}
