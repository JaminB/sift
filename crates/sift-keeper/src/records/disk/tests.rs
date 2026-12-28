use super::*;

/// Notes where something was written.
#[derive(Debug, Default)]
struct Noted {
    len: Mutex<u64>,
    writes: Arc<Mutex<Vec<(u64, usize)>>>,
    syncs: Arc<Mutex<u32>>,
    broken: Arc<Mutex<bool>>,
}

impl Noted {
    fn whole(&self) -> Out<()> {
        match *self.broken.lock().unwrap() {
            true => Err(BackendError::Io(io::ErrorKind::Other.into())),
            false => Ok(()),
        }
    }
}

impl Backend for Noted {
    fn len(&self) -> Out<u64> {
        Ok(*self.len.lock().unwrap())
    }
    fn read(&self, _: u64, _: &mut [u8]) -> Out<()> {
        unreachable!()
    }
    fn set_len(&self, len: u64) -> Out<()> {
        self.whole()?;
        *self.len.lock().unwrap() = len;
        Ok(())
    }
    fn sync_data(&self) -> Out<()> {
        *self.syncs.lock().unwrap() += 1;
        self.whole()
    }
    fn write(&self, at: u64, data: &[u8]) -> Out<()> {
        self.whole()?;
        assert!(at + data.len() as u64 <= self.len()?);
        self.writes.lock().unwrap().push((at, data.len()));
        Ok(())
    }
}

#[test]
fn zeros_go_only_where_nothing_was_written() {
    let noted = Noted::default();
    let writes = noted.writes.clone();
    let said = || std::mem::take(&mut *writes.lock().unwrap());
    noted.set_len(100).unwrap();
    let disk = Disk::new(Box::new(noted), 1).unwrap();
    let ahead = disk.ahead();
    // What was there when it was opened may have been written
    assert_eq!((ahead.fill(40).unwrap(), said()), (0, vec![]));
    disk.set_len(300).unwrap();
    assert_eq!((ahead.fill(40).unwrap(), said()), (40, vec![(100, 40)]));
    // Below, across and behind the place it got to
    disk.write(20, &[1; 10]).unwrap();
    disk.write(135, &[1; 10]).unwrap();
    disk.write(200, &[1; 10]).unwrap();
    said();
    assert_eq!((ahead.fill(40).unwrap(), said()), (40, vec![(210, 40)]));
    assert_eq!((ahead.fill(99).unwrap(), said()), (50, vec![(250, 50)]));
    assert_eq!((ahead.fill(99).unwrap(), said()), (0, vec![]));
    // Shorter and longer again: what comes back is empty
    disk.set_len(150).unwrap();
    disk.set_len(200).unwrap();
    assert_eq!((ahead.fill(99).unwrap(), said()), (50, vec![(150, 50)]));
    // It does not keep the file open
    drop(disk);
    assert_eq!(Arc::strong_count(&writes), 1);
    assert_eq!((ahead.fill(99).unwrap(), said()), (0, vec![]));
    assert_eq!(Ahead::default().fill(9).unwrap(), 0);
}

#[test]
fn waiting_for_another_program_ends() {
    for (free_after, tries) in [(0, 1), (PATIENT - 1, PATIENT), (PATIENT, PATIENT)] {
        let (mut tried, waited) = (0, std::cell::Cell::new(Duration::ZERO));
        let got = with_an_end(
            PATIENT,
            || {
                tried += 1;
                Ok(tried > free_after)
            },
            |time| waited.set(waited.get() + time),
        );
        assert_eq!((got.is_ok(), tried), (free_after < PATIENT, tries));
        assert!(waited.get() <= Duration::from_secs(5));
    }
    let broken = || Err(BackendError::Io(io::ErrorKind::NotFound.into()));
    assert!(with_an_end(9, broken, |_| unreachable!()).is_err());
}

/// A sync that got lost here would lose what was told as saved.
#[test]
fn a_sync_goes_through_and_an_error_comes_back() {
    let noted = Noted::default();
    let (syncs, broken) = (noted.syncs.clone(), noted.broken.clone());
    let disk = Disk::new(Box::new(noted), 1).unwrap();
    disk.sync_data().unwrap();
    assert_eq!(*syncs.lock().unwrap(), 1);
    *broken.lock().unwrap() = true;
    assert!(disk.sync_data().is_err());
}

/// What could not be cut off is still there, and zeros that could not be written are not.
#[test]
fn after_a_failure_it_is_as_before() {
    let noted = Noted::default();
    let (writes, broken) = (noted.writes.clone(), noted.broken.clone());
    noted.set_len(100).unwrap();
    let disk = Disk::new(Box::new(noted), 1).unwrap();
    let ahead = disk.ahead();
    *broken.lock().unwrap() = true;
    assert!(disk.set_len(40).is_err());
    *broken.lock().unwrap() = false;
    assert_eq!(ahead.fill(99).unwrap(), 0);
    disk.set_len(150).unwrap();
    *broken.lock().unwrap() = true;
    assert!(ahead.fill(99).is_err());
    *broken.lock().unwrap() = false;
    assert_eq!(ahead.fill(99).unwrap(), 50);
    assert_eq!(*writes.lock().unwrap(), [(100, 50)]);
}
