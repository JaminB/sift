use super::*;

/// Notes where something was written.
#[derive(Debug, Default)]
struct Noted {
    len: Mutex<u64>,
    writes: Arc<Mutex<Vec<(u64, usize)>>>,
}

impl Backend for Noted {
    fn len(&self) -> Out<u64> {
        Ok(*self.len.lock().unwrap())
    }
    fn read(&self, _: u64, _: &mut [u8]) -> Out<()> {
        unreachable!()
    }
    fn set_len(&self, len: u64) -> Out<()> {
        *self.len.lock().unwrap() = len;
        Ok(())
    }
    fn sync_data(&self) -> Out<()> {
        Ok(())
    }
    fn write(&self, at: u64, data: &[u8]) -> Out<()> {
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
    let disk = Disk::new(Box::new(noted)).unwrap();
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
    for (free_after, tries) in [(0, 1), (TRIES - 1, TRIES), (TRIES, TRIES)] {
        let (mut tried, waited) = (0, std::cell::Cell::new(Duration::ZERO));
        let got = with_an_end(
            || {
                tried += 1;
                Ok(tried > free_after)
            },
            |time| waited.set(waited.get() + time),
        );
        assert_eq!((got.is_ok(), tried), (free_after < TRIES, tries));
        assert!(waited.get() <= Duration::from_secs(5));
    }
    let broken = || Err(BackendError::Io(io::ErrorKind::NotFound.into()));
    assert!(with_an_end(broken, |_| unreachable!()).is_err());
}
