//! Linux: the kernel's own list, asked over a socket that leads to the kernel and nowhere else.

use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::FromRawFd,
};

/// Longer than any single answer of the kernel, which are 32 KiB at most.
const PIECE: usize = 64 << 10;

/// Opened before the keeper gives up opening sockets. Reading and writing it is still allowed then.
pub struct Kernel(File);

impl Kernel {
    /// The same socket could change cards and routes for whoever may do that, such as root. The kernel asks what the one
    /// who opened it was allowed as well as the one who writes, so it is opened by a thread that has given up every right.
    /// The others keep theirs.
    pub fn open() -> io::Result<Self> {
        std::thread::scope(|scope| {
            let opener = std::thread::Builder::new().spawn_scoped(scope, || {
                no_rights()?;
                Self::open_as_it_is()
            })?;
            opener
                .join()
                .map_err(|_| io::Error::from(io::ErrorKind::Other))?
        })
    }

    pub(super) fn open_as_it_is() -> io::Result<Self> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: no pointers.
        let socket = unsafe { libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE) };
        if socket == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: opened above, and nobody else has it.
        Ok(Self(unsafe { File::from_raw_fd(socket) }))
    }

    /// Everything the kernel answers to `request`, `most` bytes at most. It puts the next piece of a list there while the
    /// last one is read, so there is no waiting.
    pub fn ask(&mut self, request: &[u8], most: usize) -> io::Result<Vec<u8>> {
        // What an earlier question left behind
        self.rest(0).ok();
        self.0.write_all(request)?;
        self.rest(most)
    }

    /// Reads to the end, also when it is too much: the kernel begins no new list before that.
    fn rest(&mut self, most: usize) -> io::Result<Vec<u8>> {
        let mut piece = vec![0; PIECE];
        let (mut all, mut whole) = (Vec::new(), true);
        loop {
            match self.0.read(&mut piece) {
                Ok(0) => break,
                Ok(n) => {
                    // One that fills the room may have been cut
                    whole &= n < PIECE && all.len() + n <= most;
                    if whole {
                        all.extend_from_slice(&piece[..n]);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        whole
            .then_some(all)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

/// Takes every capability from this thread, and from no other. It is always allowed.
fn no_rights() -> io::Result<()> {
    // linux/capability.h: the third version has two sets of 32 bits, each with three numbers
    let mut head = [0x2008_0522u32, 0];
    let none = [0u32; 6];
    // SAFETY: both are as long as the kernel reads for this version, and all it can write is a version into the first.
    let result = unsafe { libc::syscall(libc::SYS_capset, head.as_mut_ptr(), none.as_ptr()) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
