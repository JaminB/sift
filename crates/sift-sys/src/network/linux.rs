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
    pub fn open() -> io::Result<Self> {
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
