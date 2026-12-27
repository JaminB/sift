//! What a connected UDP socket does not let go of by itself.

use std::{io, os::fd::BorrowedFd};

/// Dissolves the connection of a UDP socket, so that the next `connect` chooses this machine's address anew.
///
/// Linux keeps the address of the first one for good otherwise, also when the machine no longer has it: a second
/// `connect` then fails, and so does every send. The port goes too, and the next `connect` brings a new one. Until then
/// the socket receives nothing and has nowhere to send.
pub fn disconnect(socket: BorrowedFd<'_>) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let nowhere = libc::sockaddr {
        sa_family: libc::AF_UNSPEC as libc::sa_family_t,
        sa_data: [0; 14],
    };
    let len = size_of_val(&nowhere) as libc::socklen_t;
    // SAFETY: `socket` is open while it is borrowed. The kernel reads `len` bytes, which is all of `nowhere`, and keeps
    // no pointer to it.
    let done = unsafe { libc::connect(socket.as_raw_fd(), &nowhere, len) };
    match done {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(test)]
mod tests;
