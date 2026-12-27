//! macOS: two lists of the kernel, each a row of messages.

use std::{io, ptr};

pub fn cards() -> io::Result<Vec<u8>> {
    list(0, libc::NET_RT_IFLIST)
}

/// The routes for IPv4.
pub fn routes() -> io::Result<Vec<u8>> {
    list(libc::AF_INET, libc::NET_RT_DUMP)
}

fn list(family: libc::c_int, what: libc::c_int) -> io::Result<Vec<u8>> {
    let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, family, what, 0];
    let mut len = 0;
    let mut call = |to: *mut libc::c_void, len: &mut usize| {
        // SAFETY: `name` has six parts. `to` is null, which asks for the length, or has room for `len` bytes. Nothing is set.
        let done = unsafe { libc::sysctl(name.as_mut_ptr(), 6, to, len, ptr::null_mut(), 0) };
        match done {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    call(ptr::null_mut(), &mut len)?;
    // It may have grown since. If that is not enough, the call fails
    len += len / 4 + 1024;
    let mut bytes = vec![0u8; len];
    call(bytes.as_mut_ptr().cast(), &mut len)?;
    bytes.truncate(len);
    Ok(bytes)
}
