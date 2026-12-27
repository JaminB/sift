//! macOS and the rest: no sandbox yet (issue 71). Only the memory dump of a crash is ruled out.

use super::Held;
use std::io;

pub fn enter() -> io::Result<Held> {
    no_core_dump()?;
    Ok(Held::Whole)
}

fn no_core_dump() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid place, read only.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn no_more_sockets() -> io::Result<()> {
    Ok(())
}

pub fn no_connections() -> io::Result<()> {
    Ok(())
}
