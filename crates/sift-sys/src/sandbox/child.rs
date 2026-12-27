//! The crawler's process on Unix. What holds it there it takes on by itself, in `enter`.

use std::{
    fs::File,
    io::{self, PipeReader, PipeWriter},
    path::Path,
    process::{self, Command},
};

pub struct Child(process::Child);

/// The new process stays in this one's group, so that Ctrl+Z halts both. On Linux only until it has a session of its own.
pub fn start(
    program: &Path,
    argument: &str,
    input: PipeReader,
    output: PipeWriter,
    nowhere: File,
) -> io::Result<Child> {
    let mut command = Command::new(program);
    command
        .arg(argument)
        .env_clear()
        .current_dir("/")
        .stdin(input)
        .stdout(output)
        .stderr(nowhere);
    // `command` holds the child's ends of the pipes and closes them here
    command.spawn().map(Child)
}

impl Child {
    pub fn is_gone(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(Some(_)))
    }

    pub fn kill(&mut self) {
        // An error says that it is gone already
        let _ = self.0.kill();
    }

    pub fn is_frozen(&self) -> bool {
        false
    }

    #[cfg(target_os = "linux")]
    pub fn halt_both(&mut self) {
        if self.is_gone() {
            return;
        }
        let Ok(child) = libc::pid_t::try_from(self.0.id()) else {
            return;
        };
        // SAFETY: no pointers. The child was not collected, so its number cannot belong to another process.
        unsafe { libc::kill(child, libc::SIGSTOP) };
        // SAFETY: no pointers. All of this process halts in here until it is told to go on. To the whole process and not
        // to this thread, since the call is then done only once that has happened.
        unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
        // SAFETY: as above; only this thread collects the child.
        unsafe { libc::kill(child, libc::SIGCONT) };
    }
}
