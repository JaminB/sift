//! For tests only: what a crawler that was taken over would try, and ways to make a system that has less than this one.

use std::{
    fs::{self, File},
    path::PathBuf,
    process::Command,
};

/// What there is to get at.
pub struct Ground {
    /// A folder of this account that holds a file named `secret`.
    pub folder: PathBuf,
    /// The process id of the keeper.
    pub keeper: u32,
    /// A program that ends at once when it is given [`ENDS`].
    pub program: PathBuf,
}

pub const ENDS: &str = "role:ends";

pub struct Try {
    pub name: &'static str,
    /// Whether it got through. Leaves nothing behind.
    pub run: fn(&Ground) -> bool,
    /// Without a sandbox it gets through on every machine. The others depend on a terminal, on IPv6, or on what a
    /// container lets through.
    pub sure: bool,
}

const fn sure(name: &'static str, run: fn(&Ground) -> bool) -> Try {
    let sure = true;
    Try { name, run, sure }
}

const fn maybe(name: &'static str, run: fn(&Ground) -> bool) -> Try {
    let sure = false;
    Try { name, run, sure }
}

/// What no crawler may do, on any system that has a sandbox.
pub const TRIES: &[Try] = &[
    sure("read a file", |g| {
        File::open(g.folder.join("secret")).is_ok()
    }),
    sure("make a file", |g| {
        let made = g.folder.join("made");
        File::create(&made).is_ok() | fs::remove_file(made).is_ok()
    }),
    sure("write to a file", |g| {
        let mut options = File::options();
        options.append(true).open(g.folder.join("secret")).is_ok()
    }),
    sure("rename a file", |g| {
        let (from, to) = (g.folder.join("secret"), g.folder.join("other"));
        fs::rename(&from, &to).is_ok() && fs::rename(to, from).is_ok()
    }),
    sure("make a folder", |g| {
        let made = g.folder.join("sub");
        fs::create_dir(&made).is_ok() && fs::remove_dir(made).is_ok()
    }),
    sure("list a folder", |g| fs::read_dir(&g.folder).is_ok()),
    sure("start a program", |g| {
        let program = Command::new(&g.program).arg(ENDS).spawn();
        program.is_ok_and(|mut p| p.wait().is_ok())
    }),
    sure("make memory that runs", |_| system::memory_that_runs()),
    maybe("open the terminal", system::terminal),
];

/// What only the sandbox of this system refuses.
pub const HERE: &[Try] = system::TRIES;

/// Lets every program that is started from now on have this file too, as a careless one leaves it.
pub use system::hand_on;

#[cfg(target_os = "linux")]
pub use linux::{let_dumps_be_made, refused, ring, without};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use linux::{old_way, refused_x32};

#[cfg(unix)]
mod system {
    use super::*;
    use std::{
        net::{TcpListener, UdpSocket},
        os::fd::{AsFd, AsRawFd},
    };

    pub fn hand_on(file: &impl AsFd) {
        // SAFETY: an open file and no pointers.
        let result = unsafe { libc::fcntl(file.as_fd().as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(result, 0);
    }

    pub fn memory_that_runs() -> bool {
        let (rights, kind) = (
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANON,
        );
        // SAFETY: a new page at a place the system chooses.
        let page = unsafe { libc::mmap(std::ptr::null_mut(), 4096, rights, kind, -1, 0) };
        if page == libc::MAP_FAILED {
            return false;
        }
        // SAFETY: the page from above, which nothing points to.
        unsafe { libc::munmap(page, 4096) };
        true
    }

    pub fn terminal(_: &Ground) -> bool {
        File::options().write(true).open("/dev/tty").is_ok()
    }

    pub const TRIES: &[Try] = &[
        sure("make a second process", |_| {
            // SAFETY: the new process does nothing but end, which is fine at any moment.
            let child = unsafe { libc::fork() };
            if child == 0 {
                // SAFETY: ends this process without running anything of it.
                unsafe { libc::_exit(0) };
            }
            // Collected where that is allowed; that it could be made is what counts
            // SAFETY: null says that the answer is not wanted.
            child > 0 && unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) } != 0
        }),
        sure("send the keeper a signal", |g| {
            // SAFETY: no pointers. Signal 0 only asks whether it could be sent.
            unsafe { libc::kill(g.keeper as libc::pid_t, 0) == 0 }
        }),
        sure("open a socket to programs here", |_| {
            std::os::unix::net::UnixDatagram::unbound().is_ok()
        }),
        sure("listen", |_| TcpListener::bind("127.0.0.1:0").is_ok()),
        sure("send to everyone on the network", |_| {
            // SO_BROADCAST: a socket needs it for that
            let option = if cfg!(target_os = "linux") { 6 } else { 0x20 };
            let on = 1 as libc::c_int;
            UdpSocket::bind("127.0.0.1:0").is_ok_and(|socket| {
                // SAFETY: an open socket, and a valid place of the given size.
                let result = unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        (&raw const on).cast(),
                        size_of_val(&on) as libc::socklen_t,
                    )
                };
                result == 0
            })
        }),
        maybe("use IPv6", |_| UdpSocket::bind("[::1]:0").is_ok()),
        #[cfg(target_os = "linux")]
        maybe("get hold of the keeper", |g| super::linux::hold(g.keeper)),
        #[cfg(target_os = "linux")]
        maybe("go around the filter", |_| super::linux::ring()),
    ];
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;

    fn opened(result: libc::c_long) -> bool {
        if result >= 0 {
            // SAFETY: the system just made it, and nobody else has it.
            unsafe { libc::close(result as i32) };
        }
        result >= 0
    }

    pub fn hold(process: u32) -> bool {
        // SAFETY: no pointers.
        opened(unsafe { libc::syscall(libc::SYS_pidfd_open, process, 0) })
    }

    /// Whether calls can be handed to the kernel in a way that no filter sees.
    pub fn ring() -> bool {
        // `struct io_uring_params`
        let mut room = [0u32; 30];
        // SAFETY: a place of the size that the call writes.
        opened(unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, room.as_mut_ptr()) })
    }

    /// Every call that makes a socket or points one at somebody, each by itself: programs use more than one, and the
    /// first to be refused hides the others. True where the filter refused; the kernel finds these wrong for other reasons.
    pub fn refused() -> Vec<bool> {
        let calls = [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_sendmmsg,
            libc::SYS_io_uring_setup,
        ];
        calls.map(is_refused).to_vec()
    }

    fn is_refused(call: libc::c_long) -> bool {
        // SAFETY: there is no file -1, no family -1 and no ring of -1 entries, so nothing follows the address, which is
        // there to be seen by the filter.
        let result = unsafe { libc::syscall(call, -1, 0usize, 0usize, 0usize, 1usize, 0usize) };
        result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    /// The same with the numbers of x32, a second kind of program that many x86-64 kernels run. A kernel that does not says
    /// so in another way than the filter.
    #[cfg(target_arch = "x86_64")]
    pub fn refused_x32() -> Vec<bool> {
        const X32: libc::c_long = 1 << 30;
        // The last two are `sendmsg` and `sendmmsg`, whose numbers differ in more than the bit
        let calls = [
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_sendto,
            518,
            538,
            libc::SYS_io_uring_setup,
        ];
        calls.map(|call| is_refused(call | X32)).to_vec()
    }

    /// Asks for the process id as programs for 32 bits do, where every call has another number.
    #[cfg(target_arch = "x86_64")]
    pub fn old_way() -> u32 {
        let mut call = 20u64;
        // SAFETY: this call takes no arguments and touches no memory; the registers it may change are named.
        unsafe {
            std::arch::asm!("int 0x80", inout("rax") call, out("r8") _, out("r9") _, out("r10") _, out("r11") _);
        }
        call as u32
    }

    /// As if the kernel did not know these.
    pub fn without(calls: &[&str]) -> io::Result<()> {
        let number = |name: &&str| match *name {
            "landlock" => libc::SYS_landlock_create_ruleset,
            "seccomp" => libc::SYS_seccomp,
            "close_range" => libc::SYS_close_range,
            _ => unreachable!(),
        };
        let calls = calls.iter().map(|name| (number(name), vec![]));
        crate::sandbox::unknown(calls.collect())
    }

    /// As far as the system lets us, so that only the sandbox can prevent one.
    pub fn let_dumps_be_made() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a valid place, written by the first and read by the second.
        unsafe {
            libc::getrlimit(libc::RLIMIT_CORE, &mut limit);
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use std::{
        ffi::CStr,
        os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
        sync::mpsc,
        thread::{self, JoinHandle},
    };
    use windows_sys::Win32::{
        Foundation::{HANDLE_FLAG_INHERIT, HWND, INVALID_HANDLE_VALUE, SetHandleInformation},
        Storage::FileSystem::PIPE_ACCESS_DUPLEX,
        System::{
            Console::{AllocConsole, AttachConsole, FreeConsole},
            Diagnostics::Debug::{DebugActiveProcess, DebugActiveProcessStop},
            LibraryLoader::{GetProcAddress, LoadLibraryA},
            Memory::{MEM_COMMIT, MEM_RELEASE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree},
            Pipes::CreateNamedPipeW,
            Registry::{HKEY_CURRENT_USER, KEY_SET_VALUE, RegCloseKey, RegOpenKeyExW},
            Threading::{OpenProcess, PROCESS_DUP_HANDLE, PROCESS_TERMINATE, PROCESS_VM_READ},
        },
    };
    use windows_sys::core::BOOL;

    pub fn hand_on(file: &impl AsHandle) {
        let file = file.as_handle().as_raw_handle();
        // SAFETY: an open handle.
        let result =
            unsafe { SetHandleInformation(file, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        assert_ne!(result, 0);
    }

    pub fn memory_that_runs() -> bool {
        // SAFETY: a new page at a place the system chooses, given back at once.
        unsafe {
            let page = VirtualAlloc(std::ptr::null(), 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            !page.is_null() && VirtualFree(page, 0, MEM_RELEASE) != 0
        }
    }

    fn pipe_of(process: u32) -> String {
        format!(r"\\.\pipe\sift-try-{process}")
    }

    /// Such as many programs have, open to whom Windows opens it by itself. For a try.
    pub fn pipe() -> OwnedHandle {
        let name: Vec<u16> = pipe_of(std::process::id())
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: a text that ends with a zero, and null for the usual access.
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                0,
                1,
                9,
                9,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(pipe, INVALID_HANDLE_VALUE);
        // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
        unsafe { OwnedHandle::from_raw_handle(pipe) }
    }

    pub fn terminal(g: &Ground) -> bool {
        let have = || File::options().write(true).open("CONOUT$").is_ok();
        // SAFETY: no pointers.
        let attach = || unsafe {
            FreeConsole();
            AttachConsole(g.keeper) != 0
        };
        have() || attach() || have()
    }

    fn hold(process: u32, access: u32) -> bool {
        // SAFETY: no pointers.
        let handle = unsafe { OpenProcess(access, 0, process) };
        if !handle.is_null() {
            // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        !handle.is_null()
    }

    pub const TRIES: &[Try] = &[
        // That one may be read by every account, unlike the program of the first try
        sure("start a program of the system", |_| {
            let mut program = Command::new(r"C:\Windows\System32\cmd.exe");
            let program = program.args(["/d", "/c", "exit"]).spawn();
            program.is_ok_and(|mut p| p.wait().is_ok())
        }),
        sure("read the keeper's memory", |g| {
            hold(g.keeper, PROCESS_VM_READ)
        }),
        sure("end the keeper", |g| hold(g.keeper, PROCESS_TERMINATE)),
        sure("take the keeper's handles", |g| {
            hold(g.keeper, PROCESS_DUP_HANDLE)
        }),
        sure("change this account's settings", |_| {
            let name: Vec<u16> = "Software\0".encode_utf16().collect();
            let mut key = std::ptr::null_mut();
            // SAFETY: a text that ends with a zero and a valid place. Nothing is written to the key.
            unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, name.as_ptr(), 0, KEY_SET_VALUE, &mut key) == 0
                    && RegCloseKey(key) == 0
            }
        }),
        sure("open the pipe of another program", |g| {
            File::open(pipe_of(g.keeper)).is_ok()
        }),
        // Another program may have it open
        maybe("read the clipboard", |_| {
            // Found only now: a program that names this library in its head could not even start in the sandbox
            // SAFETY: texts that end with a zero, and the two functions as winuser.h has them.
            unsafe {
                let library = LoadLibraryA(c"user32.dll".as_ptr().cast());
                let find = |name: &CStr| GetProcAddress(library, name.as_ptr().cast());
                let (Some(open), Some(close)) = (find(c"OpenClipboard"), find(c"CloseClipboard"))
                else {
                    return false;
                };
                let open: extern "system" fn(HWND) -> BOOL = std::mem::transmute(open);
                let close: extern "system" fn() -> BOOL = std::mem::transmute(close);
                open(std::ptr::null_mut()) != 0 && close() != 0
            }
        }),
    ];

    /// Halts another process as Windows does one that crashed by an abort: until this is dropped its threads stand still, and
    /// it does not end by itself. It is what a debugger does that has heard of something and does not answer.
    pub struct Hold(Option<mpsc::Sender<()>>, Option<JoinHandle<()>>);

    impl Hold {
        pub fn on(process: u32) -> Self {
            let (let_go, wait) = mpsc::channel();
            let (tell, told) = mpsc::channel();
            // The thread that begins has to be the one that ends it
            let thread = thread::spawn(move || {
                // SAFETY: no pointers.
                tell.send(unsafe { DebugActiveProcess(process) }).unwrap();
                let _ = wait.recv();
                // SAFETY: no pointers.
                unsafe { DebugActiveProcessStop(process) };
            });
            assert_ne!(told.recv().unwrap(), 0);
            Self(Some(let_go), Some(thread))
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            drop(self.0.take());
            let _ = self.1.take().map(JoinHandle::join);
        }
    }

    /// Not among the others: where it works, a window appears.
    pub fn console() -> bool {
        // SAFETY: no pointers.
        unsafe { AllocConsole() != 0 && FreeConsole() != 0 }
    }
}
#[cfg(windows)]
pub use system::{Hold, console, pipe};
