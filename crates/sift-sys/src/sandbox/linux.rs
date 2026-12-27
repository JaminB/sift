//! Linux: a session of its own, an end together with the keeper, no memory dump, Landlock, and a filter that knows every
//! system call the crawler needs. What the filter does not know fails with `EPERM`, so that a later change that needs
//! more finds out why.

use super::Held;
use libc::{c_long, c_ulong};
use seccompiler::{
    BackendError, BpfProgram, SeccompAction,
    SeccompCmpArgLen::{Dword, Qword},
    SeccompCmpOp::{Eq, MaskedEq},
    SeccompCondition, SeccompFilter, SeccompRule as Form, TargetArch, sock_filter,
};
use std::io;

pub fn enter() -> io::Result<Held> {
    close_the_rest()?;
    // Without a terminal, and out of reach of the signals that one sends
    // SAFETY: no pointers.
    done(unsafe { libc::setsid() })?;
    no_core_dump()?;
    end_with_the_keeper()?;
    // From here on no program that is started could have more rights than this one. The other two need it
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    let held = if no_files()? {
        Held::Whole
    } else {
        Held::WithoutLandlock
    };
    apply(crawler(std::process::id()), SeccompAction::Allow, EPERM)?;
    // Later than the other: where both refuse, the kernel gives the answer of the newest. The C library then takes the
    // older call, whose flags a filter can see
    apply(
        vec![(libc::SYS_clone3, vec![])],
        ENOSYS,
        SeccompAction::Allow,
    )?;
    Ok(held)
}

pub fn no_more_sockets() -> io::Result<()> {
    apply(sockets(), EPERM, SeccompAction::Allow)
}

pub fn no_connections() -> io::Result<()> {
    install(&offline().map_err(io::Error::other)?)
}

/// What the keeper is held to. It refuses a list and lets the rest pass, so it has to know every number a call can have.
fn offline() -> Result<BpfProgram, BackendError> {
    // Opens and connects sockets past any filter
    let mut calls = vec![(libc::SYS_io_uring_setup, vec![])];
    calls.extend(sockets());
    let mut program = if cfg!(target_arch = "x86_64") {
        no_x32()
    } else {
        vec![]
    };
    program.extend(compile(calls, EPERM, SeccompAction::Allow)?);
    Ok(program)
}

/// On x86-64 many kernels take the calls of a second kind of program, x32. A filter sees both as the same system, and
/// there every call has another number: bit 30 is set, and some differ in the rest too (`sendmsg` is 46 here and 518 there).
/// Kernels before 5.4 also took those that differ without the bit. Nothing of Sift is such a program, so all of them are
/// refused. Goes in front of another program, which gets every other call.
fn no_x32() -> BpfProgram {
    use libc::{BPF_ABS, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
    const X32: u32 = 1 << 30;
    let is = |code: u32, k: u32, jt: u8, jf: u8| sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    vec![
        // The number of the call comes first in what a filter is given
        is(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
        is(BPF_JMP | BPF_JGE | BPF_K, X32, 2, 0),
        is(BPF_JMP | BPF_JGE | BPF_K, 548, 2, 0),
        is(BPF_JMP | BPF_JGE | BPF_K, 512, 0, 1),
        is(BPF_RET | BPF_K, EPERM.into(), 0, 0),
    ]
}

const EPERM: SeccompAction = SeccompAction::Errno(libc::EPERM as u32);
pub(super) const ENOSYS: SeccompAction = SeccompAction::Errno(libc::ENOSYS as u32);

fn done(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn prctl(option: libc::c_int, value: c_ulong) -> io::Result<()> {
    // SAFETY: only called for options that take a number and no pointer.
    done(unsafe { libc::prctl(option, value, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) })
}

/// Whatever started the keeper may have left files open for all that follow. Rust opens its own so that they are not
/// handed on, but it cannot answer for others.
fn close_the_rest() -> io::Result<()> {
    // SAFETY: no pointers. Nothing in this process owns such a file yet (the contract of `enter`).
    let result = unsafe { libc::syscall(libc::SYS_close_range, 3, u32::MAX, 0) };
    if result == 0 {
        return Ok(());
    }
    // Linux before 5.9
    let open: Vec<i32> = std::fs::read_dir("/proc/self/fd")?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(|file| *file > 2)
        .collect();
    for file in open {
        // SAFETY: as above. The one that listed them is among these and closed already.
        unsafe { libc::close(file) };
    }
    Ok(())
}

/// The limit alone would not do: a system that hands dumps to a program of its own passes over it.
fn no_core_dump() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid place, read only.
    done(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })?;
    // Also keeps the memory from other programs of the same account
    prctl(libc::PR_SET_DUMPABLE, 0)
}

fn end_with_the_keeper() -> io::Result<()> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as c_ulong)?;
    // One that ended before that call sent no signal, but it has closed the pipe
    let mut keeper = libc::pollfd {
        fd: 0,
        events: 0,
        revents: 0,
    };
    // SAFETY: one valid entry, and no waiting.
    done(unsafe { libc::poll(&mut keeper, 1, 0) })?;
    if keeper.revents & libc::POLLHUP != 0 {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}

/// Landlock without a single exception: no file can be opened, made, changed, renamed, run or listed. False if the kernel
/// does not have it.
fn no_files() -> io::Result<bool> {
    const VERSION: u32 = 1;
    // SAFETY: with this flag the call takes no attributes and gives a number.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u64>(),
            0usize,
            VERSION,
        )
    };
    if version < 1 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            // Not built in, turned off, or kept away by the filter of a container
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES) => Ok(false),
            _ => Err(e),
        };
    }
    // All of the attributes that every version knows: which kinds of access are refused
    let kinds: u64 = rights(version);
    // SAFETY: a valid place of the given size, read only.
    let rules = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const kinds,
            size_of::<u64>(),
            0u32,
        )
    };
    let rules = libc::c_int::try_from(rules).map_err(io::Error::other)?;
    done(rules)?;
    // SAFETY: no pointers; `rules` is the open rule set.
    let result = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rules, 0u32) };
    let result = if result == 0 {
        Ok(true)
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: opened above, and nobody else has it.
    unsafe { libc::close(rules) };
    result
}

/// Every kind of access to files that this version of Landlock knows. It refuses to be asked for more.
fn rights(version: c_long) -> u64 {
    let known = match version {
        ..=1 => 13,
        // Linking and renaming between folders
        2 => 14,
        // Cutting short
        3 | 4 => 15,
        // Commands to devices
        _ => 16,
    };
    (1 << known) - 1
}

/// A system call, and the forms of it that are meant; none means every form.
pub(super) type Calls = Vec<(c_long, Vec<Vec<SeccompCondition>>)>;

fn is(argument: u8, value: u32) -> SeccompCondition {
    SeccompCondition::new(argument, Dword, Eq, value.into()).expect("there are six arguments")
}

fn masked(argument: u8, mask: u32, value: u32) -> SeccompCondition {
    let mask = MaskedEq(mask.into());
    SeccompCondition::new(argument, Dword, mask, value.into()).expect("there are six arguments")
}

/// The address in `sendto`. `send` is the same call without one.
fn to_an_address(there: bool) -> SeccompCondition {
    use seccompiler::SeccompCmpOp::Ne;
    let op = if there { Ne } else { Eq };
    SeccompCondition::new(4, Qword, op, 0).expect("there are six arguments")
}

/// All that the crawler may ask for. `own` is its process id.
///
/// A file, a program, a process, another way to talk to one on this machine: none of it is here. Nor is anything a socket
/// could be used for beside UDP and TCP over IPv4: no listening, no other family, no joining of multicast groups. A socket
/// of the Unix family would reach the programs that start others (D-Bus, Docker). To which address it sends or connects is
/// not held, since a filter cannot see it: this machine and multicast addresses are among them.
fn crawler(own: u32) -> Calls {
    let every = [
        // The pipes and open sockets
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_shutdown,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        // Waiting
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_eventfd2,
        libc::SYS_ppoll,
        libc::SYS_futex,
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_restart_syscall,
        // The clock and random numbers
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_getrandom,
        // Memory
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        // Threads and their end
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        // The C library asks it for the bounds of a stack. It says on which processors a process may run
        libc::SYS_sched_getaffinity,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // A further filter can only take more away
        libc::SYS_seccomp,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_epoll_wait,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_time,
    ];
    let mut calls: Calls = every.into_iter().map(|call| (call, vec![])).collect();

    // Neither close-on-exec nor non-blocking changes what a socket can do
    let kind = |value: libc::c_int| {
        let free = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        masked(1, !free as u32, value as u32)
    };
    let internet = |of: libc::c_int, protocols: [libc::c_int; 2]| {
        protocols.map(|p| vec![is(0, libc::AF_INET as u32), kind(of), is(2, p as u32)])
    };
    let sockets = [
        internet(libc::SOCK_DGRAM, [0, libc::IPPROTO_UDP]),
        internet(libc::SOCK_STREAM, [0, libc::IPPROTO_TCP]),
    ];
    calls.push((libc::SYS_socket, sockets.concat()));
    // How tokio wakes itself for a signal. Of this kind only: one for datagrams could be pointed at another program
    let pair = vec![is(0, libc::AF_UNIX as u32), kind(libc::SOCK_STREAM)];
    calls.push((libc::SYS_socketpair, vec![pair]));
    let option = |level: libc::c_int, names: &[libc::c_int]| -> Vec<_> {
        let one = |name: &libc::c_int| vec![is(1, level as u32), is(2, *name as u32)];
        names.iter().map(one).collect()
    };
    let socket = option(
        libc::SOL_SOCKET,
        &[libc::SO_RCVBUF, libc::SO_SNDBUF, libc::SO_LINGER],
    );
    let tcp = option(libc::IPPROTO_TCP, &[libc::TCP_NODELAY]);
    calls.push((libc::SYS_setsockopt, [socket, tcp].concat()));
    let read = option(
        libc::SOL_SOCKET,
        &[libc::SO_ERROR, libc::SO_RCVBUF, libc::SO_SNDBUF],
    );
    calls.push((libc::SYS_getsockopt, read));

    // Close-on-exec, non-blocking, and a second handle to the same thing. Not: handing its signals to another process
    let of_files = [
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
        libc::F_DUPFD_CLOEXEC,
    ];
    let of_files = of_files.map(|command| vec![is(1, command as u32)]);
    calls.push((libc::SYS_fcntl, of_files.to_vec()));
    calls.push((libc::SYS_ioctl, vec![vec![is(1, libc::FIONBIO as u32)]]));

    // Memory that is never run: what a stranger sent does not become code
    let not_run = || vec![vec![masked(2, libc::PROT_EXEC as u32, 0)]];
    calls.push((libc::SYS_mmap, not_run()));
    calls.push((libc::SYS_mprotect, not_run()));

    // A thread, never a process. `clone3` hides its flags behind a pointer, see `enter`
    let thread = libc::CLONE_THREAD as u32;
    calls.push((libc::SYS_clone, vec![vec![masked(0, thread, thread)]]));
    let options = [libc::PR_SET_NAME, libc::PR_SET_NO_NEW_PRIVS];
    let options = options.map(|option| vec![is(0, option as u32)]);
    calls.push((libc::SYS_prctl, options.to_vec()));
    // `abort` sends a signal, to this process
    calls.push((libc::SYS_tgkill, vec![vec![is(0, own)]]));
    calls
}

/// What gives a process a new socket, or lets one that is open speak to another address. `connect` on the open socket is
/// denied on purpose, since a filter cannot see to which address: who needs another one starts a new crawler.
fn sockets() -> Calls {
    vec![
        (libc::SYS_socket, vec![]),
        (libc::SYS_connect, vec![]),
        (libc::SYS_bind, vec![]),
        (libc::SYS_sendto, vec![vec![to_an_address(true)]]),
        // Their address is behind a pointer, where a filter cannot look
        (libc::SYS_sendmsg, vec![]),
        (libc::SYS_sendmmsg, vec![]),
    ]
}

/// From now on, in every thread: `these` for the calls given, `others` for all else.
pub(super) fn apply(calls: Calls, these: SeccompAction, others: SeccompAction) -> io::Result<()> {
    install(&compile(calls, these, others).map_err(io::Error::other)?)
}

fn install(program: &BpfProgram) -> io::Result<()> {
    seccompiler::apply_filter_all_threads(program).map_err(io::Error::other)
}

fn compile(
    calls: Calls,
    these: SeccompAction,
    others: SeccompAction,
) -> Result<BpfProgram, BackendError> {
    let rules = calls.into_iter().map(|(call, forms)| {
        let forms = forms.into_iter().map(Form::new);
        // On some systems the numbers are 32 bits long
        #[allow(clippy::useless_conversion)]
        Ok((i64::from(call), forms.collect::<Result<_, _>>()?))
    });
    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    SeccompFilter::new(rules.collect::<Result<_, _>>()?, others, these, arch)?.try_into()
}

#[cfg(test)]
#[path = "linux/tests.rs"]
mod tests;
