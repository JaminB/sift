use super::*;
use std::{fs::File, thread};

/// By itself, without the filter for system calls that refuses the same. Both hold for one thread here.
#[test]
fn landlock_alone_closes_the_files() {
    let (before, had, after) = thread::spawn(|| {
        let open = || File::open("/dev/null").is_ok();
        let before = open();
        prctl(libc::PR_SET_NO_NEW_PRIVS, 1).unwrap();
        (before, no_files().unwrap(), open())
    })
    .join()
    .unwrap();
    println!("this kernel has Landlock: {had}");
    assert!(before);
    assert_eq!(after, !had);
}

#[test]
fn landlock_is_asked_only_for_what_its_version_knows() {
    let bits = |version| rights(version).trailing_ones();
    let all: Vec<_> = (1..=6).map(bits).collect();
    assert_eq!(all, [13, 14, 15, 15, 16, 16]);
    assert!((1..99).all(|v| rights(v).count_ones() == bits(v)));
}

/// Each of these would be a way out of the sandbox.
#[test]
fn what_would_open_the_rest_is_not_on_the_list() {
    let calls = crawler(1);
    let bare = |call| {
        calls
            .iter()
            .any(|(c, forms)| *c == call && forms.is_empty())
    };
    let there = |call| calls.iter().any(|(c, _)| *c == call);
    for call in [
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_clone3,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_getfd,
        libc::SYS_kill,
        libc::SYS_prlimit64,
        libc::SYS_setrlimit,
        libc::SYS_unshare,
        libc::SYS_mount,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_memfd_create,
        libc::SYS_listen,
        libc::SYS_accept4,
        libc::SYS_sendmsg,
    ] {
        assert!(!there(call), "{call}");
    }
    // Only in the forms given
    for call in [
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_clone,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_prctl,
        libc::SYS_ioctl,
        libc::SYS_fcntl,
        libc::SYS_tgkill,
        libc::SYS_setsockopt,
    ] {
        assert!(there(call) && !bare(call), "{call}");
    }
}

/// What the kernel would do with a call, whatever this kernel knows or allows by itself.
fn asked(program: &BpfProgram, call: c_long, arguments: [i64; 6]) -> SeccompAction {
    let arch = if cfg!(target_arch = "x86_64") {
        0xc000_003e
    } else {
        0xc000_00b7
    };
    // `struct seccomp_data`: the number, the system, where the call was made, the arguments
    let mut data = vec![call as u32, arch, 0, 0];
    data.extend(
        arguments
            .iter()
            .flat_map(|a| [*a as u32, (*a >> 32) as u32]),
    );
    let (mut at, mut word) = (0, 0);
    loop {
        let step = &program[at];
        at += 1;
        let jump = |yes: bool| usize::from(if yes { step.jt } else { step.jf });
        match step.code {
            0x20 => word = data[step.k as usize / 4],
            0x54 => word &= step.k,
            0x05 => at += step.k as usize,
            0x15 => at += jump(word == step.k),
            0x25 => at += jump(word > step.k),
            0x35 => at += jump(word >= step.k),
            0x06 if step.k == u32::from(SeccompAction::Allow) => return SeccompAction::Allow,
            0x06 if step.k == u32::from(EPERM) => return EPERM,
            _ => panic!("{step:?}"),
        }
    }
}

#[test]
fn the_keeper_loses_every_way_to_a_connection_on_any_kernel() {
    let keeper = offline().unwrap();
    let nothing = [0; 6];
    let address = [0, 0, 0, 0, 1 << 40, 16];
    for (call, arguments) in [
        (libc::SYS_io_uring_setup, nothing),
        (libc::SYS_socket, nothing),
        (libc::SYS_connect, nothing),
        (libc::SYS_bind, nothing),
        (libc::SYS_sendto, address),
        (libc::SYS_sendmsg, nothing),
        (libc::SYS_sendmmsg, nothing),
    ] {
        assert_eq!(asked(&keeper, call, arguments), EPERM, "{call}");
    }
    for call in [
        libc::SYS_accept4,
        libc::SYS_listen,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_openat,
        libc::SYS_write,
        libc::SYS_execve,
        // The last one there is room for, and the first that a kernel to come may use
        511,
        548,
    ] {
        assert_eq!(
            asked(&keeper, call, nothing),
            SeccompAction::Allow,
            "{call}"
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn the_keeper_has_no_call_of_x32() {
    let keeper = offline().unwrap();
    let with_the_bit = (0..=600).map(|call| call | 1 << 30);
    // What kernels before 5.4 took without it
    for call in with_the_bit.chain(512..=547) {
        assert_eq!(asked(&keeper, call, [0; 6]), EPERM, "{call:#x}");
    }
}

/// The hostile crawler tries most of these too, but on a machine without IPv6, or one that refuses rings to everybody, that
/// shows nothing.
#[test]
fn the_crawler_gets_internet_sockets_only_on_any_kernel() {
    let program = compile(crawler(1), SeccompAction::Allow, EPERM).unwrap();
    let socket = |family: i32, kind: i32, protocol: i32| {
        let arguments = [family, kind, protocol, 0, 0, 0].map(i64::from);
        asked(&program, libc::SYS_socket, arguments) == SeccompAction::Allow
    };
    let (udp, tcp) = (libc::SOCK_DGRAM, libc::SOCK_STREAM);
    assert!(socket(libc::AF_INET, udp | libc::SOCK_CLOEXEC, 0));
    assert!(socket(libc::AF_INET, tcp | libc::SOCK_NONBLOCK, 6));
    for family in [
        libc::AF_INET6,
        libc::AF_UNIX,
        libc::AF_NETLINK,
        libc::AF_PACKET,
    ] {
        assert!(
            !socket(family, udp, 0) && !socket(family, tcp, 0),
            "{family}"
        );
    }
    assert!(!socket(libc::AF_INET, libc::SOCK_RAW, 1));
    assert!(!socket(libc::AF_INET, udp, 1));
    for call in [
        libc::SYS_openat,
        libc::SYS_io_uring_setup,
        libc::SYS_pidfd_open,
    ] {
        assert_eq!(asked(&program, call, [0; 6]), EPERM, "{call}");
    }
    #[cfg(target_arch = "x86_64")]
    for call in [libc::SYS_socket, libc::SYS_connect, libc::SYS_read] {
        assert_eq!(asked(&program, call | 1 << 30, [2, 1, 0, 0, 0, 0]), EPERM);
    }
}
