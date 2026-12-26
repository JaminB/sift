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
