//! Windows: the crawler is made with all of it, so there is no moment in which it runs without.
//!
//! * **Token.** No privileges, and this account counts only where something is denied. What it opens must also be open to
//!   one of a few wide groups, so the account's own files are out of reach. At low integrity it writes to nothing
//!   that is above that, which is nearly everything.
//! * **Job.** One process, which ends when the keeper does: the keeper has the only handle.
//! * **No console**, and no windows: calls to that part of the kernel are refused.
//! * **Handles.** Only the three standard ones are handed on.

use super::Held;
use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io::{self, PipeReader, PipeWriter},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::{
    Foundation::{HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_TIMEOUT},
    Security::{
        ACL,
        Authorization::{
            EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_W,
        },
        CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, EqualSid,
        GetTokenInformation, IsTokenRestricted, NO_INHERITANCE, PSID, SECURITY_MAX_SID_SIZE,
        SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenGroups,
        TokenIntegrityLevel, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinUsersSid, WinLocalSystemSid,
        WinLowLabelSid, WinRestrictedCodeSid, WinWorldSid,
    },
    System::{
        Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode},
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        SystemServices::SE_GROUP_INTEGRITY,
        Threading::{
            CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
            GetProcessMitigationPolicy, InitializeProcThreadAttributeList,
            LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROCESS_INFORMATION, ProcessSystemCallDisablePolicy, STARTF_USESTDHANDLES,
            STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
        },
    },
};

/// Everything else was done by [`start`].
///
/// Asks the system not to report a crash, since a report can hold the memory. The job asks for the same. That holds for a
/// fault, such as a wild pointer or a full stack: the process is gone at once. It does not hold for an abort (no memory left,
/// a heap that was found broken), which the kernel itself hands to the service for crash reports: see
/// [`Child::is_frozen`].
pub fn enter() -> io::Result<Held> {
    // SAFETY: only numbers. It gives the mode there was.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    Ok(Held::Whole)
}

pub fn no_more_sockets() -> io::Result<()> {
    Ok(())
}

pub fn no_connections() -> io::Result<()> {
    Ok(())
}

pub struct Child {
    process: OwnedHandle,
    /// The only handle to it: closing it, however this process ends, ends the child.
    job: OwnedHandle,
}

impl Child {
    pub fn is_gone(&mut self) -> bool {
        // SAFETY: an open handle; no waiting.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) != WAIT_TIMEOUT }
    }

    /// After an abort the kernel halts every thread and waits, for a minute if need be, until its service has started
    /// `WerFault.exe` and that has looked. The process is not gone in this time, and its pipes and sockets stay open.
    ///
    /// The answer comes from a part of `ntdll` that Microsoft does not describe. A system that does not know the question
    /// says no, and then only the wait is longer.
    pub fn is_frozen(&self) -> bool {
        /// `PROCESS_EXTENDED_BASIC_INFORMATION`: its size, then the six fields of `PROCESS_BASIC_INFORMATION`, each as wide
        /// as a pointer with what fills it up.
        #[repr(C)]
        struct Extended {
            size: usize,
            basic: [usize; 6],
            flags: u32,
        }
        const IS_FROZEN: u32 = 1 << 4;
        let mut about = Extended {
            size: size_of::<Extended>(),
            basic: [0; 6],
            flags: 0,
        };
        // SAFETY: an open handle and a valid place of the given size, which says its size itself.
        let status = unsafe {
            NtQueryInformationProcess(
                self.process.as_raw_handle(),
                ProcessBasicInformation,
                (&raw mut about).cast(),
                size_of::<Extended>() as u32,
                ptr::null_mut(),
            )
        };
        status == 0 && about.flags & IS_FROZEN != 0
    }

    pub fn kill(&mut self) {
        // SAFETY: an open handle. An error says that it is gone already.
        unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
    }
}

pub fn start(
    program: &Path,
    argument: &str,
    input: PipeReader,
    output: PipeWriter,
    nowhere: File,
) -> io::Result<Child> {
    let mut command = command_line(program, argument)?;
    let program = wide(program)?;
    let (environment, folder) = surroundings()?;
    let token = Token::of_this_process()?.restricted()?;
    let job = job()?;

    let standard = [
        input.as_raw_handle(),
        output.as_raw_handle(),
        nowhere.as_raw_handle(),
    ];
    for handle in standard {
        // SAFETY: an open handle.
        done(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    let jobs = [job.as_raw_handle()];
    let mut attributes = Attributes::new(4)?;
    // Without this list every handle that happens to be open for inheriting would go along
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &standard)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &MITIGATIONS)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &NO_CHILDREN)?;

    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        info.StartupInfo.hStdInput,
        info.StartupInfo.hStdOutput,
        info.StartupInfo.hStdError,
    ] = standard;
    info.lpAttributeList = attributes.list();
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: every text ends with a zero (the environment with two) and `command` may be written to; `info` says its own
    // size, and what it points to outlives the call.
    done(unsafe {
        CreateProcessAsUserW(
            token.0.as_raw_handle(),
            program.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS,
            environment.as_ptr().cast(),
            folder.as_ptr(),
            (&raw const info).cast(),
            &mut made,
        )
    })?;
    // SAFETY: the call succeeded, so both are open handles that nobody else closes.
    let (process, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(made.hProcess),
            OwnedHandle::from_raw_handle(made.hThread),
        )
    };
    let mut child = Child { process, job };
    // A system that passes over what it does not know (Wine) must not count as one that holds it
    match child.is_held() {
        Ok(true) => Ok(child),
        held => {
            child.kill();
            Err(held.err().unwrap_or(io::ErrorKind::Unsupported.into()))
        }
    }
}

impl Child {
    /// Asks the system whether the parts that can be asked for are there.
    fn is_held(&self) -> io::Result<bool> {
        let process = self.process.as_raw_handle();
        let mut inside = 0;
        // SAFETY: open handles and a valid place.
        done(unsafe { IsProcessInJob(process, self.job.as_raw_handle(), &mut inside) })?;
        let mut windows = 0u32;
        // SAFETY: an open handle, and a place of the size of this policy, which is a set of 32 flags.
        done(unsafe {
            GetProcessMitigationPolicy(
                process,
                ProcessSystemCallDisablePolicy,
                (&raw mut windows).cast(),
                size_of::<u32>(),
            )
        })?;
        let token = Token::of(process, TOKEN_QUERY)?;
        // SAFETY: an open token.
        let restricted = unsafe { IsTokenRestricted(token.0.as_raw_handle()) } != 0;
        let level = token.ask(TokenIntegrityLevel)?;
        let mut low = Sid::known(WinLowLabelSid)?;
        // SAFETY: the system filled `level` with a TOKEN_MANDATORY_LABEL that points into it; both SIDs are valid.
        let low = unsafe {
            EqualSid(
                (*level.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid,
                low.get(),
            ) != 0
        };
        Ok(inside != 0 && windows & 1 != 0 && restricted && low)
    }
}

fn done(result: windows_sys::core::BOOL) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut text: Vec<u16> = text.as_ref().encode_wide().collect();
    if text.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    text.push(0);
    Ok(text)
}

/// Both in quotes. A quote of its own, or a `\` before the closing one, would end it elsewhere: refused, not written
/// another way.
fn command_line(program: &Path, argument: &str) -> io::Result<Vec<u16>> {
    if argument.contains('"') || argument.ends_with('\\') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut line = std::ffi::OsString::from("\"");
    // No file name on Windows has a quote
    line.push(program);
    line.push(format!("\" \"{argument}\""));
    wide(line)
}

/// The environment and the folder. Windows needs `SystemRoot` to find the parts of its sockets.
fn surroundings() -> io::Result<(Vec<u16>, Vec<u16>)> {
    const ROOT: &str = "SystemRoot";
    let root = std::env::var_os(ROOT)
        .filter(|r| Path::new(r).is_dir())
        .ok_or(io::ErrorKind::NotFound)?;
    let mut line = std::ffi::OsString::from(ROOT);
    line.push("=");
    line.push(&root);
    let mut environment = wide(line)?;
    environment.push(0);
    Ok((environment, wide(root)?))
}

const NO_CHILDREN: [u32; 1] = [1];

/// `PROCESS_CREATION_MITIGATION_POLICY_*` of winbase.h, each "always on": two bits per policy, of which the lower is that.
const MITIGATIONS: [u64; 1] = [
    // Data is not run, a heap that is found broken ends the process, and programs land at places that cannot be guessed
    0x01 | 0x04 | 1 << 8 | 1 << 12 | 1 << 16 | 1 << 20
    // A handle that is not there ends the process
    | 1 << 24
    // No windows, clipboard or input: a part of the kernel with a long history of holes
    | 1 << 28
    // Nothing that hooks into other programs is loaded
    | 1 << 32
    // No memory becomes code
    | 1 << 36
    // No fonts but the system's
    | 1 << 48
    // No library from another machine or from a place that low integrity may write to
    | 1 << 52 | 1 << 56,
];

/// The list of further wishes for a new process.
struct Attributes<'a> {
    /// `usize` for its alignment.
    room: Vec<usize>,
    /// The list keeps pointers to the values.
    values: std::marker::PhantomData<&'a ()>,
}

impl<'a> Attributes<'a> {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: null asks for the size alone, and the call fails in saying it.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `room` holds at least `size` bytes.
        done(unsafe {
            InitializeProcThreadAttributeList(room.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self {
            room,
            values: std::marker::PhantomData,
        })
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.room.as_mut_ptr().cast()
    }

    fn set<T>(&mut self, which: u32, value: &'a [T]) -> io::Result<()> {
        let list = self.list();
        // SAFETY: an initialised list, and a value of the given size that outlives it ('a).
        done(unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                which as usize,
                value.as_ptr().cast(),
                size_of_val(value),
                ptr::null_mut(),
                ptr::null(),
            )
        })
    }
}

impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: `new` initialised it, and this happens once.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

fn job() -> io::Result<OwnedHandle> {
    // SAFETY: no name and no attributes: a job only we know, whose handle is not inherited.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    // SAFETY: an open job, and a valid structure of the given size.
    done(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    Ok(job)
}

/// The id of an account or group. `u32` for its alignment.
struct Sid([u32; SECURITY_MAX_SID_SIZE as usize / 4]);

impl Sid {
    fn known(which: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut sid = Self([0; _]);
        let mut size = size_of_val(&sid.0) as u32;
        // SAFETY: room for the longest SID there is.
        done(unsafe { CreateWellKnownSid(which, ptr::null_mut(), sid.get(), &mut size) })?;
        Ok(sid)
    }

    fn get(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }
}

struct Token(OwnedHandle);

impl Token {
    fn of(process: HANDLE, access: u32) -> io::Result<Self> {
        let mut token = ptr::null_mut();
        // SAFETY: an open process and a valid place.
        done(unsafe { OpenProcessToken(process, access, &mut token) })?;
        // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(token) }))
    }

    fn of_this_process() -> io::Result<Self> {
        let access = TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
        // SAFETY: a pseudo handle that needs no closing.
        Self::of(unsafe { GetCurrentProcess() }, access)
    }

    /// The answer starts with the structure that belongs to `which` and points into itself. `u64` for its alignment.
    fn ask(&self, which: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
        let token = self.0.as_raw_handle();
        let mut size = 0;
        // SAFETY: no room asks for the size alone, and the call fails in saying it.
        unsafe { GetTokenInformation(token, which, ptr::null_mut(), 0, &mut size) };
        let mut room = vec![0u64; (size as usize).div_ceil(8)];
        let bytes = size_of_val(&room[..]) as u32;
        // SAFETY: the pointer and the length describe `room`.
        done(unsafe {
            GetTokenInformation(token, which, room.as_mut_ptr().cast(), bytes, &mut size)
        })?;
        Ok(room)
    }

    /// A token for the crawler, made from this one. No rights are needed for that.
    fn restricted(&self) -> io::Result<Self> {
        let user = self.ask(TokenUser)?;
        let groups = self.ask(TokenGroups)?;
        // SAFETY: the system filled the first with a TOKEN_USER and the second with a TOKEN_GROUPS, whose entries follow
        // its count. Both live to the end of this function.
        let (user, groups) = unsafe {
            let groups = groups.as_ptr().cast::<TOKEN_GROUPS>();
            let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
            (
                (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                std::slice::from_raw_parts(first, (*groups).GroupCount as usize),
            )
        };
        let mut everyone = Sid::known(WinWorldSid)?;
        let mut users = Sid::known(WinBuiltinUsersSid)?;
        let is =
            |group: &SID_AND_ATTRIBUTES, flag: i32| group.Attributes & flag as u32 == flag as u32;
        let entry = |sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        };
        // This account and every group but the wide ones: only where they are denied something. The login session is one of
        // those groups, and every program may be ended by its own session, whatever the integrity
        let mut only_denied = vec![entry(user)];
        for group in groups {
            // SAFETY: valid SIDs.
            let keep = [everyone.get(), users.get()]
                .iter()
                .any(|wide| unsafe { EqualSid(*wide, group.Sid) } != 0);
            if !keep && !is(group, SE_GROUP_INTEGRITY) {
                only_denied.push(entry(group.Sid));
            }
        }
        // And one of these must be let in too. Not "everyone": the pipes of other programs are open to that by default
        let mut restricted = Sid::known(WinRestrictedCodeSid)?;
        let also = [entry(users.get()), entry(restricted.get())];

        let mut token = ptr::null_mut();
        // SAFETY: an open token; the two lists have the given lengths and valid SIDs.
        done(unsafe {
            CreateRestrictedToken(
                self.0.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                only_denied.len() as u32,
                only_denied.as_ptr(),
                0,
                ptr::null(),
                also.len() as u32,
                also.as_ptr(),
                &mut token,
            )
        })?;
        // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
        let token = Self(unsafe { OwnedHandle::from_raw_handle(token) });
        token.may_open_its_own(user)?;
        token.low()?;
        Ok(token)
    }

    /// What the crawler makes, its threads for one, is open to this account and the system as ever, and to the group that
    /// every restricted token is in: otherwise it could not open them itself.
    fn may_open_its_own(&self, user: PSID) -> io::Result<()> {
        const ALL: u32 = 0x1000_0000;
        let (mut system, mut restricted) = (
            Sid::known(WinLocalSystemSid)?,
            Sid::known(WinRestrictedCodeSid)?,
        );
        let entries = [user, system.get(), restricted.get()].map(|sid| EXPLICIT_ACCESS_W {
            grfAccessPermissions: ALL,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                ptstrName: sid.cast(),
                ..Default::default()
            },
        });
        let mut list: *mut ACL = ptr::null_mut();
        // SAFETY: entries with valid SIDs, no older list, and a valid place.
        let code = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                ptr::null(),
                &mut list,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let value = TOKEN_DEFAULT_DACL { DefaultDacl: list };
        let result = self.set(TokenDefaultDacl, &value);
        // SAFETY: made by the call above, which says to free it so; the token has a copy.
        unsafe { LocalFree(list.cast::<c_void>()) };
        result
    }

    fn low(&self) -> io::Result<()> {
        let mut low = Sid::known(WinLowLabelSid)?;
        let value = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low.get(),
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        self.set(TokenIntegrityLevel, &value)
    }

    /// `T` is the structure that belongs to `which`.
    fn set<T>(&self, which: TOKEN_INFORMATION_CLASS, value: &T) -> io::Result<()> {
        // SAFETY: an open token, and a valid structure of the given size whose pointers the callers keep alive.
        done(unsafe {
            SetTokenInformation(
                self.0.as_raw_handle(),
                which,
                (&raw const *value).cast(),
                size_of::<T>() as u32,
            )
        })
    }
}

#[cfg(test)]
#[path = "windows/tests.rs"]
mod tests;
