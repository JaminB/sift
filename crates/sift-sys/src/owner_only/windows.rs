use std::{
    fs::File,
    io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation, IsWellKnownSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

/// The two kinds of entry an ordinary file has (winnt.h).
const ALLOWED: u8 = 0;
const DENIED: u8 = 1;

/// Memory the system made for us, given back when dropped.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only ever holds what a call documented to be freed with LocalFree returned, once, or null.
        unsafe { LocalFree(self.0) };
    }
}

/// The account this process runs as.
struct User(Vec<u64>);

impl User {
    fn current() -> io::Result<User> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: the pseudo handle needs no closing; `token` is a valid place for the answer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so this is an open handle that nobody else closes.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        // A TOKEN_USER with the longest account id behind it is under 100 bytes. u64 for its alignment.
        let mut room = vec![0u64; 32];
        let mut used = 0;
        // SAFETY: the pointer and the length describe `room`, and `used` is a valid place.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                room.as_mut_ptr().cast(),
                (room.len() * 8) as u32,
                &mut used,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(User(room))
    }

    /// Points into `self`, so it is good for as long as `self` is not moved out of or dropped.
    fn sid(&self) -> PSID {
        // SAFETY: `current` filled the buffer with a TOKEN_USER, and a Vec<u64> is aligned for one.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The account's id as text, such as `S-1-5-21-…`.
    fn text(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: a valid SID and a valid place for the answer.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(text.cast());
        // SAFETY: the call succeeded, so `text` ends with a zero and every unit up to it may be read.
        let units = unsafe {
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            std::slice::from_raw_parts(text, len)
        };
        String::from_utf16(units).map_err(io::Error::other)
    }
}

#[cfg(test)]
pub(super) fn current_user() -> io::Result<String> {
    User::current()?.text()
}

fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

pub fn create(path: &Path) -> io::Result<File> {
    // P: nothing is inherited from the folder. One entry: this account may do everything.
    create_with(path, &format!("D:P(A;;FA;;;{})", User::current()?.text()?))
}

/// `rule` is a security descriptor in the system's text form.
pub(super) fn create_with(path: &Path, rule: &str) -> io::Result<File> {
    let name = wide(path);
    if name[..name.len() - 1].contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let rule = wide(rule);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `rule` ends with a zero, `descriptor` is a valid place, and the size is not asked for.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rule.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Local(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `name` ends with a zero; `attributes` and the descriptor it points to outlive the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            // As std opens files: the log must be renamed while it is open
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so this is an open file handle that nobody else closes.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub fn is(file: &File) -> io::Result<bool> {
    let me = User::current()?;
    // SAFETY: a valid SID for as long as `me` lives.
    unsafe { is_of(file, me.sid()) }
}

/// # Safety
/// `me` points to a valid SID.
pub(super) unsafe fn is_of(file: &File, me: PSID) -> io::Result<bool> {
    let (mut owner, mut list): (PSID, *mut ACL) = (ptr::null_mut(), ptr::null_mut());
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open for as long as `file` is borrowed; every place is valid, and null is allowed for
    // what is not asked.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut list,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // `owner` and `list` point into this
    let _descriptor = Local(descriptor);
    // No list at all lets everybody in: a volume without permissions, such as a USB stick
    if owner.is_null() || list.is_null() {
        return Ok(false);
    }
    // SAFETY: `owner` is a valid SID in the descriptor, `me` one by the contract.
    if !unsafe { trusted(owner, me) } {
        return Ok(false);
    }
    // SAFETY: `list` is a valid ACL in the descriptor.
    let count = unsafe { (*list).AceCount };
    for i in 0..u32::from(count) {
        let mut entry = ptr::null_mut();
        // SAFETY: a valid ACL, an index under its count, and a valid place for the answer.
        if unsafe { GetAce(list, i, &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every entry starts with this header.
        let kind = unsafe { (*entry.cast::<ACE_HEADER>()).AceType };
        let fine = match kind {
            DENIED => true,
            // SAFETY: an entry of this kind is an ACCESS_ALLOWED_ACE, whose SID starts at SidStart.
            ALLOWED => unsafe {
                let sid = &raw mut (*entry.cast::<ACCESS_ALLOWED_ACE>()).SidStart;
                trusted(sid.cast(), me)
            },
            // Conditional and object entries: not made for a plain file, so not taken apart
            _ => false,
        };
        if !fine {
            return Ok(false);
        }
    }
    Ok(true)
}

/// This account, the system itself, or the administrators.
///
/// # Safety
/// Both point to a valid SID.
unsafe fn trusted(sid: PSID, me: PSID) -> bool {
    // SAFETY: valid by the contract above.
    unsafe {
        EqualSid(sid, me) != 0
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    }
}
