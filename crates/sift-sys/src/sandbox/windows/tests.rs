use super::*;

#[test]
fn an_argument_stays_one() {
    let line = |argument| command_line(Path::new(r"C:\a b\sift.exe"), argument);
    let fine = String::from_utf16(&line(r"role:x y@C:\d").unwrap()).unwrap();
    assert_eq!(fine, "\"C:\\a b\\sift.exe\" \"role:x y@C:\\d\"\0");
    for bad in ["a\"b", r"a\", "a\0b"] {
        assert!(line(bad).is_err(), "{bad:?}");
    }
}

/// Each of these is a second lock behind another, so what a crawler tries does not show that it is there.
#[test]
fn the_token_is_low_without_privileges_and_what_it_is_counts_only_against_it() {
    use windows_sys::Win32::{
        Security::{TOKEN_PRIVILEGES, TokenPrivileges},
        System::SystemServices::SE_GROUP_USE_FOR_DENY_ONLY,
    };
    let token = Token::of_this_process().unwrap().restricted().unwrap();
    let privileges = token.ask(TokenPrivileges).unwrap();
    let user = token.ask(TokenUser).unwrap();
    // SAFETY: the system filled them with these two structures.
    let (privileges, user) = unsafe {
        (
            (*privileges.as_ptr().cast::<TOKEN_PRIVILEGES>()).PrivilegeCount,
            (*user.as_ptr().cast::<TOKEN_USER>()).User.Attributes,
        )
    };
    // The one that is left lets a path pass through folders that cannot be listed
    assert!(privileges <= 1, "{privileges}");
    let denied = SE_GROUP_USE_FOR_DENY_ONLY as u32;
    assert_eq!(user & denied, denied);

    let groups = token.ask(TokenGroups).unwrap();
    let mut wide =
        [WinWorldSid, WinBuiltinUsersSid, WinLowLabelSid].map(|w| Sid::known(w).unwrap());
    // SAFETY: the system filled it with a TOKEN_GROUPS, whose entries follow its count and point into it.
    let groups = unsafe {
        let groups = groups.as_ptr().cast::<TOKEN_GROUPS>();
        let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
        std::slice::from_raw_parts(first, (*groups).GroupCount as usize)
    };
    let mut low = false;
    for group in groups {
        // SAFETY: valid SIDs.
        let is = wide
            .each_mut()
            .map(|w| unsafe { EqualSid(w.get(), group.Sid) } != 0);
        low |= is[2];
        assert!(is.contains(&true) || group.Attributes & denied == denied);
    }
    assert!(low);
}
