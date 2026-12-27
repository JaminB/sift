//! Implementation for Windows
//!
//! Sift: this file is not the published one. That one links `bcrypt.dll`, which cannot start in the crawler's sandbox, and
//! turns to a second function when the first fails. Here is the one function that both of them end in, as getrandom 0.3
//! and later have it, and a failure stays an error.
use crate::Error;
use core::mem::MaybeUninit;

// The library has no import library to link with, so the compiler makes one ("raw-dylib"), as for Rust's own `std`.
#[cfg_attr(
    target_arch = "x86",
    link(name = "bcryptprimitives", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(
    not(target_arch = "x86"),
    link(name = "bcryptprimitives", kind = "raw-dylib")
)]
extern "system" {
    // BOOL ProcessPrng(PBYTE pbData, SIZE_T cbData)
    fn ProcessPrng(data: *mut u8, len: usize) -> i32;
}

pub fn getrandom_inner(dest: &mut [MaybeUninit<u8>]) -> Result<(), Error> {
    // SAFETY: the pointer and the length describe `dest`, which may be written to. The function keeps neither.
    let filled = unsafe { ProcessPrng(dest.as_mut_ptr() as *mut u8, dest.len()) };
    // Microsoft says that it always gives TRUE. Anything else means that `dest` may not be filled
    if filled == 1 {
        Ok(())
    } else {
        Err(Error::UNEXPECTED)
    }
}
