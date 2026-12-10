//! Entries of the system's user database, read through getpwuid_r(3).

use std::ffi::CStr;

/// One text of the account `uid`'s entry in the system's user database, getpwuid_r(3), as
/// `field` picks it from the entry. None when the account has no entry or the entry no such text.
pub fn user_database(
    uid: libc::uid_t,
    field: fn(&libc::passwd) -> *mut libc::c_char,
) -> Option<Vec<u8>> {
    let mut buffer = vec![0 as libc::c_char; 4096];
    loop {
        // SAFETY: an all-zero passwd is a valid value for getpwuid_r to fill in.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is to memory that lives across the call, and the buffer's length
        // is the one given.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if rc == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if rc != 0 || found.is_null() {
            return None;
        }
        let text = field(&entry);
        if text.is_null() {
            return None;
        }
        // SAFETY: getpwuid_r succeeded, so the entry's texts end in NUL in `buffer`.
        return Some(unsafe { CStr::from_ptr(text) }.to_bytes().to_vec());
    }
}
