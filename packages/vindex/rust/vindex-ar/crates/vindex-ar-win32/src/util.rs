use std::ffi::OsStr;
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, SetFilePointerEx, FILE_BEGIN, VOLUME_NAME_DOS,
};

pub(crate) struct OwnedWinHandle(pub(crate) HANDLE);

impl OwnedWinHandle {
    #[allow(unsafe_code)]
    pub(crate) fn into_file(self) -> File {
        let guard = ManuallyDrop::new(self);
        unsafe { File::from_raw_handle(guard.0 as _) }
    }
}

impl Drop for OwnedWinHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn to_wide_no_nul(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().collect()
}

pub(crate) fn path_to_wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn unicode_string_for(buf: &[u16]) -> Result<UNICODE_STRING, &'static str> {
    let byte_len = buf.len().checked_mul(2).ok_or("path_denied")?;
    let len_u16 = u16::try_from(byte_len).map_err(|_| "path_denied")?;
    Ok(UNICODE_STRING {
        Length: len_u16,
        MaximumLength: len_u16,
        Buffer: buf.as_ptr().cast_mut(),
    })
}

#[allow(unsafe_code)]
pub(crate) fn query_final_dos_path(raw: HANDLE) -> Result<String, &'static str> {
    unsafe {
        let mut buf = vec![0u16; 1024];
        let mut n =
            GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS);
        if n == 0 {
            return Err("final_path_unavailable");
        }
        if (n as usize) >= buf.len() {
            buf.resize((n as usize) + 1, 0);
            n = GetFinalPathNameByHandleW(
                raw,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS,
            );
            if n == 0 || (n as usize) >= buf.len() {
                return Err("final_path_unavailable");
            }
        }
        String::from_utf16(&buf[..n as usize]).map_err(|_| "final_path_unavailable")
    }
}

#[allow(unsafe_code)]
pub(crate) fn seek_handle_to_start(raw: HANDLE) -> bool {
    unsafe { SetFilePointerEx(raw, 0, null_mut(), FILE_BEGIN) != 0 }
}
