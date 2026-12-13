#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, MAX_PATH};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[allow(unsafe_code)]
    pub(crate) fn query_process_image(pid: u32) -> Option<String> {
        unsafe {
            let proc_hdl = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if proc_hdl.is_null() {
                return None;
            }
            let mut len: u32 = MAX_PATH * 4;
            let mut buf = vec![0u16; len as usize];
            let ok = QueryFullProcessImageNameW(proc_hdl, 0, buf.as_mut_ptr(), &mut len) != 0;
            let _ = CloseHandle(proc_hdl);
            if !ok || len == 0 {
                return None;
            }
            String::from_utf16(&buf[..len as usize]).ok()
        }
    }
}

#[cfg(windows)]
pub(crate) use imp::query_process_image;
