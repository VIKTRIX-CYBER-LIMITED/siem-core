#[cfg(windows)]
mod imp {
    use crate::util::to_wide;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_REMOVED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::SystemServices::{
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY,
        PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY,
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcessToken, ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy, ProcessRedirectionTrustPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };

    #[allow(unsafe_code)]
    pub fn harden_process() {
        unsafe {
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

            let mut dyn_code: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY = zeroed();
            dyn_code.Anonymous.Flags = 1;
            let _ = SetProcessMitigationPolicy(
                ProcessDynamicCodePolicy,
                (&raw const dyn_code).cast(),
                size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
            );

            let mut ext_pts: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY = zeroed();
            ext_pts.Anonymous.Flags = 1;
            let _ = SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                (&raw const ext_pts).cast(),
                size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(),
            );

            let mut strict_hdl: PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY = zeroed();
            strict_hdl.Anonymous.Flags = 0x3;
            let _ = SetProcessMitigationPolicy(
                ProcessStrictHandleCheckPolicy,
                (&raw const strict_hdl).cast(),
                size_of::<PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY>(),
            );

            let mut redir: PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY = zeroed();
            redir.Anonymous.Flags = 1;
            let _ = SetProcessMitigationPolicy(
                ProcessRedirectionTrustPolicy,
                (&raw const redir).cast(),
                size_of::<PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY>(),
            );

            let mut token: HANDLE = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) != 0
            {
                for priv_name in [
                    "SeDebugPrivilege",
                    "SeLoadDriverPrivilege",
                    "SeTcbPrivilege",
                    "SeBackupPrivilege",
                    "SeRestorePrivilege",
                ] {
                    let wide = to_wide(priv_name);
                    let mut luid = zeroed();
                    if LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) != 0 {
                        let tp = TOKEN_PRIVILEGES {
                            PrivilegeCount: 1,
                            Privileges: [LUID_AND_ATTRIBUTES {
                                Luid: luid,
                                Attributes: SE_PRIVILEGE_REMOVED,
                            }],
                        };
                        let _ = AdjustTokenPrivileges(token, FALSE, &tp, 0, null_mut(), null_mut());
                    }
                }
                let _ = CloseHandle(token);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn harden_process() {}
}

pub use imp::harden_process;
