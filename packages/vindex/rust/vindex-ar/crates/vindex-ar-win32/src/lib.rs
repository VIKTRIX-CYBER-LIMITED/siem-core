//! Isolated Win32 syscall boundary for `vindex-ar`.
//!
//! Every `unsafe` block in the entire workspace is confined to this crate and
//! gated strictly to `#[cfg(windows)]`. Non-Windows builds forbid `unsafe_code`.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeInfo {
    pub status: &'static str,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

impl Default for AuthenticodeInfo {
    fn default() -> Self {
        Self {
            status: "UnknownError",
            signer_subject: String::new(),
            issuer: String::new(),
            catalog: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOwner {
    pub pid: u32,
    pub image_path: String,
}

#[cfg(windows)]
mod imp {
    use super::{AuthenticodeInfo, TcpOwner};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, FALSE, HANDLE,
        INVALID_HANDLE_VALUE, MAX_PATH, TRUE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
        MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_ISSUER_FLAG, CERT_NAME_RDN_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES,
        SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, GetFileAttributesW, GetFileInformationByHandle,
        GetFileType, GetFinalPathNameByHandleW, LockFileEx, MoveFileExW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_TYPE_DISK, INVALID_FILE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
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
        GetCurrentProcess, OpenProcess, OpenProcessToken, ProcessDynamicCodePolicy,
        ProcessExtensionPointDisablePolicy, ProcessRedirectionTrustPolicy,
        ProcessStrictHandleCheckPolicy, QueryFullProcessImageNameW,
        SetProcessMitigationPolicy, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const DRIVE_FIXED: u32 = 3;
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010u32 as i32;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn path_to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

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
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) != 0 {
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

    #[allow(unsafe_code)]
    pub fn open_verified_disk_file(canonical_target: &str) -> Result<(File, String), &'static str> {
        let drive_prefix = canonical_target.get(0..3).ok_or("path_denied")?;
        let drive_wide = to_wide(drive_prefix);
        let path_wide = to_wide(canonical_target);

        let file = unsafe {
            if GetDriveTypeW(drive_wide.as_ptr()) != DRIVE_FIXED {
                return Err("drive_not_fixed");
            }
            let attrs = GetFileAttributesW(path_wide.as_ptr());
            if attrs == INVALID_FILE_ATTRIBUTES {
                return Err("path_missing");
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err("not_a_file");
            }
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err("reparse_target_mismatch");
            }
            let handle = CreateFileW(
                path_wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err("open_failed");
            }
            File::from_raw_handle(handle as _)
        };

        let raw = file.as_raw_handle() as HANDLE;
        let final_path = unsafe {
            if GetFileType(raw) != FILE_TYPE_DISK {
                return Err("not_a_file");
            }
            let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
            if GetFileInformationByHandle(raw, &mut info) == 0 {
                return Err("final_path_unavailable");
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err("not_a_file");
            }
            let mut buf = vec![0u16; 1024];
            let mut n = GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS);
            if n == 0 {
                return Err("final_path_unavailable");
            }
            if (n as usize) >= buf.len() {
                buf.resize((n as usize) + 1, 0);
                n = GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS);
                if n == 0 || (n as usize) >= buf.len() {
                    return Err("final_path_unavailable");
                }
            }
            String::from_utf16(&buf[..n as usize]).map_err(|_| "final_path_unavailable")?
        };

        let normalized = if final_path.starts_with(r"\\?\UNC\") {
            return Err("reparse_target_mismatch");
        } else if let Some(stripped) = final_path.strip_prefix(r"\\?\") {
            stripped.to_string()
        } else {
            final_path
        };
        Ok((file, normalized))
    }

    #[allow(unsafe_code)]
    fn cert_rdn(cert_ctx: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT, flags: u32) -> String {
        if cert_ctx.is_null() {
            return String::new();
        }
        unsafe {
            let needed = CertGetNameStringW(cert_ctx, CERT_NAME_RDN_TYPE, flags, null(), null_mut(), 0);
            if needed <= 1 || needed > 1024 {
                return String::new();
            }
            let mut buf = vec![0u16; needed as usize];
            let written = CertGetNameStringW(cert_ctx, CERT_NAME_RDN_TYPE, flags, null(), buf.as_mut_ptr(), needed);
            if written <= 1 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..(written as usize - 1)])
        }
    }

    #[allow(unsafe_code)]
    fn extract_signer_names(state_data: HANDLE) -> (String, String) {
        if state_data.is_null() {
            return (String::new(), String::new());
        }
        unsafe {
            let prov = WTHelperProvDataFromStateData(state_data);
            if prov.is_null() {
                return (String::new(), String::new());
            }
            let signer = WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0);
            if signer.is_null() {
                return (String::new(), String::new());
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() || (*cert).pCert.is_null() {
                return (String::new(), String::new());
            }
            (cert_rdn((*cert).pCert, 0), cert_rdn((*cert).pCert, CERT_NAME_ISSUER_FLAG))
        }
    }

    fn map_wvt_status(status: i32) -> &'static str {
        match status {
            0 => "Valid",
            TRUST_E_NOSIGNATURE => "NotSigned",
            TRUST_E_BAD_DIGEST => "HashMismatch",
            _ => "UnknownError",
        }
    }

    #[allow(unsafe_code)]
    fn verify_catalog(path_wide: &[u16], file_handle: HANDLE) -> Option<AuthenticodeInfo> {
        unsafe {
            let sha256_wide = to_wide("SHA256");
            let mut cat_admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut cat_admin, null(), sha256_wide.as_ptr(), null(), 0) == 0 {
                return None;
            }
            let mut hash_len: u32 = 0;
            let _ = CryptCATAdminCalcHashFromFileHandle2(cat_admin, file_handle, &mut hash_len, null_mut(), 0);
            if hash_len == 0 || hash_len > 128 {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                return None;
            }
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(cat_admin, file_handle, &mut hash_len, hash_buf.as_mut_ptr(), 0) == 0 {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                return None;
            }
            let cat_info_hdl = CryptCATAdminEnumCatalogFromHash(cat_admin, hash_buf.as_ptr(), hash_len, 0, null_mut());
            if cat_info_hdl == 0 {
                let _ = CryptCATAdminReleaseContext(cat_admin, 0);
                return None;
            }
            let mut cat_info: CATALOG_INFO = zeroed();
            cat_info.cbStruct = size_of::<CATALOG_INFO>() as u32;
            let ok = CryptCATCatalogInfoFromContext(cat_info_hdl, &mut cat_info, 0) != 0;
            let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_hdl, 0);
            let _ = CryptCATAdminReleaseContext(cat_admin, 0);
            if !ok {
                return None;
            }
            let tag_hex: String = hash_buf.iter().map(|b| format!("{b:02X}")).collect();
            let tag_wide = to_wide(&tag_hex);
            let mut wci: WINTRUST_CATALOG_INFO = zeroed();
            wci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
            wci.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
            wci.pcwszMemberTag = tag_wide.as_ptr();
            wci.pcwszMemberFilePath = path_wide.as_ptr();
            wci.hMemberFile = file_handle;
            wci.pbCalculatedFileHash = hash_buf.as_mut_ptr();
            wci.cbCalculatedFileHash = hash_len;

            let mut wtd: WINTRUST_DATA = zeroed();
            wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            wtd.dwUIChoice = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wtd.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wci };
            wtd.dwStateAction = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
            let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
            Some(AuthenticodeInfo {
                status: map_wvt_status(status),
                signer_subject,
                issuer,
                catalog: true,
            })
        }
    }

    #[allow(unsafe_code)]
    pub fn verify_authenticode(path: &str, open_handle: Option<&File>) -> AuthenticodeInfo {
        let path_wide = to_wide(path);
        unsafe {
            let mut file_info: WINTRUST_FILE_INFO = zeroed();
            file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
            file_info.pcwszFilePath = path_wide.as_ptr();
            if let Some(f) = open_handle {
                file_info.hFile = f.as_raw_handle() as HANDLE;
            }
            let mut wtd: WINTRUST_DATA = zeroed();
            wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            wtd.dwUIChoice = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice = WTD_CHOICE_FILE;
            wtd.Anonymous = WINTRUST_DATA_0 { pFile: &mut file_info };
            wtd.dwStateAction = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
            let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());

            if status == TRUST_E_NOSIGNATURE {
                if let Some(f) = open_handle {
                    if let Some(cat_res) = verify_catalog(&path_wide, f.as_raw_handle() as HANDLE) {
                        return cat_res;
                    }
                } else if let Ok(f) = File::open(path) {
                    if let Some(cat_res) = verify_catalog(&path_wide, f.as_raw_handle() as HANDLE) {
                        return cat_res;
                    }
                }
            }
            AuthenticodeInfo {
                status: map_wvt_status(status),
                signer_subject,
                issuer,
                catalog: false,
            }
        }
    }

    #[allow(unsafe_code)]
    fn query_process_image(pid: u32) -> Option<String> {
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

    #[allow(unsafe_code)]
    fn find_tcp_pid(target: IpAddr) -> Result<Option<u32>, &'static str> {
        let family = match target {
            IpAddr::V4(_) => AF_INET as u32,
            IpAddr::V6(_) => AF_INET6 as u32,
        };
        unsafe {
            let mut size: u32 = 0;
            let first = GetExtendedTcpTable(null_mut(), &mut size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
            if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
                return Err("tcp_table_unavailable");
            }
            if size == 0 || size > 16 * 1024 * 1024 {
                return Err("tcp_table_unavailable");
            }
            let mut buf = vec![0u8; size as usize];
            let rc = GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
            if rc != 0 {
                return Err("tcp_table_unavailable");
            }
            let mut best: Option<(bool, u32)> = None;
            match target {
                IpAddr::V4(want_v4) => {
                    if (size as usize) < size_of::<MIB_TCPTABLE_OWNER_PID>() {
                        return Ok(None);
                    }
                    let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
                    let count = table.dwNumEntries as usize;
                    let max_rows = (size as usize - size_of::<u32>()) / size_of::<MIB_TCPROW_OWNER_PID>();
                    let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                    for row in rows {
                        let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                        if remote == want_v4 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            let is_estab = row.dwState == MIB_TCP_STATE_ESTAB as u32;
                            if is_estab {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
                IpAddr::V6(want_v6) => {
                    if (size as usize) < size_of::<MIB_TCP6TABLE_OWNER_PID>() {
                        return Ok(None);
                    }
                    let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
                    let count = table.dwNumEntries as usize;
                    let max_rows = (size as usize - size_of::<u32>()) / size_of::<MIB_TCP6ROW_OWNER_PID>();
                    let rows = std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows));
                    for row in rows {
                        let remote = Ipv6Addr::from(row.ucRemoteAddr);
                        if remote == want_v6 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            let is_estab = row.dwState == MIB_TCP_STATE_ESTAB as u32;
                            if is_estab {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
            }
            Ok(best.map(|(_, pid)| pid))
        }
    }

    pub fn lookup_tcp_owner(target: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        let Some(pid) = find_tcp_pid(target)? else {
            return Ok(None);
        };
        let Some(image_path) = query_process_image(pid) else {
            return Ok(None);
        };
        Ok(Some(TcpOwner { pid, image_path }))
    }

    #[allow(unsafe_code)]
    pub fn lock_file_exclusive(file: &File) -> io::Result<()> {
        unsafe {
            let mut overlapped: OVERLAPPED = zeroed();
            let ok = LockFileEx(
                file.as_raw_handle() as HANDLE,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            );
            if ok == TRUE {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(GetLastError() as i32))
            }
        }
    }

    #[allow(unsafe_code)]
    pub fn atomic_replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
        let tmp_w = path_to_wide(tmp);
        let dst_w = path_to_wide(dst);
        unsafe {
            let ok = MoveFileExW(
                tmp_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            );
            if ok == TRUE {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(GetLastError() as i32))
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{AuthenticodeInfo, TcpOwner};
    use std::fs::File;
    use std::io;
    use std::net::IpAddr;
    use std::path::Path;

    pub fn harden_process() {}

    pub fn open_verified_disk_file(_canonical_target: &str) -> Result<(File, String), &'static str> {
        Err("windows_only_action")
    }

    pub fn verify_authenticode(_path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        AuthenticodeInfo::default()
    }

    pub fn lookup_tcp_owner(_target: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        Err("windows_only_action")
    }

    pub fn lock_file_exclusive(_file: &File) -> io::Result<()> {
        Ok(())
    }

    pub fn atomic_replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
        std::fs::rename(tmp, dst)
    }
}

pub use imp::{
    atomic_replace_file, harden_process, lock_file_exclusive, lookup_tcp_owner,
    open_verified_disk_file, verify_authenticode,
};
