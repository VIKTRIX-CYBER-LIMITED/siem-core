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

/// Handle metadata observed after opening a single path component with
/// `FILE_OPEN_REPARSE_POINT` (without resolving junctions or symlinks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleMetadata {
    pub is_disk: bool,
    pub is_directory: bool,
    pub is_reparse_point: bool,
    pub volume_serial: u32,
    pub final_dos_path: String,
}

/// Low-level component-by-component filesystem boundary driven by
/// [`walk_verified_path`]. Implemented by Win32/NT syscalls on Windows and
/// mockable in cross-platform unit/contract tests on Linux.
pub trait ComponentFs {
    type Handle;

    fn check_fixed_drive(&self, drive_root: &str) -> Result<(), &'static str>;
    fn open_root_no_reparse(&self, drive_root: &str) -> Result<Self::Handle, &'static str>;
    fn open_child_relative_no_reparse(
        &self,
        parent: &Self::Handle,
        component: &str,
        is_leaf: bool,
    ) -> Result<Self::Handle, &'static str>;
    fn inspect_handle(&self, handle: &Self::Handle) -> Result<HandleMetadata, &'static str>;
}

/// Parse a canonical local Windows drive path (`C:\dir\file.exe`) into its
/// 3-byte drive root (`C:\`) and non-empty path segments.
pub fn split_local_drive_path(canonical_target: &str) -> Result<(&str, Vec<&str>), &'static str> {
    let bytes = canonical_target.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("path_denied");
    }
    if canonical_target.contains('/')
        || canonical_target[2..].contains(':')
        || canonical_target.ends_with('\\')
    {
        return Err("path_denied");
    }
    let mut segments = Vec::new();
    for seg in canonical_target[3..].split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("path_denied");
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err("path_denied");
    }
    Ok((&canonical_target[0..3], segments))
}

/// Normalize a `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` string,
/// refusing UNC (`\\?\UNC\...`), device paths, or anything other than a local
/// drive-letter path.
pub fn normalize_final_dos_path(raw: &str) -> Result<String, &'static str> {
    let raw_bytes = raw.as_bytes();
    if raw_bytes.len() >= 8 && raw_bytes[..8].eq_ignore_ascii_case(br"\\?\UNC\") {
        return Err("reparse_target_mismatch");
    }
    if raw.starts_with(r"\\.\") {
        return Err("reparse_target_mismatch");
    }
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let b = stripped.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err("reparse_target_mismatch");
    }
    Ok(stripped.to_string())
}

/// Safely open a local disk file one component at a time relative to each
/// previously verified parent handle, never resolving reparse points, never
/// leaving the root volume, and refusing any component whose final DOS path
/// diverges from the expected literal segment (e.g. SUBST drives, junctions,
/// symlinks, volume mount points, or 8.3 short-name aliases).
pub fn walk_verified_path<F: ComponentFs>(
    fs: &F,
    canonical_target: &str,
) -> Result<(F::Handle, String), &'static str> {
    let (drive_root, segments) = split_local_drive_path(canonical_target)?;
    fs.check_fixed_drive(drive_root)?;

    let mut current = fs.open_root_no_reparse(drive_root)?;
    let root_meta = fs.inspect_handle(&current)?;
    if !root_meta.is_disk {
        return Err("not_a_file");
    }
    if root_meta.is_reparse_point {
        return Err("reparse_target_mismatch");
    }
    if !root_meta.is_directory {
        return Err("not_a_file");
    }
    let root_norm = normalize_final_dos_path(&root_meta.final_dos_path)?;
    if !root_norm.eq_ignore_ascii_case(drive_root) {
        return Err("reparse_target_mismatch");
    }
    let root_vol = root_meta.volume_serial;

    let mut expected_prefix = String::with_capacity(canonical_target.len());
    expected_prefix.push_str(&drive_root[0..2]);

    for (idx, seg) in segments.iter().enumerate() {
        let is_leaf = idx + 1 == segments.len();
        expected_prefix.push('\\');
        expected_prefix.push_str(seg);

        let next = fs.open_child_relative_no_reparse(&current, seg, is_leaf)?;
        let meta = fs.inspect_handle(&next)?;
        if !meta.is_disk {
            return Err("not_a_file");
        }
        if meta.is_reparse_point {
            return Err("reparse_target_mismatch");
        }
        if meta.volume_serial != root_vol {
            return Err("reparse_target_mismatch");
        }
        let norm = normalize_final_dos_path(&meta.final_dos_path)?;
        if !norm.eq_ignore_ascii_case(&expected_prefix) {
            return Err("reparse_target_mismatch");
        }
        if is_leaf {
            if meta.is_directory {
                return Err("not_a_file");
            }
            return Ok((next, norm));
        }
        if !meta.is_directory {
            return Err("not_a_file");
        }
        current = next;
    }

    Err("path_denied")
}

#[cfg(windows)]
mod imp {
    use super::{
        walk_verified_path, AuthenticodeInfo, ComponentFs, HandleMetadata, TcpOwner,
    };
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read};
    use std::mem::{align_of, offset_of, size_of, zeroed, ManuallyDrop};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SEQUENTIAL_ONLY, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, FALSE, HANDLE,
        INVALID_HANDLE_VALUE, MAX_PATH, STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, TRUE, UNICODE_STRING,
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
        CERT_NAME_STR_REVERSE_FLAG, CERT_X500_NAME_STR,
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
        CreateFileW, FileAttributeTagInfo, GetDriveTypeW, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, LockFileEx,
        MoveFileExW, SetFilePointerEx, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BEGIN,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, LOCKFILE_EXCLUSIVE_LOCK,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, SYNCHRONIZE,
        VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
    use windows_sys::Win32::System::Kernel::OBJ_CASE_INSENSITIVE;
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
    const MAX_TCP_TABLE_BYTES: usize = 16 * 1024 * 1024;

    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPTABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPROW_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6TABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6ROW_OWNER_PID>());
    const _: () = assert!(offset_of!(MIB_TCPTABLE_OWNER_PID, table) == size_of::<u32>());
    const _: () = assert!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table) == size_of::<u32>());

    struct OwnedWinHandle(HANDLE);

    impl OwnedWinHandle {
        #[allow(unsafe_code)]
        fn into_file(self) -> File {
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

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn to_wide_no_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().collect()
    }

    fn path_to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn unicode_string_for(buf: &[u16]) -> Result<UNICODE_STRING, &'static str> {
        let byte_len = buf.len().checked_mul(2).ok_or("path_denied")?;
        let len_u16 = u16::try_from(byte_len).map_err(|_| "path_denied")?;
        Ok(UNICODE_STRING {
            Length: len_u16,
            MaximumLength: len_u16,
            Buffer: buf.as_ptr().cast_mut(),
        })
    }

    #[allow(unsafe_code)]
    fn query_final_dos_path(raw: HANDLE) -> Result<String, &'static str> {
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
    fn seek_handle_to_start(raw: HANDLE) -> bool {
        unsafe { SetFilePointerEx(raw, 0, null_mut(), FILE_BEGIN) != 0 }
    }

    struct Win32ComponentFs;

    impl ComponentFs for Win32ComponentFs {
        type Handle = OwnedWinHandle;

        #[allow(unsafe_code)]
        fn check_fixed_drive(&self, drive_root: &str) -> Result<(), &'static str> {
            let drive_wide = to_wide(drive_root);
            unsafe {
                if GetDriveTypeW(drive_wide.as_ptr()) != DRIVE_FIXED {
                    return Err("drive_not_fixed");
                }
            }
            Ok(())
        }

        #[allow(unsafe_code)]
        fn open_root_no_reparse(&self, drive_root: &str) -> Result<Self::Handle, &'static str> {
            let verbatim_root = format!(r"\\?\{drive_root}");
            let root_wide = to_wide(&verbatim_root);
            let handle = unsafe {
                CreateFileW(
                    root_wide.as_ptr(),
                    FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("open_failed");
            }
            Ok(OwnedWinHandle(handle))
        }

        #[allow(unsafe_code)]
        fn open_child_relative_no_reparse(
            &self,
            parent: &Self::Handle,
            component: &str,
            is_leaf: bool,
        ) -> Result<Self::Handle, &'static str> {
            let comp_wide = to_wide_no_nul(component);
            let us = unicode_string_for(&comp_wide)?;
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: parent.0,
                ObjectName: &us,
                Attributes: OBJ_CASE_INSENSITIVE as u32,
                SecurityDescriptor: null(),
                SecurityQualityOfService: null(),
            };
            let desired_access = if is_leaf {
                FILE_GENERIC_READ
            } else {
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
            };
            let share_access = if is_leaf {
                FILE_SHARE_READ | FILE_SHARE_DELETE
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            };
            let create_options = if is_leaf {
                FILE_OPEN_REPARSE_POINT | FILE_SEQUENTIAL_ONLY | FILE_SYNCHRONOUS_IO_NONALERT
            } else {
                FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT
            };
            let mut handle: HANDLE = null_mut();
            let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
            let status = unsafe {
                NtCreateFile(
                    &mut handle,
                    desired_access,
                    &oa,
                    &mut iosb,
                    null(),
                    0,
                    share_access,
                    FILE_OPEN,
                    create_options,
                    null(),
                    0,
                )
            };
            if status < 0 {
                return match status {
                    STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => {
                        Err("path_missing")
                    }
                    STATUS_FILE_IS_A_DIRECTORY | STATUS_NOT_A_DIRECTORY => Err("not_a_file"),
                    _ => Err("open_failed"),
                };
            }
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("open_failed");
            }
            Ok(OwnedWinHandle(handle))
        }

        #[allow(unsafe_code)]
        fn inspect_handle(&self, handle: &Self::Handle) -> Result<HandleMetadata, &'static str> {
            let raw = handle.0;
            unsafe {
                if GetFileType(raw) != FILE_TYPE_DISK {
                    return Ok(HandleMetadata {
                        is_disk: false,
                        is_directory: false,
                        is_reparse_point: false,
                        volume_serial: 0,
                        final_dos_path: String::new(),
                    });
                }
                let mut tag: FILE_ATTRIBUTE_TAG_INFO = zeroed();
                if GetFileInformationByHandleEx(
                    raw,
                    FileAttributeTagInfo,
                    (&raw mut tag).cast(),
                    size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
                ) == 0
                {
                    return Err("final_path_unavailable");
                }
                if (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Ok(HandleMetadata {
                        is_disk: true,
                        is_directory: (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                        is_reparse_point: true,
                        volume_serial: 0,
                        final_dos_path: String::new(),
                    });
                }
                let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
                if GetFileInformationByHandle(raw, &mut info) == 0 {
                    return Err("final_path_unavailable");
                }
                if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Ok(HandleMetadata {
                        is_disk: true,
                        is_directory: (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                        is_reparse_point: true,
                        volume_serial: info.dwVolumeSerialNumber,
                        final_dos_path: String::new(),
                    });
                }
                let final_dos_path = query_final_dos_path(raw)?;
                Ok(HandleMetadata {
                    is_disk: true,
                    is_directory: (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                    is_reparse_point: false,
                    volume_serial: info.dwVolumeSerialNumber,
                    final_dos_path,
                })
            }
        }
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

    pub fn open_verified_disk_file(canonical_target: &str) -> Result<(File, String), &'static str> {
        let (handle, final_path) = walk_verified_path(&Win32ComponentFs, canonical_target)?;
        Ok((handle.into_file(), final_path))
    }

    /// Open `:Zone.Identifier:$DATA` strictly relative to an already-open,
    /// verified file handle via `NtCreateFile` (zero path re-resolution, zero
    /// parent-directory traversal, verified MFT file index equality).
    #[allow(unsafe_code)]
    pub fn read_zone_identifier_from_handle(file: &File, max_bytes: usize) -> Option<String> {
        let base_raw = file.as_raw_handle() as HANDLE;
        let mut base_info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        if unsafe { GetFileInformationByHandle(base_raw, &mut base_info) } == 0 {
            return None;
        }
        let stream_wide = to_wide_no_nul(":Zone.Identifier:$DATA");
        let us = unicode_string_for(&stream_wide).ok()?;
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: base_raw,
            ObjectName: &us,
            Attributes: OBJ_CASE_INSENSITIVE as u32,
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        let mut ads_handle: HANDLE = null_mut();
        let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
        let status = unsafe {
            NtCreateFile(
                &mut ads_handle,
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                &oa,
                &mut iosb,
                null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if status < 0 || ads_handle.is_null() || ads_handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let ads_file = OwnedWinHandle(ads_handle).into_file();
        let ads_raw = ads_file.as_raw_handle() as HANDLE;
        unsafe {
            if GetFileType(ads_raw) != FILE_TYPE_DISK {
                return None;
            }
            let mut ads_info: BY_HANDLE_FILE_INFORMATION = zeroed();
            if GetFileInformationByHandle(ads_raw, &mut ads_info) == 0 {
                return None;
            }
            if ads_info.dwVolumeSerialNumber != base_info.dwVolumeSerialNumber
                || ads_info.nFileIndexHigh != base_info.nFileIndexHigh
                || ads_info.nFileIndexLow != base_info.nFileIndexLow
            {
                return None;
            }
        }
        let mut buf = Vec::new();
        ads_file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    #[allow(unsafe_code)]
    fn cert_rdn(
        cert_ctx: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
        flags: u32,
    ) -> String {
        if cert_ctx.is_null() {
            return String::new();
        }
        // X.500 RDN order matching PowerShell Get-AuthenticodeSignature / .NET X509Certificate2
        // (`CN=..., O=Microsoft Corporation, L=Redmond, S=Washington, C=US`).
        let str_type: u32 = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
        let type_para = (&raw const str_type).cast();
        unsafe {
            let needed =
                CertGetNameStringW(cert_ctx, CERT_NAME_RDN_TYPE, flags, type_para, null_mut(), 0);
            if needed <= 1 || needed > 1024 {
                return String::new();
            }
            let mut buf = vec![0u16; needed as usize];
            let written = CertGetNameStringW(
                cert_ctx,
                CERT_NAME_RDN_TYPE,
                flags,
                type_para,
                buf.as_mut_ptr(),
                needed,
            );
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
            (
                cert_rdn((*cert).pCert, 0),
                cert_rdn((*cert).pCert, CERT_NAME_ISSUER_FLAG),
            )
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

    struct OwnedCatAdmin(isize);

    impl Drop for OwnedCatAdmin {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    let _ = CryptCATAdminReleaseContext(self.0, 0);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    fn verify_catalog(path_wide: &[u16], file_handle: HANDLE) -> Option<AuthenticodeInfo> {
        const MAX_CATALOG_CANDIDATES: usize = 16;
        if !seek_handle_to_start(file_handle) {
            return None;
        }
        unsafe {
            let sha256_wide = to_wide("SHA256");
            let mut cat_admin_raw: isize = 0;
            if CryptCATAdminAcquireContext2(
                &mut cat_admin_raw,
                null(),
                sha256_wide.as_ptr(),
                null(),
                0,
            ) == 0
                || cat_admin_raw == 0
            {
                return None;
            }
            // Keep `cat_admin` alive through `WinVerifyTrust` so `WINTRUST_CATALOG_INFO.hCatAdmin`
            // carries the SHA-256 algorithm context for v2 Windows catalogs.
            let cat_admin = OwnedCatAdmin(cat_admin_raw);

            let mut hash_len: u32 = 0;
            let _ = CryptCATAdminCalcHashFromFileHandle2(
                cat_admin.0,
                file_handle,
                &mut hash_len,
                null_mut(),
                0,
            );
            if hash_len == 0 || hash_len > 128 || !seek_handle_to_start(file_handle) {
                return None;
            }
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(
                cat_admin.0,
                file_handle,
                &mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            ) == 0
            {
                return None;
            }

            let tag_hex: String = hash_buf.iter().map(|b| format!("{b:02X}")).collect();
            let tag_wide = to_wide(&tag_hex);

            let mut prev_cat: isize = 0;
            let mut fallback: Option<AuthenticodeInfo> = None;
            for _ in 0..MAX_CATALOG_CANDIDATES {
                let cat_info_hdl = CryptCATAdminEnumCatalogFromHash(
                    cat_admin.0,
                    hash_buf.as_ptr(),
                    hash_len,
                    0,
                    &mut prev_cat,
                );
                if cat_info_hdl == 0 {
                    // CryptCATAdminEnumCatalogFromHash already freed the previous context.
                    prev_cat = 0;
                    break;
                }
                prev_cat = cat_info_hdl;

                let mut cat_info: CATALOG_INFO = zeroed();
                cat_info.cbStruct = size_of::<CATALOG_INFO>() as u32;
                if CryptCATCatalogInfoFromContext(cat_info_hdl, &mut cat_info, 0) == 0 {
                    continue;
                }
                if !seek_handle_to_start(file_handle) {
                    continue;
                }

                let mut wci: WINTRUST_CATALOG_INFO = zeroed();
                wci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wci.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wci.pcwszMemberTag = tag_wide.as_ptr();
                wci.pcwszMemberFilePath = path_wide.as_ptr();
                wci.hMemberFile = file_handle;
                wci.pbCalculatedFileHash = hash_buf.as_mut_ptr();
                wci.cbCalculatedFileHash = hash_len;
                wci.hCatAdmin = cat_admin.0;

                let mut wtd: WINTRUST_DATA = zeroed();
                wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtd.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wci };
                wtd.dwStateAction = WTD_STATEACTION_VERIFY;
                wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

                let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let status =
                    WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
                let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());

                let result = AuthenticodeInfo {
                    status: map_wvt_status(status),
                    signer_subject,
                    issuer,
                    catalog: true,
                };
                if status == 0 {
                    let _ = CryptCATAdminReleaseCatalogContext(cat_admin.0, prev_cat, 0);
                    return Some(result);
                }
                if fallback.is_none() {
                    fallback = Some(result);
                }
            }
            if prev_cat != 0 {
                let _ = CryptCATAdminReleaseCatalogContext(cat_admin.0, prev_cat, 0);
            }
            fallback
        }
    }

    /// Verify embedded or catalog Authenticode strictly against a verified
    /// local disk file handle (never lets `WinVerifyTrust` or `File::open`
    /// resolve an unverified path string or traverse a junction to SMB).
    #[allow(unsafe_code)]
    pub fn verify_authenticode(path: &str, open_handle: Option<&File>) -> AuthenticodeInfo {
        let owned_handle: Option<File>;
        let handle_ref: &File = if let Some(f) = open_handle {
            f
        } else {
            let Ok((f, final_path)) = open_verified_disk_file(path) else {
                return AuthenticodeInfo::default();
            };
            if !final_path.eq_ignore_ascii_case(path) {
                return AuthenticodeInfo::default();
            }
            owned_handle = Some(f);
            match owned_handle.as_ref() {
                Some(f_ref) => f_ref,
                None => return AuthenticodeInfo::default(),
            }
        };

        let raw_handle = handle_ref.as_raw_handle() as HANDLE;
        if !seek_handle_to_start(raw_handle) {
            return AuthenticodeInfo::default();
        }
        let path_wide = to_wide(path);
        unsafe {
            let mut file_info: WINTRUST_FILE_INFO = zeroed();
            file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
            file_info.pcwszFilePath = path_wide.as_ptr();
            file_info.hFile = raw_handle;
            let mut wtd: WINTRUST_DATA = zeroed();
            wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            wtd.dwUIChoice = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice = WTD_CHOICE_FILE;
            wtd.Anonymous = WINTRUST_DATA_0 {
                pFile: &mut file_info,
            };
            wtd.dwStateAction = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
            let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());

            if status == TRUST_E_NOSIGNATURE {
                if let Some(cat_res) = verify_catalog(&path_wide, raw_handle) {
                    return cat_res;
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
    fn fetch_tcp_table_aligned(family: u32) -> Result<(Vec<u32>, usize), &'static str> {
        unsafe {
            let mut size: u32 = 0;
            let first =
                GetExtendedTcpTable(null_mut(), &mut size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
            if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
                return Err("tcp_table_unavailable");
            }
            for _ in 0..2 {
                if size == 0 || (size as usize) > MAX_TCP_TABLE_BYTES {
                    return Err("tcp_table_unavailable");
                }
                let words = (size as usize).div_ceil(size_of::<u32>());
                let mut buf = vec![0u32; words];
                let mut cap_bytes = (words * size_of::<u32>()) as u32;
                let rc = GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut cap_bytes,
                    FALSE,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if rc == 0 {
                    let used = (cap_bytes as usize).min(buf.len() * size_of::<u32>());
                    return Ok((buf, used));
                }
                if rc == ERROR_INSUFFICIENT_BUFFER {
                    size = cap_bytes;
                    continue;
                }
                return Err("tcp_table_unavailable");
            }
            Err("tcp_table_unavailable")
        }
    }

    #[allow(unsafe_code)]
    fn find_tcp_pid(target: IpAddr) -> Result<Option<u32>, &'static str> {
        let family = match target {
            IpAddr::V4(_) => AF_INET as u32,
            IpAddr::V6(_) => AF_INET6 as u32,
        };
        let (buf, used_bytes) = fetch_tcp_table_aligned(family)?;
        if used_bytes < size_of::<u32>() || buf.is_empty() {
            return Ok(None);
        }
        let count = buf[0] as usize;
        let payload_bytes = used_bytes.saturating_sub(size_of::<u32>());
        let mut best: Option<(bool, u32)> = None;

        unsafe {
            match target {
                IpAddr::V4(want_v4) => {
                    let max_rows = payload_bytes / size_of::<MIB_TCPROW_OWNER_PID>();
                    let n = count.min(max_rows);
                    let rows = if n == 0 {
                        &[]
                    } else {
                        std::slice::from_raw_parts(
                            buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),
                            n,
                        )
                    };
                    for row in rows {
                        let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                        if remote == want_v4 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
                IpAddr::V6(want_v6) => {
                    let max_rows = payload_bytes / size_of::<MIB_TCP6ROW_OWNER_PID>();
                    let n = count.min(max_rows);
                    let rows = if n == 0 {
                        &[]
                    } else {
                        std::slice::from_raw_parts(
                            buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(),
                            n,
                        )
                    };
                    for row in rows {
                        let remote = Ipv6Addr::from(row.ucRemoteAddr);
                        if remote == want_v6 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
            }
        }
        Ok(best.map(|(_, pid)| pid))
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

    pub fn read_zone_identifier_from_handle(_file: &File, _max_bytes: usize) -> Option<String> {
        None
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
    open_verified_disk_file, read_zone_identifier_from_handle, verify_authenticode,
};
