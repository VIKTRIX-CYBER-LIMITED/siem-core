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
        normalize_final_dos_path, split_local_drive_path, walk_verified_path, ComponentFs,
        HandleMetadata,
    };
    use crate::collect_posture_types::FileCacheKey;
    use crate::util::{
        path_to_wide, query_final_dos_path, to_wide, to_wide_no_nul, unicode_string_for,
        OwnedWinHandle,
    };
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::{self, Read};
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtCreateFile, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SEQUENTIAL_ONLY, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, STATUS_FILE_IS_A_DIRECTORY,
        STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, TRUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileBasicInfo, GetDriveTypeW,
        GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType, LockFileEx,
        MoveFileExW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, LOCKFILE_EXCLUSIVE_LOCK,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
    use windows_sys::Win32::System::Kernel::OBJ_CASE_INSENSITIVE;

    const DRIVE_FIXED: u32 = 3;

    struct Win32ComponentFs {
        leaf_read_data: bool,
    }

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
            let desired_access = if is_leaf && self.leaf_read_data {
                FILE_GENERIC_READ
            } else if is_leaf {
                FILE_READ_ATTRIBUTES | SYNCHRONIZE
            } else {
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
            };
            let share_access = if is_leaf && self.leaf_read_data {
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

    pub fn open_verified_disk_file(canonical_target: &str) -> Result<(File, String), &'static str> {
        let (handle, final_path) =
            walk_verified_path(&Win32ComponentFs { leaf_read_data: true }, canonical_target)?;
        Ok((handle.into_file(), final_path))
    }

    /// Open a verified local disk file for metadata inspection only (`FILE_READ_ATTRIBUTES`,
    /// zero `FILE_READ_DATA`), keeping full component-by-component `FILE_OPEN_REPARSE_POINT`
    /// junction/symlink/volume-hop verification so `pe_sig_cache.v1` warm checks avoid
    /// triggering AV data-read minifilter hooks on already-verified OS binaries.
    pub fn open_verified_disk_file_metadata(
        canonical_target: &str,
    ) -> Result<(File, String), &'static str> {
        let (handle, final_path) =
            walk_verified_path(&Win32ComponentFs { leaf_read_data: false }, canonical_target)?;
        Ok((handle.into_file(), final_path))
    }

    const MAX_CACHED_VERIFIED_DIRS: usize = 64;

    /// Single-pass cache of verified non-reparse directory handles for `pe_sig_cache.v1`
    /// warm lookups. Each parent directory is verified once from its fixed drive root with
    /// `FILE_OPEN_REPARSE_POINT`, volume-serial equality, and canonical `final_dos_path`;
    /// leaf files are then opened relative to the pinned parent handle with
    /// `FILE_READ_ATTRIBUTES | SYNCHRONIZE` and `FILE_OPEN_REPARSE_POINT` (3 syscalls/file).
    #[derive(Default)]
    pub struct VerifiedMetadataCache {
        dirs: BTreeMap<String, (OwnedWinHandle, u32)>,
    }

    impl VerifiedMetadataCache {
        pub fn new() -> Self {
            Self::default()
        }

        #[allow(unsafe_code)]
        fn ensure_verified_dir(
            &mut self,
            drive_root: &str,
            dir_segments: &[&str],
        ) -> Result<&(OwnedWinHandle, u32), &'static str> {
            let mut key = drive_root.to_ascii_lowercase();
            for (i, seg) in dir_segments.iter().enumerate() {
                if i > 0 {
                    key.push('\\');
                }
                key.push_str(&seg.to_ascii_lowercase());
            }
            if !self.dirs.contains_key(&key) {
                let fs = Win32ComponentFs {
                    leaf_read_data: false,
                };
                fs.check_fixed_drive(drive_root)?;
                let mut current = fs.open_root_no_reparse(drive_root)?;
                let root_meta = fs.inspect_handle(&current)?;
                if !root_meta.is_disk
                    || !root_meta.is_directory
                    || root_meta.is_reparse_point
                    || root_meta.volume_serial == 0
                {
                    return Err("reparse_or_volume_denied");
                }
                let root_vol = root_meta.volume_serial;
                let mut expected_prefix = drive_root.to_string();
                for (i, seg) in dir_segments.iter().enumerate() {
                    let next = fs.open_child_relative_no_reparse(&current, seg, false)?;
                    let meta = fs.inspect_handle(&next)?;
                    if !meta.is_disk
                        || !meta.is_directory
                        || meta.is_reparse_point
                        || meta.volume_serial != root_vol
                    {
                        return Err("reparse_or_volume_denied");
                    }
                    if i > 0 {
                        expected_prefix.push('\\');
                    }
                    expected_prefix.push_str(seg);
                    let norm = normalize_final_dos_path(&meta.final_dos_path)?;
                    if !norm
                        .trim_end_matches('\\')
                        .eq_ignore_ascii_case(expected_prefix.trim_end_matches('\\'))
                    {
                        return Err("reparse_target_mismatch");
                    }
                    current = next;
                }
                if self.dirs.len() >= MAX_CACHED_VERIFIED_DIRS {
                    if let Some(first) = self.dirs.keys().next().cloned() {
                        self.dirs.remove(&first);
                    }
                }
                self.dirs.insert(key.clone(), (current, root_vol));
            }
            self.dirs.get(&key).ok_or("open_failed")
        }

        #[allow(unsafe_code)]
        pub fn query_cache_key(
            &mut self,
            canonical_target: &str,
        ) -> Result<(FileCacheKey, String), &'static str> {
            let (drive_root, segments) = split_local_drive_path(canonical_target)?;
            let leaf = *segments.last().ok_or("path_denied")?;
            if leaf.contains('~') {
                let (file, final_path) = open_verified_disk_file_metadata(canonical_target)?;
                let fkey =
                    crate::win_collect_posture::query_file_cache_key(&file).ok_or("open_failed")?;
                return Ok((fkey, final_path));
            }
            let dir_segments = &segments[..segments.len() - 1];
            let fs = Win32ComponentFs {
                leaf_read_data: false,
            };
            let (parent_handle, parent_vol) = self.ensure_verified_dir(drive_root, dir_segments)?;
            let parent_vol = *parent_vol;
            let leaf_handle = fs.open_child_relative_no_reparse(parent_handle, leaf, true)?;
            let raw = leaf_handle.0;
            unsafe {
                if GetFileType(raw) != FILE_TYPE_DISK {
                    return Err("not_a_file");
                }
                let mut basic: FILE_BASIC_INFO = zeroed();
                if GetFileInformationByHandleEx(
                    raw,
                    FileBasicInfo,
                    (&raw mut basic).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                ) == 0
                {
                    return Err("open_failed");
                }
                if (basic.FileAttributes
                    & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                    != 0
                {
                    return Err("reparse_or_dir_denied");
                }
                let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
                if GetFileInformationByHandle(raw, &mut info) == 0 {
                    return Err("open_failed");
                }
                if info.dwVolumeSerialNumber != parent_vol
                    || (info.dwFileAttributes
                        & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                        != 0
                {
                    return Err("reparse_or_volume_denied");
                }
                let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
                Ok((
                    FileCacheKey {
                        volume_serial: info.dwVolumeSerialNumber,
                        file_index_hi: info.nFileIndexHigh,
                        file_index_lo: info.nFileIndexLow,
                        file_size,
                        change_time_100ns: basic.ChangeTime,
                    },
                    canonical_target.to_string(),
                ))
            }
        }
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
    use crate::collect_posture_types::FileCacheKey;
    use std::fs::File;
    use std::io;
    use std::path::Path;

    #[derive(Default)]
    pub struct VerifiedMetadataCache;

    impl VerifiedMetadataCache {
        pub fn new() -> Self {
            Self
        }

        pub fn query_cache_key(
            &mut self,
            _canonical_target: &str,
        ) -> Result<(FileCacheKey, String), &'static str> {
            Err("windows_only_action")
        }
    }

    pub fn open_verified_disk_file(_canonical_target: &str) -> Result<(File, String), &'static str> {
        Err("windows_only_action")
    }

    pub fn open_verified_disk_file_metadata(
        _canonical_target: &str,
    ) -> Result<(File, String), &'static str> {
        Err("windows_only_action")
    }

    pub fn read_zone_identifier_from_handle(_file: &File, _max_bytes: usize) -> Option<String> {
        None
    }

    pub fn lock_file_exclusive(_file: &File) -> io::Result<()> {
        Ok(())
    }

    pub fn atomic_replace_file(tmp: &Path, dst: &Path) -> io::Result<()> {
        std::fs::rename(tmp, dst)
    }
}

pub use imp::{
    atomic_replace_file, lock_file_exclusive, open_verified_disk_file,
    open_verified_disk_file_metadata, read_zone_identifier_from_handle, VerifiedMetadataCache,
};
