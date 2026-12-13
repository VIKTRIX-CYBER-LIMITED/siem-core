use crate::file_walk::open_verified_disk_file;
use crate::hunt_os::{
    decode_xml_bytes, extract_iis_module_entries_checked, extract_task_xml_action,
    is_excluded_windows_top_dir, mtime_secs, order_hunt_roots, HuntDiscoveryResult,
    HuntPersistenceEntry, HuntPersistenceResult, HuntProcessEntry, MAX_PERSIST_TOTAL_BYTES,
};
use crate::process::{collect_toolhelp_entries, query_image_and_cmdline_safe};
use crate::util::to_wide;
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDrives, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
};

const DRIVE_FIXED: u32 = 3;
const MAX_IIS_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TASK_XML_BYTES: u64 = 65_536;
const MAX_TASK_FILES: usize = 512;

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

#[allow(unsafe_code)]
fn is_fixed_drive(drive_root: &str) -> bool {
    let w = to_wide(drive_root);
    unsafe { GetDriveTypeW(w.as_ptr()) == DRIVE_FIXED }
}

#[allow(unsafe_code)]
fn list_fixed_drives() -> Vec<String> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for bit in 0u32..26 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!(r"{letter}:\");
        if is_fixed_drive(&root) {
            drives.push(root);
        }
    }
    drives
}

pub fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn is_safe_win_dir(p: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    meta.is_dir() && !is_reparse_metadata(&meta)
}

pub fn open_hunt_file(path: &Path) -> Result<File, &'static str> {
    let s = path.to_str().ok_or("invalid_path")?;
    let (file, final_path) = open_verified_disk_file(s)?;
    if !final_path.eq_ignore_ascii_case(s) {
        return Err("reparse_target_mismatch");
    }
    Ok(file)
}

pub(crate) fn windows_system_root() -> String {
    if let Ok(sr) = std::env::var("SystemRoot") {
        let trimmed = sr.trim().trim_end_matches('\\');
        let b = trimmed.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return trimmed.to_string();
        }
    }
    r"C:\Windows".to_string()
}

pub(crate) fn windows_system_drive() -> String {
    let sr = windows_system_root();
    format!("{}:\\", &sr[..1])
}

/// Generic bounded Windows root discovery across all fixed drives:
/// - Priority 0: caller-supplied validated `extra_roots` (unavailable/reparse recorded, never dropped)
/// - Priority 1: `<drive>:\Users\Public`, `<drive>:\Windows\Temp`, `<drive>:\inetpub\wwwroot`
/// - Priority 2: per-user `Downloads`, `Desktop`, `AppData\Local\Temp` (newest profiles first)
/// - Priority 3: `<drive>:\ProgramData` (Defender excluded in walk) + non-OS top-level directories
pub fn discover_hunt_roots(extra_roots: &[String], max_roots: usize) -> HuntDiscoveryResult {
    let drives = list_fixed_drives();

    let mut extra: Vec<PathBuf> = Vec::new();
    let mut unavailable_extra: Vec<(String, &'static str)> = Vec::new();
    for raw in extra_roots {
        let b = raw.as_bytes();
        if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            unavailable_extra.push((raw.clone(), "requested_root_unavailable"));
            continue;
        }
        let drive = &raw[..3];
        if !is_fixed_drive(drive) {
            unavailable_extra.push((raw.clone(), "requested_root_unavailable"));
            continue;
        }
        let p = PathBuf::from(raw);
        match fs::symlink_metadata(&p) {
            Ok(meta) if is_reparse_metadata(&meta) => {
                unavailable_extra.push((raw.clone(), "reparse_skipped"));
            }
            Ok(meta) if meta.is_dir() => {
                if fs::read_dir(&p).is_ok() {
                    extra.push(p);
                } else {
                    unavailable_extra.push((raw.clone(), "root_unreadable"));
                }
            }
            _ => {
                unavailable_extra.push((raw.clone(), "requested_root_unavailable"));
            }
        }
    }

    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();
    let mut tier3: Vec<(PathBuf, i64)> = Vec::new();
    let mut skipped_scopes: Vec<String> = Vec::new();
    let mut truncation_reasons: Vec<&'static str> = Vec::new();
    let mut mark_reason = |r: &'static str| {
        if !truncation_reasons.contains(&r) {
            truncation_reasons.push(r);
        }
    };

    for drive in &drives {
        let drive_path = Path::new(drive);
        for rel in [r"Users\Public", r"Windows\Temp", r"inetpub\wwwroot"] {
            let p = drive_path.join(rel);
            if is_safe_win_dir(&p) {
                tier1.push(p);
            }
        }

        let users_dir = drive_path.join("Users");
        if is_safe_win_dir(&users_dir) {
            match fs::read_dir(&users_dir) {
                Ok(entries) => {
                    let mut profiles: Vec<(PathBuf, i64)> = entries
                        .flatten()
                        .filter_map(|e| {
                            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                            if matches!(
                                name.as_str(),
                                "public"
                                    | "default"
                                    | "default user"
                                    | "all users"
                                    | "defaultapppool"
                            ) {
                                return None;
                            }
                            let p = e.path();
                            let meta = fs::symlink_metadata(&p).ok()?;
                            if meta.is_dir() && !is_reparse_metadata(&meta) {
                                Some((p, mtime_secs(&meta)))
                            } else {
                                None
                            }
                        })
                        .collect();
                    profiles.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    if profiles.len() > 8 {
                        mark_reason("user_dir_cap");
                        for (dropped, _) in profiles.iter().skip(8).take(16) {
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("user_dir_cap:{}", dropped.display()));
                            }
                        }
                    }
                    for (prof, _) in profiles.into_iter().take(8) {
                        for leaf in ["Downloads", "Desktop", r"AppData\Local\Temp"] {
                            let sub = prof.join(leaf);
                            if is_safe_win_dir(&sub) {
                                tier2.push(sub);
                            }
                        }
                    }
                }
                Err(_) => {
                    mark_reason("root_unreadable");
                    if skipped_scopes.len() < 32 {
                        skipped_scopes.push(format!("root_unreadable:{}", users_dir.display()));
                    }
                }
            }
        }

        // F3: include <drive>:\ProgramData as a tier-3 root (Windows Defender subtree is
        // intentionally excluded inside the directory walker so AV definitions do not starve).
        let prog_data = drive_path.join("ProgramData");
        if let Ok(meta) = fs::symlink_metadata(&prog_data) {
            if meta.is_dir() && !is_reparse_metadata(&meta) {
                tier3.push((prog_data, mtime_secs(&meta)));
            }
        }

        match fs::read_dir(drive_path) {
            Ok(entries) => {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if is_excluded_windows_top_dir(&name) {
                        continue;
                    }
                    let p = e.path();
                    if let Ok(meta) = fs::symlink_metadata(&p) {
                        if meta.is_dir() && !is_reparse_metadata(&meta) {
                            tier3.push((p, mtime_secs(&meta)));
                        }
                    }
                }
            }
            Err(_) => {
                mark_reason("root_unreadable");
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("root_unreadable:{}", drive_path.display()));
                }
            }
        }
    }

    let mut result = order_hunt_roots(extra, tier1, tier2, tier3, max_roots, true);
    if !unavailable_extra.is_empty() || !truncation_reasons.is_empty() {
        result.truncated = true;
    }
    result.unavailable_extra_roots = unavailable_extra;
    for r in truncation_reasons {
        if !result.truncation_reasons.contains(&r) {
            result.truncation_reasons.push(r);
        }
    }
    for s in skipped_scopes {
        if result.skipped_scopes.len() < 32 {
            result.skipped_scopes.push(s);
        }
    }
    result
}

pub fn enumerate_hunt_processes(
    max_procs: usize,
) -> Result<(Vec<HuntProcessEntry>, bool), &'static str> {
    let rows = collect_toolhelp_entries()?;
    let truncated = rows.len() > max_procs;
    let mut out = Vec::with_capacity(rows.len().min(max_procs));
    for (pid, ppid, exe_name) in rows.into_iter().take(max_procs) {
        let (image_path, cmd_line) = query_image_and_cmdline_safe(pid, &exe_name);
        out.push(HuntProcessEntry {
            pid,
            ppid,
            exe_name,
            image_path,
            cmd_line,
        });
    }
    Ok((out, truncated))
}

#[allow(unsafe_code)]
fn open_reg_key(root: HKEY, subkey: &str) -> Option<OwnedRegKey> {
    let sub_w = to_wide(subkey);
    let mut h: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut h) };
    if rc == ERROR_SUCCESS && !h.is_null() {
        Some(OwnedRegKey(h))
    } else {
        None
    }
}

fn decode_reg_wide_string(val_type: u32, raw: &[u8]) -> Option<String> {
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ && val_type != REG_MULTI_SZ {
        return None;
    }
    let mut u16s = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.as_chunks::<2>().0 {
        u16s.push(u16::from_le_bytes(*chunk));
    }
    if val_type == REG_MULTI_SZ {
        let parts: Vec<String> = u16s
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        return Some(parts.join("; "));
    }
    let nul_pos = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    Some(String::from_utf16_lossy(&u16s[..nul_pos]))
}

#[allow(unsafe_code)]
fn query_reg_string(h: HKEY, value_name: &str) -> Option<String> {
    let vn = to_wide(value_name);
    let mut val_type: u32 = 0;
    let mut data_buf = vec![0u8; 2048];
    let mut data_len = data_buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            h,
            vn.as_ptr(),
            null(),
            &mut val_type,
            data_buf.as_mut_ptr(),
            &mut data_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    decode_reg_wide_string(val_type, &data_buf[..(data_len as usize).min(data_buf.len())])
}

#[allow(unsafe_code)]
fn enum_subkeys_checked(h: HKEY, max_keys: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut idx: u32 = 0;
    let mut truncated = false;
    loop {
        let mut name_buf = vec![0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        idx += 1;
        if rc != ERROR_SUCCESS {
            break;
        }
        if out.len() >= max_keys {
            truncated = true;
            break;
        }
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
    }
    (out, truncated)
}

fn enum_subkeys(h: HKEY, max_keys: usize) -> Vec<String> {
    enum_subkeys_checked(h, max_keys).0
}

#[allow(unsafe_code)]
fn enum_reg_values_into(
    h: HKEY,
    key_label: &str,
    subtype: &'static str,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
) {
    let mut idx: u32 = 0;
    while idx < 256 {
        let mut name_buf = vec![0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut val_type: u32 = 0;
        let mut data_buf = vec![0u8; 2048];
        let mut data_len = data_buf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                h,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        idx += 1;
        if rc != ERROR_SUCCESS {
            break;
        }
        let Some(val) = decode_reg_wide_string(
            val_type,
            &data_buf[..(data_len as usize).min(data_buf.len())],
        ) else {
            continue;
        };
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if name.is_empty() && val.is_empty() {
            continue;
        }
        *scanned += 1;
        if out.len() >= max_items {
            *truncated = true;
            break;
        }
        let loc = if name.is_empty() {
            key_label.to_string()
        } else {
            format!(r"{key_label}\{name}")
        };
        out.push(HuntPersistenceEntry {
            subtype,
            location: loc,
            detail: val,
        });
    }
}

fn collect_registry_autoruns_and_hijacks(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
) {
    for (sub, subtype) in [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "autorun"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "autorun"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "autorun"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "autorun"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "autorun"),
        (r"SOFTWARE\Microsoft\NetSh", "autorun"),
    ] {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        if let Some(k) = open_reg_key(HKEY_LOCAL_MACHINE, sub) {
            enum_reg_values_into(k.0, &format!(r"HKLM\{sub}"), subtype, max_items, out, scanned, truncated);
        }
    }

    if let Some(k) = open_reg_key(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon") {
        for vname in ["Shell", "Userinit", "AppSetup", "Notify"] {
            if let Some(val) = query_reg_string(k.0, vname) {
                *scanned += 1;
                if out.len() < max_items {
                    out.push(HuntPersistenceEntry {
                        subtype: "winlogon",
                        location: format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\{vname}"),
                        detail: val,
                    });
                } else {
                    *truncated = true;
                }
            }
        }
    }

    if let Some(k) = open_reg_key(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows") {
        if let Some(val) = query_reg_string(k.0, "AppInit_DLLs") {
            if !val.trim().is_empty() {
                *scanned += 1;
                if out.len() < max_items {
                    out.push(HuntPersistenceEntry {
                        subtype: "autorun",
                        location: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs".to_string(),
                        detail: val,
                    });
                } else {
                    *truncated = true;
                }
            }
        }
    }

    if let Some(k) = open_reg_key(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa") {
        for vname in ["Security Packages", "Notification Packages", "Authentication Packages"] {
            if let Some(val) = query_reg_string(k.0, vname) {
                *scanned += 1;
                if out.len() < max_items {
                    out.push(HuntPersistenceEntry {
                        subtype: "lsa_package",
                        location: format!(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\{vname}"),
                        detail: val,
                    });
                } else {
                    *truncated = true;
                }
            }
        }
    }

    for (base_sub, val_name) in [
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger"),
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "MonitorProcess"),
    ] {
        if let Some(root) = open_reg_key(HKEY_LOCAL_MACHINE, base_sub) {
            for sub in enum_subkeys(root.0, 256) {
                if Instant::now() >= deadline {
                    *deadline_hit = true;
                    *truncated = true;
                    return;
                }
                if let Some(sk) = open_reg_key(root.0, &sub) {
                    if let Some(val) = query_reg_string(sk.0, val_name) {
                        if !val.trim().is_empty() {
                            *scanned += 1;
                            if out.len() < max_items {
                                out.push(HuntPersistenceEntry {
                                    subtype: "ifeo",
                                    location: format!(r"HKLM\{base_sub}\{sub}\{val_name}"),
                                    detail: val,
                                });
                            } else {
                                *truncated = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Per-user HKU Run/RunOnce/Policies + COM InprocServer32/LocalServer32/TreatAs hijacks.
    for sid in enum_subkeys(HKEY_USERS, 64) {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        if sid.eq_ignore_ascii_case(".DEFAULT") || sid.len() < 8 {
            continue;
        }
        if sid.ends_with("_Classes") {
            let clsid_sub = format!(r"{sid}\CLSID");
            collect_com_clsid_hijacks(
                HKEY_USERS,
                &clsid_sub,
                &format!(r"HKU\{clsid_sub}"),
                deadline,
                max_items,
                out,
                scanned,
                truncated,
                deadline_hit,
            );
            continue;
        }
        for leaf in ["Run", "RunOnce", r"Policies\Explorer\Run"] {
            let sub = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\{leaf}");
            if let Some(k) = open_reg_key(HKEY_USERS, &sub) {
                enum_reg_values_into(k.0, &format!(r"HKU\{sub}"), "autorun", max_items, out, scanned, truncated);
            }
        }
        let clsid_sub = format!(r"{sid}\Software\Classes\CLSID");
        collect_com_clsid_hijacks(
            HKEY_USERS,
            &clsid_sub,
            &format!(r"HKU\{clsid_sub}"),
            deadline,
            max_items,
            out,
            scanned,
            truncated,
            deadline_hit,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_com_clsid_hijacks(
    hive: HKEY,
    subkey: &str,
    label_prefix: &str,
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
) {
    let Some(root) = open_reg_key(hive, subkey) else {
        return;
    };
    let clsids = enum_subkeys(root.0, 256);
    for clsid in clsids {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        for handler in ["InprocServer32", "LocalServer32", "TreatAs"] {
            let sub = format!(r"{clsid}\{handler}");
            if let Some(hk) = open_reg_key(root.0, &sub) {
                if let Some(val) = query_reg_string(hk.0, "") {
                    if !val.trim().is_empty() {
                        *scanned += 1;
                        if out.len() < max_items {
                            out.push(HuntPersistenceEntry {
                                subtype: "com_hijack",
                                location: format!(r"{label_prefix}\{clsid}\{handler}"),
                                detail: val,
                            });
                        } else {
                            *truncated = true;
                        }
                    }
                }
            }
        }
    }
}

fn collect_startup_folders(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let sys_drive = windows_system_drive();
    let mut dirs = vec![PathBuf::from(format!(
        r"{sys_drive}ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    ))];
    let users_root = PathBuf::from(format!(r"{sys_drive}Users"));
    if let Ok(users) = fs::read_dir(&users_root) {
        let all_users: Vec<PathBuf> = users.flatten().map(|e| e.path()).collect();
        if all_users.len() > 16 {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("user_dir_cap:{}", users_root.display()));
            }
        }
        for p in all_users.into_iter().take(16) {
            if is_safe_win_dir(&p) {
                dirs.push(p.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
            }
        }
    }
    for dir in dirs {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        if !is_safe_win_dir(&dir) {
            continue;
        }
        match fs::read_dir(&dir) {
            Ok(entries) => {
                let all_files: Vec<_> = entries.flatten().collect();
                if all_files.len() > 64 {
                    *truncated = true;
                    if skipped_scopes.len() < 32 {
                        skipped_scopes.push(format!("persist_dir_cap:{}", dir.display()));
                    }
                }
                for e in all_files.into_iter().take(64) {
                    let p = e.path();
                    let Ok(meta) = fs::symlink_metadata(&p) else {
                        *truncated = true;
                        continue;
                    };
                    if is_reparse_metadata(&meta) {
                        *truncated = true;
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
                        }
                        continue;
                    }
                    if !meta.is_file() {
                        continue;
                    }
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    *scanned += 1;
                    if out.len() < max_items {
                        out.push(HuntPersistenceEntry {
                            subtype: "startup_folder",
                            location: p.to_string_lossy().into_owned(),
                            detail: name,
                        });
                    } else {
                        *truncated = true;
                    }
                }
            }
            Err(_) => {
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("persist_unreadable:{}", dir.display()));
                }
            }
        }
    }
}

fn push_win_persist_entry(
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    max_items: usize,
    entry: HuntPersistenceEntry,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> bool {
    if out.len() >= max_items {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persistence_cap:{}", entry.location));
        }
        return false;
    }
    let add = entry.location.len().saturating_add(entry.detail.len());
    if total_bytes.saturating_add(add) > MAX_PERSIST_TOTAL_BYTES {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_byte_cap:{}", entry.location));
        }
        return false;
    }
    *total_bytes = total_bytes.saturating_add(add);
    out.push(entry);
    true
}

fn collect_iis_config_persistence(
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let iis_cfg = format!(r"{}\System32\inetsrv\config\applicationHost.config", windows_system_root());
    let (file, final_path) = match open_verified_disk_file(&iis_cfg) {
        Ok(pair) => pair,
        Err("path_missing") => return,
        Err(_) => {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_unreadable:{iis_cfg}"));
            }
            return;
        }
    };
    if !final_path.eq_ignore_ascii_case(&iis_cfg) {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("reparse_skipped:{iis_cfg}"));
        }
        return;
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_IIS_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_unreadable:{iis_cfg}"));
        }
        return;
    }
    if (buf.len() as u64) > MAX_IIS_CONFIG_BYTES {
        buf.truncate(MAX_IIS_CONFIG_BYTES as usize);
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_file_cap:{iis_cfg}"));
        }
    }
    let xml = decode_xml_bytes(&buf);
    let (entries, mods_trunc) = extract_iis_module_entries_checked(&xml, &iis_cfg);
    if mods_trunc {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_dir_cap:{iis_cfg}"));
        }
    }
    for entry in entries {
        *scanned += 1;
        if !push_win_persist_entry(out, total_bytes, max_items, entry, truncated, skipped_scopes) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_tasks_dir(
    dir: &Path,
    rel: &str,
    depth: usize,
    deadline: Instant,
    max_items: usize,
    task_files: &mut usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    if depth > 4 {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("depth_cap:{}", dir.display()));
        }
        return;
    }
    if *task_files >= MAX_TASK_FILES {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_dir_cap:{}", dir.display()));
        }
        return;
    }
    if Instant::now() >= deadline {
        *deadline_hit = true;
        *truncated = true;
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_unreadable:{}", dir.display()));
            }
            return;
        }
    };
    let mut items: Vec<(PathBuf, String, bool)> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            *truncated = true;
            continue;
        };
        if is_reparse_metadata(&meta) {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
            }
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        items.push((p, name, meta.is_dir()));
    }
    // Scan custom/non-Microsoft task folders first so built-in OS tasks never starve them.
    items.sort_by_key(|(_, name, is_dir)| {
        let is_ms = depth == 0 && name.eq_ignore_ascii_case("Microsoft");
        (u8::from(is_ms), u8::from(*is_dir), name.to_ascii_lowercase())
    });

    for (p, name, is_dir) in items {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        if *task_files >= MAX_TASK_FILES {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_dir_cap:{}", dir.display()));
            }
            return;
        }
        let child_rel = if rel.is_empty() {
            format!(r"\{name}")
        } else {
            format!(r"{rel}\{name}")
        };
        if is_dir {
            walk_tasks_dir(
                &p,
                &child_rel,
                depth + 1,
                deadline,
                max_items,
                task_files,
                out,
                total_bytes,
                scanned,
                truncated,
                deadline_hit,
                skipped_scopes,
            );
        } else {
            *task_files += 1;
            let f = match open_hunt_file(&p) {
                Ok(fh) => fh,
                Err(_) => {
                    *truncated = true;
                    if skipped_scopes.len() < 32 {
                        skipped_scopes.push(format!("persist_unreadable:{}", p.display()));
                    }
                    continue;
                }
            };
            let mut bytes = Vec::new();
            if f.take(MAX_TASK_XML_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
                .is_err()
            {
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("persist_unreadable:{}", p.display()));
                }
                continue;
            }
            if (bytes.len() as u64) > MAX_TASK_XML_BYTES {
                bytes.truncate(MAX_TASK_XML_BYTES as usize);
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("persist_file_cap:{}", p.display()));
                }
            }
            let xml = decode_xml_bytes(&bytes);
            if let Some((cmd, args)) = extract_task_xml_action(&xml) {
                *scanned += 1;
                let detail = if args.is_empty() {
                    cmd
                } else {
                    format!("{cmd} {args}")
                };
                push_win_persist_entry(
                    out,
                    total_bytes,
                    max_items,
                    HuntPersistenceEntry {
                        subtype: "scheduled_task",
                        location: child_rel,
                        detail,
                    },
                    truncated,
                    skipped_scopes,
                );
            }
        }
    }
}

fn collect_services_persistence(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let Some(root) = open_reg_key(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(r"persist_unreadable:HKLM\SYSTEM\CurrentControlSet\Services".to_string());
        }
        return;
    };
    let (names, svc_cap) = enum_subkeys_checked(root.0, 1024);
    if svc_cap {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(r"persist_dir_cap:HKLM\SYSTEM\CurrentControlSet\Services".to_string());
        }
    }
    for name in names {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        let Some(sk) = open_reg_key(root.0, &name) else {
            continue;
        };
        let img = query_reg_string(sk.0, "ImagePath").unwrap_or_default();
        let svc_dll = open_reg_key(sk.0, "Parameters")
            .and_then(|pk| query_reg_string(pk.0, "ServiceDll"))
            .unwrap_or_default();
        if img.is_empty() && svc_dll.is_empty() {
            continue;
        }
        *scanned += 1;
        if out.len() >= max_items {
            *truncated = true;
            break;
        }
        let detail = if svc_dll.is_empty() {
            img
        } else {
            format!("{img} ServiceDll={svc_dll}")
        };
        out.push(HuntPersistenceEntry {
            subtype: "service",
            location: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}"),
            detail,
        });
    }
}

pub fn collect_hunt_persistence(deadline: Instant, max_items: usize) -> HuntPersistenceResult {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut deadline_hit = false;
    let mut skipped_scopes = Vec::new();
    let mut truncation_reasons = Vec::new();

    collect_registry_autoruns_and_hijacks(
        deadline,
        max_items,
        &mut out,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
    );
    collect_startup_folders(
        deadline,
        max_items,
        &mut out,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
        &mut skipped_scopes,
    );
    collect_iis_config_persistence(
        max_items,
        &mut out,
        &mut total_bytes,
        &mut scanned,
        &mut truncated,
        &mut skipped_scopes,
    );
    let mut task_files = 0usize;
    let tasks_root = PathBuf::from(format!(r"{}\System32\Tasks", windows_system_root()));
    walk_tasks_dir(
        &tasks_root,
        "",
        0,
        deadline,
        max_items,
        &mut task_files,
        &mut out,
        &mut total_bytes,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
        &mut skipped_scopes,
    );
    collect_services_persistence(
        deadline,
        max_items,
        &mut out,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
        &mut skipped_scopes,
    );

    if truncated && !skipped_scopes.is_empty() {
        for s in &skipped_scopes {
            if let Some((r, _)) = s.split_once(':') {
                let code = match r {
                    "reparse_skipped" => "reparse_skipped",
                    "user_dir_cap" => "user_dir_cap",
                    "persist_dir_cap" => "persist_dir_cap",
                    "persist_file_cap" => "persist_file_cap",
                    "persist_byte_cap" => "persist_byte_cap",
                    "persist_unreadable" => "persist_unreadable",
                    "registry_subkey_cap" => "registry_subkey_cap",
                    "registry_value_cap" => "registry_value_cap",
                    "registry_value_size_cap" => "registry_value_size_cap",
                    "registry_unreadable" => "registry_unreadable",
                    "depth_cap" => "depth_cap",
                    _ => "persistence_cap",
                };
                if !truncation_reasons.contains(&code) {
                    truncation_reasons.push(code);
                }
            }
        }
    }

    HuntPersistenceResult {
        entries: out,
        scanned,
        truncated,
        deadline_hit,
        skipped_scopes,
        truncation_reasons,
    }
}
