use crate::file_walk::open_verified_disk_file;
use crate::hunt_os::{
    decode_xml_bytes, extract_iis_module_entries, extract_task_xml_action,
    is_excluded_windows_top_dir, mtime_secs, order_hunt_roots, HuntDiscoveryResult,
    HuntPersistenceEntry, HuntProcessEntry,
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

/// Generic bounded Windows root discovery across all fixed drives:
/// - Priority 0: caller-supplied validated `extra_roots` (fixed drive, non-reparse)
/// - Priority 1: `<drive>:\Users\Public`, `<drive>:\Windows\Temp`, `<drive>:\inetpub\wwwroot`
/// - Priority 2: per-user `Downloads`, `Desktop`, `AppData\Local\Temp` (newest profiles first)
/// - Priority 3: non-OS top-level directories on each fixed drive (newest-`mtime` first)
pub fn discover_hunt_roots(extra_roots: &[String], max_roots: usize) -> HuntDiscoveryResult {
    let drives = list_fixed_drives();

    let extra: Vec<PathBuf> = extra_roots
        .iter()
        .filter_map(|raw| {
            let b = raw.as_bytes();
            if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
                return None;
            }
            let drive = &raw[..3];
            let p = PathBuf::from(raw);
            if is_fixed_drive(drive) && is_safe_win_dir(&p) {
                Some(p)
            } else {
                None
            }
        })
        .collect();

    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();
    let mut tier3: Vec<(PathBuf, i64)> = Vec::new();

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
            if let Ok(entries) = fs::read_dir(&users_dir) {
                let mut profiles: Vec<(PathBuf, i64)> = entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                        if matches!(
                            name.as_str(),
                            "public" | "default" | "default user" | "all users" | "defaultapppool"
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
                for (prof, _) in profiles.into_iter().take(8) {
                    for leaf in ["Downloads", "Desktop", r"AppData\Local\Temp"] {
                        let sub = prof.join(leaf);
                        if is_safe_win_dir(&sub) {
                            tier2.push(sub);
                        }
                    }
                }
            }
        }

        if let Ok(entries) = fs::read_dir(drive_path) {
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
    }

    order_hunt_roots(extra, tier1, tier2, tier3, max_roots, true)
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
fn enum_subkeys(h: HKEY, max_keys: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx: u32 = 0;
    while out.len() < max_keys {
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
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
    }
    out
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
) {
    let mut dirs = vec![PathBuf::from(
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    )];
    if let Ok(users) = fs::read_dir(r"C:\Users") {
        for e in users.flatten().take(16) {
            let p = e.path();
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
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten().take(64) {
                let p = e.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if !meta.is_file() || is_reparse_metadata(&meta) {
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
    }
}

fn collect_iis_config_persistence(
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    scanned: &mut usize,
    truncated: &mut bool,
) {
    const IIS_CFG: &str = r"C:\Windows\System32\inetsrv\config\applicationHost.config";
    let Ok((file, final_path)) = open_verified_disk_file(IIS_CFG) else {
        return;
    };
    if !final_path.eq_ignore_ascii_case(IIS_CFG) {
        return;
    }
    let mut buf = Vec::new();
    if file.take(MAX_IIS_CONFIG_BYTES).read_to_end(&mut buf).is_err() {
        return;
    }
    let xml = decode_xml_bytes(&buf);
    for entry in extract_iis_module_entries(&xml, IIS_CFG) {
        *scanned += 1;
        if out.len() < max_items {
            out.push(entry);
        } else {
            *truncated = true;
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
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
) {
    if depth > 4 || *task_files >= MAX_TASK_FILES {
        if *task_files >= MAX_TASK_FILES {
            *truncated = true;
        }
        return;
    }
    if Instant::now() >= deadline {
        *deadline_hit = true;
        *truncated = true;
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<(PathBuf, String, bool)> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_reparse_metadata(&meta) {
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
                scanned,
                truncated,
                deadline_hit,
            );
        } else {
            *task_files += 1;
            let Ok(f) = open_hunt_file(&p) else {
                continue;
            };
            let mut bytes = Vec::new();
            if f.take(MAX_TASK_XML_BYTES).read_to_end(&mut bytes).is_err() {
                continue;
            }
            let xml = decode_xml_bytes(&bytes);
            if let Some((cmd, args)) = extract_task_xml_action(&xml) {
                *scanned += 1;
                if out.len() < max_items {
                    let detail = if args.is_empty() {
                        cmd
                    } else {
                        format!("{cmd} {args}")
                    };
                    out.push(HuntPersistenceEntry {
                        subtype: "scheduled_task",
                        location: child_rel,
                        detail,
                    });
                } else {
                    *truncated = true;
                }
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
) {
    let Some(root) = open_reg_key(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else {
        return;
    };
    for name in enum_subkeys(root.0, 1024) {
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

pub fn collect_hunt_persistence(
    deadline: Instant,
    max_items: usize,
) -> (Vec<HuntPersistenceEntry>, usize, bool, bool) {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    let mut truncated = false;
    let mut deadline_hit = false;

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
    );
    collect_iis_config_persistence(max_items, &mut out, &mut scanned, &mut truncated);
    let mut task_files = 0usize;
    walk_tasks_dir(
        Path::new(r"C:\Windows\System32\Tasks"),
        "",
        0,
        deadline,
        max_items,
        &mut task_files,
        &mut out,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
    );
    collect_services_persistence(
        deadline,
        max_items,
        &mut out,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
    );

    (out, scanned, truncated, deadline_hit)
}
