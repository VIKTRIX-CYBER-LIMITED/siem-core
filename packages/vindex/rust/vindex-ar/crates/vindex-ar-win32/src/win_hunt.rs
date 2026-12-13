use crate::file_walk::open_verified_disk_file;
use crate::hunt_os::{
    decode_xml_bytes, extract_iis_module_entries_checked, extract_task_xml_action,
    is_excluded_windows_top_dir, mtime_secs, order_hunt_roots, HuntDiscoveryResult,
    HuntPersistenceEntry, HuntPersistenceResult, HuntProcessEntry, HuntProcessEnumResult,
    MAX_PERSIST_TOTAL_BYTES,
};
use crate::process::{collect_toolhelp_entries, query_image_and_cmdline_safe};
use crate::reg_bounds::push_reg_skip;
use crate::util::to_wide;
use crate::win_reg::{
    enum_string_values_tracked, enum_subkeys_tracked, open_reg_key_tracked,
    query_reg_string_tracked,
};
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDrives, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS};

const DRIVE_FIXED: u32 = 3;
const MAX_IIS_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TASK_XML_BYTES: u64 = 65_536;
const MAX_TASK_FILES: usize = 512;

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
                    let mut profiles: Vec<(PathBuf, i64)> = Vec::new();
                    for entry_res in entries {
                        let Ok(e) = entry_res else {
                            mark_reason("root_unreadable");
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("root_unreadable:{}", users_dir.display()));
                            }
                            continue;
                        };
                        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                        if matches!(
                            name.as_str(),
                            "public"
                                | "default"
                                | "default user"
                                | "all users"
                                | "defaultapppool"
                        ) {
                            continue;
                        }
                        let p = e.path();
                        match fs::symlink_metadata(&p) {
                            Ok(meta) if is_reparse_metadata(&meta) => {
                                mark_reason("reparse_skipped");
                                if skipped_scopes.len() < 32 {
                                    skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
                                }
                            }
                            Ok(meta) if meta.is_dir() => profiles.push((p, mtime_secs(&meta))),
                            Ok(_) => {}
                            Err(_) => {
                                mark_reason("root_unreadable");
                                if skipped_scopes.len() < 32 {
                                    skipped_scopes.push(format!("root_unreadable:{}", p.display()));
                                }
                            }
                        }
                    }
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
                for entry_res in entries {
                    let Ok(e) = entry_res else {
                        mark_reason("root_unreadable");
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("root_unreadable:{}", drive_path.display()));
                        }
                        continue;
                    };
                    let name = e.file_name().to_string_lossy().into_owned();
                    if is_excluded_windows_top_dir(&name) {
                        continue;
                    }
                    let p = e.path();
                    match fs::symlink_metadata(&p) {
                        Ok(meta) if is_reparse_metadata(&meta) => {
                            mark_reason("reparse_skipped");
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
                            }
                        }
                        Ok(meta) if meta.is_dir() => tier3.push((p, mtime_secs(&meta))),
                        Ok(_) => {}
                        Err(_) => {
                            mark_reason("root_unreadable");
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("root_unreadable:{}", p.display()));
                            }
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
) -> Result<HuntProcessEnumResult, &'static str> {
    let (rows, toolhelp_trunc) = collect_toolhelp_entries()?;
    let mut res = HuntProcessEnumResult {
        entries: Vec::with_capacity(rows.len().min(max_procs)),
        ..Default::default()
    };
    if toolhelp_trunc || rows.len() > max_procs {
        res.truncated = true;
        res.truncation_reasons.push("process_cap");
        push_reg_skip(&mut res.skipped_scopes, "process_cap", "toolhelp");
    }
    for (pid, ppid, exe_name) in rows.into_iter().take(max_procs) {
        let detail = query_image_and_cmdline_safe(pid, &exe_name);
        if detail.cmdline_capped {
            res.truncated = true;
            if !res.truncation_reasons.contains(&"process_cmdline_cap") {
                res.truncation_reasons.push("process_cmdline_cap");
            }
            push_reg_skip(&mut res.skipped_scopes, "process_cmdline_cap", &format!("pid={pid}"));
        }
        if detail.unreadable {
            res.truncated = true;
            if !res.truncation_reasons.contains(&"process_unreadable") {
                res.truncation_reasons.push("process_unreadable");
            }
            push_reg_skip(&mut res.skipped_scopes, "process_unreadable", &format!("pid={pid}"));
        }
        res.entries.push(HuntProcessEntry {
            pid,
            ppid,
            exe_name,
            image_path: detail.image_path,
            cmd_line: detail.cmd_line,
        });
    }
    Ok(res)
}

#[allow(clippy::too_many_arguments)]
fn enum_reg_values_into(
    h: HKEY,
    key_label: &str,
    subtype: &'static str,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let vals = enum_string_values_tracked(h, key_label, 256, false, truncated, skipped_scopes);
    for (name, val) in vals {
        *scanned += 1;
        let loc = if name.is_empty() {
            key_label.to_string()
        } else {
            format!(r"{key_label}\{name}")
        };
        if !push_win_persist_entry(
            out,
            total_bytes,
            max_items,
            HuntPersistenceEntry {
                subtype,
                location: loc,
                detail: val,
            },
            truncated,
            skipped_scopes,
        ) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_registry_autoruns_and_hijacks(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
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
        let label = format!(r"HKLM\{sub}");
        if let Some(k) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, sub, &label, truncated, skipped_scopes) {
            enum_reg_values_into(
                k.0, &label, subtype, max_items, out, total_bytes, scanned, truncated, skipped_scopes,
            );
        }
    }

    let winlogon_label = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if let Some(k) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        winlogon_label,
        truncated,
        skipped_scopes,
    ) {
        for vname in ["Shell", "Userinit", "AppSetup", "Notify"] {
            if let Some(val) = query_reg_string_tracked(k.0, winlogon_label, vname, truncated, skipped_scopes) {
                *scanned += 1;
                push_win_persist_entry(
                    out,
                    total_bytes,
                    max_items,
                    HuntPersistenceEntry {
                        subtype: "winlogon",
                        location: format!(r"{winlogon_label}\{vname}"),
                        detail: val,
                    },
                    truncated,
                    skipped_scopes,
                );
            }
        }
    }

    let win_label = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    if let Some(k) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        win_label,
        truncated,
        skipped_scopes,
    ) {
        if let Some(val) = query_reg_string_tracked(k.0, win_label, "AppInit_DLLs", truncated, skipped_scopes) {
            if !val.trim().is_empty() {
                *scanned += 1;
                push_win_persist_entry(
                    out,
                    total_bytes,
                    max_items,
                    HuntPersistenceEntry {
                        subtype: "autorun",
                        location: format!(r"{win_label}\AppInit_DLLs"),
                        detail: val,
                    },
                    truncated,
                    skipped_scopes,
                );
            }
        }
    }

    let lsa_label = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
    if let Some(k) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        lsa_label,
        truncated,
        skipped_scopes,
    ) {
        for vname in ["Security Packages", "Notification Packages", "Authentication Packages"] {
            if let Some(val) = query_reg_string_tracked(k.0, lsa_label, vname, truncated, skipped_scopes) {
                *scanned += 1;
                push_win_persist_entry(
                    out,
                    total_bytes,
                    max_items,
                    HuntPersistenceEntry {
                        subtype: "lsa_package",
                        location: format!(r"{lsa_label}\{vname}"),
                        detail: val,
                    },
                    truncated,
                    skipped_scopes,
                );
            }
        }
    }

    for (base_sub, val_name) in [
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger"),
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", "MonitorProcess"),
    ] {
        let root_label = format!(r"HKLM\{base_sub}");
        if let Some(root) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, base_sub, &root_label, truncated, skipped_scopes) {
            for sub in enum_subkeys_tracked(root.0, &root_label, 256, truncated, skipped_scopes) {
                if Instant::now() >= deadline {
                    *deadline_hit = true;
                    *truncated = true;
                    return;
                }
                let sub_label = format!(r"{root_label}\{sub}");
                if let Some(sk) = open_reg_key_tracked(root.0, &sub, &sub_label, truncated, skipped_scopes) {
                    if let Some(val) = query_reg_string_tracked(sk.0, &sub_label, val_name, truncated, skipped_scopes) {
                        if !val.trim().is_empty() {
                            *scanned += 1;
                            push_win_persist_entry(
                                out,
                                total_bytes,
                                max_items,
                                HuntPersistenceEntry {
                                    subtype: "ifeo",
                                    location: format!(r"{sub_label}\{val_name}"),
                                    detail: val,
                                },
                                truncated,
                                skipped_scopes,
                            );
                        }
                    }
                }
            }
        }
    }

    // Per-user HKU Run/RunOnce/Policies + COM InprocServer32/LocalServer32/TreatAs hijacks.
    for sid in enum_subkeys_tracked(HKEY_USERS, "HKU", 64, truncated, skipped_scopes) {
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
                total_bytes,
                scanned,
                truncated,
                deadline_hit,
                skipped_scopes,
            );
            continue;
        }
        for leaf in ["Run", "RunOnce", r"Policies\Explorer\Run"] {
            let sub = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\{leaf}");
            let label = format!(r"HKU\{sub}");
            if let Some(k) = open_reg_key_tracked(HKEY_USERS, &sub, &label, truncated, skipped_scopes) {
                enum_reg_values_into(
                    k.0, &label, "autorun", max_items, out, total_bytes, scanned, truncated, skipped_scopes,
                );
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
            total_bytes,
            scanned,
            truncated,
            deadline_hit,
            skipped_scopes,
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
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let Some(root) = open_reg_key_tracked(hive, subkey, label_prefix, truncated, skipped_scopes) else {
        return;
    };
    let clsids = enum_subkeys_tracked(root.0, label_prefix, 256, truncated, skipped_scopes);
    for clsid in clsids {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        for handler in ["InprocServer32", "LocalServer32", "TreatAs"] {
            let sub = format!(r"{clsid}\{handler}");
            let h_label = format!(r"{label_prefix}\{clsid}\{handler}");
            if let Some(hk) = open_reg_key_tracked(root.0, &sub, &h_label, truncated, skipped_scopes) {
                if let Some(val) = query_reg_string_tracked(hk.0, &h_label, "", truncated, skipped_scopes) {
                    if !val.trim().is_empty() {
                        *scanned += 1;
                        push_win_persist_entry(
                            out,
                            total_bytes,
                            max_items,
                            HuntPersistenceEntry {
                                subtype: "com_hijack",
                                location: h_label,
                                detail: val,
                            },
                            truncated,
                            skipped_scopes,
                        );
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_startup_folders(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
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
    match fs::read_dir(&users_root) {
        Ok(users) => {
            let mut all_users = Vec::new();
            for entry_res in users {
                match entry_res {
                    Ok(e) => all_users.push(e.path()),
                    Err(_) => {
                        *truncated = true;
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("persist_unreadable:{}", users_root.display()));
                        }
                    }
                }
            }
            if all_users.len() > 16 {
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("user_dir_cap:{}", users_root.display()));
                }
            }
            for p in all_users.into_iter().take(16) {
                match fs::symlink_metadata(&p) {
                    Ok(meta) if is_reparse_metadata(&meta) => {
                        *truncated = true;
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
                        }
                    }
                    Ok(meta) if meta.is_dir() => {
                        dirs.push(p.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        *truncated = true;
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("persist_unreadable:{}", p.display()));
                        }
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_unreadable:{}", users_root.display()));
            }
        }
    }
    for dir in dirs {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        match fs::symlink_metadata(&dir) {
            Ok(meta) if is_reparse_metadata(&meta) => {
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("reparse_skipped:{}", dir.display()));
                }
                continue;
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                *truncated = true;
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("persist_unreadable:{}", dir.display()));
                }
                continue;
            }
        }
        match fs::read_dir(&dir) {
            Ok(entries) => {
                let mut all_files = Vec::new();
                for entry_res in entries {
                    match entry_res {
                        Ok(e) => all_files.push(e),
                        Err(_) => {
                            *truncated = true;
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("persist_unreadable:{}", dir.display()));
                            }
                        }
                    }
                }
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
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("persist_unreadable:{}", p.display()));
                        }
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
                    push_win_persist_entry(
                        out,
                        total_bytes,
                        max_items,
                        HuntPersistenceEntry {
                            subtype: "startup_folder",
                            location: p.to_string_lossy().into_owned(),
                            detail: name,
                        },
                        truncated,
                        skipped_scopes,
                    );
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
    for entry_res in entries {
        let Ok(e) = entry_res else {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_unreadable:{}", dir.display()));
            }
            continue;
        };
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("persist_unreadable:{}", p.display()));
            }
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

#[allow(clippy::too_many_arguments)]
fn collect_services_persistence(
    deadline: Instant,
    max_items: usize,
    out: &mut Vec<HuntPersistenceEntry>,
    total_bytes: &mut usize,
    scanned: &mut usize,
    truncated: &mut bool,
    deadline_hit: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let root_label = r"HKLM\SYSTEM\CurrentControlSet\Services";
    let Some(root) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services",
        root_label,
        truncated,
        skipped_scopes,
    ) else {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("persist_unreadable:{root_label}"));
        }
        return;
    };
    let names = enum_subkeys_tracked(root.0, root_label, 1024, truncated, skipped_scopes);
    for name in names {
        if Instant::now() >= deadline {
            *deadline_hit = true;
            *truncated = true;
            return;
        }
        let svc_label = format!(r"{root_label}\{name}");
        let Some(sk) = open_reg_key_tracked(root.0, &name, &svc_label, truncated, skipped_scopes) else {
            continue;
        };
        let img = query_reg_string_tracked(sk.0, &svc_label, "ImagePath", truncated, skipped_scopes)
            .unwrap_or_default();
        let params_label = format!(r"{svc_label}\Parameters");
        let svc_dll = open_reg_key_tracked(sk.0, "Parameters", &params_label, truncated, skipped_scopes)
            .and_then(|pk| query_reg_string_tracked(pk.0, &params_label, "ServiceDll", truncated, skipped_scopes))
            .unwrap_or_default();
        if img.is_empty() && svc_dll.is_empty() {
            continue;
        }
        *scanned += 1;
        let detail = if svc_dll.is_empty() {
            img
        } else {
            format!("{img} ServiceDll={svc_dll}")
        };
        if !push_win_persist_entry(
            out,
            total_bytes,
            max_items,
            HuntPersistenceEntry {
                subtype: "service",
                location: svc_label,
                detail,
            },
            truncated,
            skipped_scopes,
        ) {
            break;
        }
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
        &mut total_bytes,
        &mut scanned,
        &mut truncated,
        &mut deadline_hit,
        &mut skipped_scopes,
    );
    collect_startup_folders(
        deadline,
        max_items,
        &mut out,
        &mut total_bytes,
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
        &mut total_bytes,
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
