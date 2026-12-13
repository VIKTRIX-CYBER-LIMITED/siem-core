//! Isolated Win32 read-only collectors for `inventory_persistence` (tasks, services,
//! autoruns, WMI, Defender) and `inspect_iis_and_httpsys` (IIS config/sites/bin +
//! HTTP.sys UrlAclInfo, SslBindingInfo, and live PID-4 / w3wp listeners).

use crate::file_walk::open_verified_disk_file;
use crate::hunt_os::decode_xml_bytes;
use crate::network::list_sockets_for_pids;
use crate::posture_types::{
    expand_known_win_env, is_unc_path, AutorunEntry, DefenderStateSnapshot,
    HttpSysSslBindingEntry, HttpSysUrlAclEntry, IisHttpSysSnapshot, IisModuleEntry,
    PersistenceInventorySnapshot, PersistenceScopeKind, ScheduledTaskEntry, ServiceEntry,
    IIS_KIND_BIN_DLL,
};
use crate::process::collect_toolhelp_entries;
use crate::util::to_wide;
use crate::win_hunt::{is_reparse_metadata, windows_system_drive, windows_system_root};
use crate::win_wmi::collect_wmi_subscriptions;
use crate::xml_allowlist::{
    parse_iis_application_host_xml, parse_iis_site_web_config_xml, parse_scheduled_task_xml,
};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_SZ,
};

const MAX_TASKS: usize = 256;
const MAX_TASK_XML_BYTES: u64 = 65_536;
const MAX_SERVICES: usize = 1024;
const MAX_AUTORUNS: usize = 256;
const MAX_WMI_ENTRIES: usize = 64;
const MAX_EXCLUSIONS_PER_KIND: usize = 64;
const MAX_APP_HOST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_WEB_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_SITE_BIN_DLLS: usize = 64;
const MAX_URL_ACLS: usize = 128;
const MAX_SSL_BINDINGS: usize = 64;
const MAX_LISTENERS: usize = 64;

struct OwnedKey(HKEY);

impl Drop for OwnedKey {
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
fn open_key_rc(root: HKEY, subkey: &str) -> Result<OwnedKey, u32> {
    let w = to_wide(subkey);
    let mut h: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ, &mut h) };
    if rc == ERROR_SUCCESS && !h.is_null() {
        Ok(OwnedKey(h))
    } else {
        Err(rc)
    }
}

fn decode_wide_str(val_type: u32, raw: &[u8]) -> Option<String> {
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ && val_type != REG_MULTI_SZ {
        return None;
    }
    let u16s: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    if val_type == REG_MULTI_SZ {
        let parts: Vec<String> = u16s
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        return Some(parts.join("; "));
    }
    let nul = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    Some(String::from_utf16_lossy(&u16s[..nul]))
}

#[allow(unsafe_code)]
fn query_string(h: HKEY, name: &str) -> Option<String> {
    let w = to_wide(name);
    let mut vtype: u32 = 0;
    let mut buf = vec![0u8; 2048];
    let mut len = buf.len() as u32;
    let rc =
        unsafe { RegQueryValueExW(h, w.as_ptr(), null(), &mut vtype, buf.as_mut_ptr(), &mut len) };
    if rc != ERROR_SUCCESS {
        return None;
    }
    decode_wide_str(vtype, &buf[..(len as usize).min(buf.len())])
}

#[allow(unsafe_code)]
fn query_dword(h: HKEY, name: &str) -> Option<u32> {
    let w = to_wide(name);
    let mut vtype: u32 = 0;
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            h,
            w.as_ptr(),
            null(),
            &mut vtype,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    if rc == ERROR_SUCCESS && vtype == REG_DWORD && len == 4 {
        Some(val)
    } else {
        None
    }
}

#[allow(unsafe_code)]
fn enum_subkeys_cap(h: HKEY, cap: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut truncated = false;
    loop {
        let mut buf = vec![0u16; 256];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h,
                idx,
                buf.as_mut_ptr(),
                &mut len,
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
        if out.len() >= cap {
            truncated = true;
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    (out, truncated)
}

#[allow(unsafe_code)]
fn enum_string_values(h: HKEY, cap: usize) -> (Vec<(String, String)>, bool) {
    let mut out = Vec::new();
    let mut idx = 0u32;
    let mut truncated = false;
    loop {
        let mut nbuf = vec![0u16; 256];
        let mut nlen = nbuf.len() as u32;
        let mut vtype = 0u32;
        let mut dbuf = vec![0u8; 2048];
        let mut dlen = dbuf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                h,
                idx,
                nbuf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                &mut vtype,
                dbuf.as_mut_ptr(),
                &mut dlen,
            )
        };
        idx += 1;
        if rc != ERROR_SUCCESS {
            break;
        }
        let name = String::from_utf16_lossy(&nbuf[..nlen as usize]);
        let val = decode_wide_str(vtype, &dbuf[..(dlen as usize).min(dbuf.len())])
            .unwrap_or_default();
        if name.is_empty() && val.is_empty() {
            continue;
        }
        if out.len() >= cap {
            truncated = true;
            break;
        }
        out.push((name, val));
    }
    (out, truncated)
}

#[allow(unsafe_code)]
fn sd_bytes_to_sddl(sd: &[u8]) -> String {
    if sd.is_empty() || sd.len() > 8192 {
        return String::new();
    }
    let mut out_ptr: *mut u16 = null_mut();
    let mut out_len: u32 = 0;
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd.as_ptr() as *mut core::ffi::c_void,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut out_ptr,
            &mut out_len,
        )
    };
    if ok == 0 || out_ptr.is_null() {
        return String::new();
    }
    let sddl = unsafe {
        let slice = std::slice::from_raw_parts(out_ptr, (out_len as usize).min(2048));
        let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let s = String::from_utf16_lossy(&slice[..nul]);
        let _ = LocalFree(out_ptr.cast());
        s
    };
    sddl
}

fn format_service_start(val: Option<u32>) -> String {
    match val {
        Some(0) => "boot".into(),
        Some(1) => "system".into(),
        Some(2) => "auto".into(),
        Some(3) => "manual".into(),
        Some(4) => "disabled".into(),
        Some(other) => format!("other({other})"),
        None => String::new(),
    }
}

fn format_service_type(val: Option<u32>) -> String {
    match val {
        Some(1) => "kernel_driver".into(),
        Some(2) => "fs_driver".into(),
        Some(16) => "own_process".into(),
        Some(32) => "share_process".into(),
        Some(v) if (v & 0x30) != 0 => "win32_service".into(),
        Some(other) => format!("type({other})"),
        None => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_tasks_inventory(
    dir: &Path,
    rel: &str,
    depth: usize,
    deadline: Instant,
    file_count: &mut usize,
    out: &mut Vec<ScheduledTaskEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    if depth > 4 || *file_count >= MAX_TASKS || Instant::now() >= deadline {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(format!("tasks_cap:{}", dir.display()));
        }
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("tasks_unreadable:{}", dir.display()));
            }
            return;
        }
    };
    let mut items: Vec<(PathBuf, String, bool)> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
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
    // Non-Microsoft custom task folders first so OS tasks never starve custom persistence.
    items.sort_by_key(|(_, name, is_dir)| {
        let is_ms = depth == 0 && name.eq_ignore_ascii_case("Microsoft");
        (u8::from(is_ms), u8::from(*is_dir), name.to_ascii_lowercase())
    });

    for (p, name, is_dir) in items {
        if Instant::now() >= deadline || *file_count >= MAX_TASKS {
            *truncated = true;
            return;
        }
        let child_rel = if rel.is_empty() {
            format!(r"\{name}")
        } else {
            format!(r"{rel}\{name}")
        };
        if is_dir {
            walk_tasks_inventory(
                &p,
                &child_rel,
                depth + 1,
                deadline,
                file_count,
                out,
                truncated,
                skipped_scopes,
            );
            continue;
        }
        *file_count += 1;
        let Some(p_str) = p.to_str() else {
            continue;
        };
        let Ok((f, final_path)) = open_verified_disk_file(p_str) else {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("task_unreadable:{child_rel}"));
            }
            continue;
        };
        if !final_path.eq_ignore_ascii_case(p_str) {
            *truncated = true;
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("reparse_skipped:{child_rel}"));
            }
            continue;
        }
        let mut bytes = Vec::new();
        if f.take(MAX_TASK_XML_BYTES).read_to_end(&mut bytes).is_err() {
            continue;
        }
        let xml = decode_xml_bytes(&bytes);
        if let Some(parsed) = parse_scheduled_task_xml(&xml) {
            out.push(ScheduledTaskEntry {
                task_path: child_rel,
                command: parsed.command,
                arguments: parsed.arguments,
                working_dir: parsed.working_dir,
                user_id: parsed.user_id,
                run_level: parsed.run_level,
                com_clsid: parsed.com_clsid,
                enabled: parsed.enabled,
                binary: None,
            });
        }
    }
}

fn collect_services_inventory(
    deadline: Instant,
    out: &mut Vec<ServiceEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let Ok(root) = open_key_rc(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(r"services_unreadable:HKLM\SYSTEM\CurrentControlSet\Services".into());
        }
        return;
    };
    let (names, cap_hit) = enum_subkeys_cap(root.0, MAX_SERVICES);
    if cap_hit {
        *truncated = true;
        if skipped_scopes.len() < 32 {
            skipped_scopes.push(r"services_cap:HKLM\SYSTEM\CurrentControlSet\Services".into());
        }
    }
    for name in names {
        if Instant::now() >= deadline {
            *truncated = true;
            return;
        }
        let Ok(sk) = open_key_rc(root.0, &name) else {
            continue;
        };
        let image_path = query_string(sk.0, "ImagePath").unwrap_or_default();
        let service_dll = open_key_rc(sk.0, "Parameters")
            .ok()
            .and_then(|pk| query_string(pk.0, "ServiceDll"))
            .unwrap_or_default();
        if image_path.is_empty() && service_dll.is_empty() {
            continue;
        }
        out.push(ServiceEntry {
            name,
            display_name: query_string(sk.0, "DisplayName").unwrap_or_default(),
            image_path,
            service_dll,
            start_type: format_service_start(query_dword(sk.0, "Start")),
            service_type: format_service_type(query_dword(sk.0, "Type")),
            object_name: query_string(sk.0, "ObjectName").unwrap_or_default(),
            binary: None,
            service_dll_binary: None,
        });
    }
}

fn push_autorun(
    out: &mut Vec<AutorunEntry>,
    truncated: &mut bool,
    category: &str,
    location: String,
    name: String,
    value: String,
) {
    if out.len() >= MAX_AUTORUNS {
        *truncated = true;
        return;
    }
    out.push(AutorunEntry {
        category: category.to_string(),
        location,
        name,
        value,
        binary: None,
    });
}

fn collect_autoruns_inventory(
    deadline: Instant,
    out: &mut Vec<AutorunEntry>,
    truncated: &mut bool,
) {
    for (sub, cat) in [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "runonce"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "policy_run"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "run_wow64"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "runonce_wow64"),
        (r"SOFTWARE\Microsoft\NetSh", "netsh_helper"),
        (r"SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp", "portproxy"),
    ] {
        if Instant::now() >= deadline {
            *truncated = true;
            return;
        }
        if let Ok(k) = open_key_rc(HKEY_LOCAL_MACHINE, sub) {
            let (vals, cap) = enum_string_values(k.0, 128);
            if cap {
                *truncated = true;
            }
            for (n, v) in vals {
                push_autorun(out, truncated, cat, format!(r"HKLM\{sub}"), n, v);
            }
        }
    }

    if let Ok(k) = open_key_rc(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    ) {
        for vn in ["Shell", "Userinit", "AppSetup", "Notify"] {
            if let Some(v) = query_string(k.0, vn) {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        "winlogon",
                        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon".into(),
                        vn.into(),
                        v,
                    );
                }
            }
        }
    }

    for sub in [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ] {
        if let Ok(k) = open_key_rc(HKEY_LOCAL_MACHINE, sub) {
            if let Some(v) = query_string(k.0, "AppInit_DLLs") {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        "appinit_dlls",
                        format!(r"HKLM\{sub}"),
                        "AppInit_DLLs".into(),
                        v,
                    );
                }
            }
        }
    }

    if let Ok(k) = open_key_rc(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa") {
        for vn in ["Security Packages", "Notification Packages", "Authentication Packages"] {
            if let Some(v) = query_string(k.0, vn) {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        "lsa_package",
                        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa".into(),
                        vn.into(),
                        v,
                    );
                }
            }
        }
    }

    for (base_sub, vname, cat) in [
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            "Debugger",
            "ifeo",
        ),
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit",
            "MonitorProcess",
            "silent_process_exit",
        ),
    ] {
        if let Ok(root) = open_key_rc(HKEY_LOCAL_MACHINE, base_sub) {
            let (subs, cap) = enum_subkeys_cap(root.0, 256);
            if cap {
                *truncated = true;
            }
            for s in subs {
                if Instant::now() >= deadline {
                    *truncated = true;
                    return;
                }
                if let Ok(sk) = open_key_rc(root.0, &s) {
                    if let Some(v) = query_string(sk.0, vname) {
                        if !v.trim().is_empty() {
                            push_autorun(
                                out,
                                truncated,
                                cat,
                                format!(r"HKLM\{base_sub}\{s}"),
                                vname.into(),
                                v,
                            );
                        }
                    }
                }
            }
        }
    }

    let (sids, cap) = enum_subkeys_cap(HKEY_USERS, 64);
    if cap {
        *truncated = true;
    }
    for sid in sids {
        if Instant::now() >= deadline {
            *truncated = true;
            return;
        }
        if sid.eq_ignore_ascii_case(".DEFAULT") || sid.ends_with("_Classes") || sid.len() < 8 {
            continue;
        }
        for (leaf, cat) in [
            ("Run", "user_run"),
            ("RunOnce", "user_runonce"),
            (r"Policies\Explorer\Run", "user_policy_run"),
        ] {
            let sub = format!(r"{sid}\Software\Microsoft\Windows\CurrentVersion\{leaf}");
            if let Ok(k) = open_key_rc(HKEY_USERS, &sub) {
                let (vals, vcap) = enum_string_values(k.0, 64);
                if vcap {
                    *truncated = true;
                }
                for (n, v) in vals {
                    push_autorun(out, truncated, cat, format!(r"HKU\{sub}"), n, v);
                }
            }
        }
    }
}

fn collect_defender_state() -> DefenderStateSnapshot {
    let mut snap = DefenderStateSnapshot::default();
    let base_keys = [
        r"SOFTWARE\Microsoft\Windows Defender",
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
    ];
    for base in base_keys {
        match open_key_rc(HKEY_LOCAL_MACHINE, base) {
            Ok(k) => {
                snap.present = true;
                if let Some(v) = query_dword(k.0, "DisableAntiSpyware") {
                    snap.antispyware_disabled = Some(snap.antispyware_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_dword(k.0, "DisableAntiVirus") {
                    snap.antispyware_disabled = Some(snap.antispyware_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_dword(k.0, "PassiveMode") {
                    snap.passive_mode = Some(snap.passive_mode.unwrap_or(false) || v != 0);
                }
            }
            Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
            Err(_) => {}
        }

        let rtp = format!(r"{base}\Real-Time Protection");
        match open_key_rc(HKEY_LOCAL_MACHINE, &rtp) {
            Ok(k) => {
                snap.present = true;
                if let Some(v) = query_dword(k.0, "DisableRealtimeMonitoring") {
                    snap.realtime_disabled = Some(snap.realtime_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_dword(k.0, "DisableBehaviorMonitoring") {
                    snap.behavior_monitoring_disabled =
                        Some(snap.behavior_monitoring_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_dword(k.0, "DisableIOAVProtection") {
                    snap.ioav_disabled = Some(snap.ioav_disabled.unwrap_or(false) || v != 0);
                }
            }
            Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
            Err(_) => {}
        }

        for (sub_leaf, target_vec) in [
            ("Paths", &mut snap.exclusion_paths),
            ("Processes", &mut snap.exclusion_processes),
            ("Extensions", &mut snap.exclusion_extensions),
            ("IpAddresses", &mut snap.exclusion_ips),
        ] {
            let ex_key = format!(r"{base}\Exclusions\{sub_leaf}");
            match open_key_rc(HKEY_LOCAL_MACHINE, &ex_key) {
                Ok(k) => {
                    snap.present = true;
                    let (vals, _) = enum_string_values(k.0, MAX_EXCLUSIONS_PER_KIND);
                    for (name, val) in vals {
                        let item = if !name.is_empty() { name } else { val };
                        if !item.is_empty()
                            && target_vec.len() < MAX_EXCLUSIONS_PER_KIND
                            && !target_vec.iter().any(|e| e.eq_ignore_ascii_case(&item))
                        {
                            target_vec.push(item);
                        }
                    }
                }
                Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
                Err(_) => {}
            }
        }
    }

    if let Ok(fk) = open_key_rc(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Features",
    ) {
        snap.present = true;
        snap.tamper_protection = query_dword(fk.0, "TamperProtection");
    }
    snap
}

pub fn collect_persistence_inventory(
    scope: PersistenceScopeKind,
    deadline: Instant,
) -> Result<PersistenceInventorySnapshot, &'static str> {
    let mut snap = PersistenceInventorySnapshot::default();
    if scope.includes(PersistenceScopeKind::Tasks) {
        let tasks_root = PathBuf::from(format!(r"{}\System32\Tasks", windows_system_root()));
        let mut fcount = 0usize;
        walk_tasks_inventory(
            &tasks_root,
            "",
            0,
            deadline,
            &mut fcount,
            &mut snap.tasks,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    if scope.includes(PersistenceScopeKind::Services) {
        collect_services_inventory(
            deadline,
            &mut snap.services,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    if scope.includes(PersistenceScopeKind::Autoruns) {
        collect_autoruns_inventory(deadline, &mut snap.autoruns, &mut snap.truncated);
    }
    if scope.includes(PersistenceScopeKind::Wmi) {
        match collect_wmi_subscriptions(MAX_WMI_ENTRIES) {
            Ok((entries, trunc)) => {
                snap.wmi_subscriptions = entries;
                if trunc {
                    snap.truncated = true;
                }
            }
            Err(err) => {
                snap.truncated = true;
                snap.wmi_error = Some(err.to_string());
                if snap.skipped_scopes.len() < 32 {
                    snap.skipped_scopes.push(format!("wmi_unavailable:{err}"));
                }
            }
        }
    }
    if scope.includes(PersistenceScopeKind::Defender) {
        let def = collect_defender_state();
        if def.access_denied {
            snap.truncated = true;
            if snap.skipped_scopes.len() < 32 {
                snap.skipped_scopes.push("defender_access_denied".into());
            }
        }
        snap.defender = Some(def);
    }
    Ok(snap)
}

#[allow(unsafe_code)]
fn collect_httpsys_url_acls(out: &mut Vec<HttpSysUrlAclEntry>, truncated: &mut bool) {
    let Ok(k) = open_key_rc(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo",
    ) else {
        return;
    };
    let mut idx = 0u32;
    loop {
        let mut nbuf = vec![0u16; 512];
        let mut nlen = nbuf.len() as u32;
        let mut vtype = 0u32;
        let mut dbuf = vec![0u8; 4096];
        let mut dlen = dbuf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                k.0,
                idx,
                nbuf.as_mut_ptr(),
                &mut nlen,
                null_mut(),
                &mut vtype,
                dbuf.as_mut_ptr(),
                &mut dlen,
            )
        };
        idx += 1;
        if rc != ERROR_SUCCESS {
            break;
        }
        let prefix = String::from_utf16_lossy(&nbuf[..nlen as usize]);
        if prefix.is_empty() {
            continue;
        }
        if out.len() >= MAX_URL_ACLS {
            *truncated = true;
            break;
        }
        let sddl = if vtype == REG_BINARY {
            sd_bytes_to_sddl(&dbuf[..(dlen as usize).min(dbuf.len())])
        } else {
            String::new()
        };
        out.push(HttpSysUrlAclEntry {
            url_prefix: prefix,
            sddl,
        });
    }
}

fn collect_httpsys_ssl_bindings(out: &mut Vec<HttpSysSslBindingEntry>, truncated: &mut bool) {
    let Ok(k) = open_key_rc(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo",
    ) else {
        return;
    };
    let (subs, cap) = enum_subkeys_cap(k.0, MAX_SSL_BINDINGS);
    if cap {
        *truncated = true;
    }
    for binding in subs {
        out.push(HttpSysSslBindingEntry { binding });
    }
}

fn collect_httpsys_and_iis_listeners() -> (Vec<crate::network::ProcessSocket>, bool) {
    let mut target_pids = vec![4u32]; // Kernel HTTP.sys listens under PID 4 (System).
    if let Ok(procs) = collect_toolhelp_entries() {
        for (pid, _ppid, name) in procs {
            if name.eq_ignore_ascii_case("w3wp.exe") && !target_pids.contains(&pid) {
                target_pids.push(pid);
            }
        }
    }
    match list_sockets_for_pids(&target_pids, MAX_LISTENERS * 2) {
        Ok((socks, trunc)) => {
            let mut listen_only: Vec<_> = socks
                .into_iter()
                .filter(|s| s.protocol == "tcp" && s.state == "LISTEN")
                .collect();
            let capped = trunc || listen_only.len() > MAX_LISTENERS;
            listen_only.truncate(MAX_LISTENERS);
            (listen_only, capped)
        }
        Err(_) => (Vec::new(), false),
    }
}

pub fn collect_iis_and_httpsys(
    max_sites: u8,
    deadline: Instant,
) -> Result<IisHttpSysSnapshot, &'static str> {
    let mut snap = IisHttpSysSnapshot::default();
    let sr = windows_system_root();
    let app_host_path = format!(r"{sr}\System32\inetsrv\config\applicationHost.config");

    match open_verified_disk_file(&app_host_path) {
        Ok((file, final_path)) => {
            if !final_path.eq_ignore_ascii_case(&app_host_path) {
                snap.config_error = Some("reparse_target_mismatch".into());
                snap.truncated = true;
            } else if file.metadata().map(|m| m.len()).unwrap_or(0) > MAX_APP_HOST_BYTES {
                snap.iis_installed = true;
                snap.config_error = Some("file_too_large".into());
                snap.truncated = true;
            } else {
                snap.iis_installed = true;
                let mut buf = Vec::new();
                if file
                    .take(MAX_APP_HOST_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    if (buf.len() as u64) > MAX_APP_HOST_BYTES {
                        snap.config_error = Some("file_too_large".into());
                        snap.truncated = true;
                    } else {
                        let xml = decode_xml_bytes(&buf);
                        let parsed = parse_iis_application_host_xml(&xml, max_sites as usize);
                        if parsed.truncated {
                            snap.truncated = true;
                        }
                        for m in parsed.modules {
                            snap.modules.push(IisModuleEntry {
                                scope: m.scope,
                                kind: m.kind,
                                name: m.name,
                                path_or_type: m.path_or_type,
                                site_name: m.site_name,
                                binary: None,
                            });
                        }
                        snap.app_pools = parsed.app_pools;
                        snap.sites = parsed.sites;
                    }
                }
            }
        }
        Err("path_missing") => {
            snap.iis_installed = false;
        }
        Err(err) => {
            snap.config_error = Some(err.to_string());
            snap.truncated = true;
        }
    }

    // Inspect each site's root web.config + bin\ DLLs (fixed-drive, non-reparse only).
    let sites_clone = snap.sites.clone();
    let mut bin_dlls = 0usize;
    for site in sites_clone {
        if Instant::now() >= deadline {
            snap.truncated = true;
            break;
        }
        let raw_phys = expand_known_win_env(&site.physical_path, &sr);
        if raw_phys.is_empty() || is_unc_path(&raw_phys) {
            if is_unc_path(&raw_phys) && snap.skipped_scopes.len() < 32 {
                snap.skipped_scopes
                    .push(format!("unc_site_skipped:{}", site.name));
            }
            continue;
        }
        let web_cfg = format!(r"{}\web.config", raw_phys.trim_end_matches('\\'));
        if let Ok((f, fp)) = open_verified_disk_file(&web_cfg) {
            if fp.eq_ignore_ascii_case(&web_cfg)
                && f.metadata().map(|m| m.len()).unwrap_or(0) <= MAX_WEB_CONFIG_BYTES
            {
                let mut buf = Vec::new();
                if f.take(MAX_WEB_CONFIG_BYTES).read_to_end(&mut buf).is_ok() {
                    let xml = decode_xml_bytes(&buf);
                    for m in parse_iis_site_web_config_xml(&xml, &site.name) {
                        snap.modules.push(IisModuleEntry {
                            scope: m.scope,
                            kind: m.kind,
                            name: m.name,
                            path_or_type: m.path_or_type,
                            site_name: m.site_name,
                            binary: None,
                        });
                    }
                }
            }
        }
        let bin_dir = PathBuf::from(format!(r"{}\bin", raw_phys.trim_end_matches('\\')));
        if let Ok(meta) = fs::symlink_metadata(&bin_dir) {
            if meta.is_dir() && !is_reparse_metadata(&meta) {
                if let Ok(entries) = fs::read_dir(&bin_dir) {
                    for entry in entries.flatten() {
                        if bin_dlls >= MAX_SITE_BIN_DLLS || Instant::now() >= deadline {
                            snap.truncated = true;
                            break;
                        }
                        let p = entry.path();
                        let Ok(emeta) = fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if !emeta.is_file() || is_reparse_metadata(&emeta) {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !name.to_ascii_lowercase().ends_with(".dll") {
                            continue;
                        }
                        bin_dlls += 1;
                        snap.modules.push(IisModuleEntry {
                            scope: "site_bin".into(),
                            kind: IIS_KIND_BIN_DLL.into(),
                            name,
                            path_or_type: p.to_string_lossy().into_owned(),
                            site_name: site.name.clone(),
                            binary: None,
                        });
                    }
                }
            }
        }
    }

    // Always collect HTTP.sys URL reservations, SSL bindings, and live PID-4 / w3wp listeners.
    collect_httpsys_url_acls(&mut snap.url_acls, &mut snap.truncated);
    collect_httpsys_ssl_bindings(&mut snap.ssl_bindings, &mut snap.truncated);
    let (listeners, l_trunc) = collect_httpsys_and_iis_listeners();
    snap.listeners = listeners;
    if l_trunc {
        snap.truncated = true;
    }
    let _ = windows_system_drive(); // keep import clean if needed
    Ok(snap)
}
