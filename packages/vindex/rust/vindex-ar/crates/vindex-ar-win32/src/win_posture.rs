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
use crate::reg_bounds::push_reg_skip;
use crate::win_hunt::{is_reparse_metadata, windows_system_drive, windows_system_root};
use crate::win_reg::{
    enum_binary_values_tracked, enum_string_values_tracked, enum_subkeys_tracked, open_reg_key_rc,
    open_reg_key_tracked, query_reg_dword, query_reg_string_tracked,
};
use crate::win_wmi::collect_wmi_subscriptions;
use crate::xml_allowlist::{
    parse_iis_application_host_xml, parse_iis_site_web_config_xml, parse_scheduled_task_xml,
};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::Instant;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS};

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

#[allow(unsafe_code)]
fn sd_bytes_to_sddl(sd: &[u8], truncated: &mut bool) -> String {
    if sd.is_empty() {
        return String::new();
    }
    if sd.len() > 8192 {
        *truncated = true;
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
            if parsed.truncated {
                *truncated = true;
                push_reg_skip(skipped_scopes, "task_xml_truncated", &child_rel);
            }
            if !parsed.command.is_empty() || !parsed.com_clsid.is_empty() {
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
}

fn collect_services_inventory(
    deadline: Instant,
    out: &mut Vec<ServiceEntry>,
    truncated: &mut bool,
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
        push_reg_skip(skipped_scopes, "services_unreadable", root_label);
        return;
    };
    let names = enum_subkeys_tracked(root.0, root_label, MAX_SERVICES, truncated, skipped_scopes);
    for name in names {
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "services_deadline", root_label);
            return;
        }
        let svc_label = format!(r"{root_label}\{name}");
        let Some(sk) = open_reg_key_tracked(root.0, &name, &svc_label, truncated, skipped_scopes) else {
            continue;
        };
        let image_path =
            query_reg_string_tracked(sk.0, &svc_label, "ImagePath", truncated, skipped_scopes)
                .unwrap_or_default();
        let params_label = format!(r"{svc_label}\Parameters");
        let service_dll =
            open_reg_key_tracked(sk.0, "Parameters", &params_label, truncated, skipped_scopes)
                .and_then(|pk| {
                    query_reg_string_tracked(
                        pk.0,
                        &params_label,
                        "ServiceDll",
                        truncated,
                        skipped_scopes,
                    )
                })
                .unwrap_or_default();
        if image_path.is_empty() && service_dll.is_empty() {
            continue;
        }
        out.push(ServiceEntry {
            name,
            display_name: query_reg_string_tracked(
                sk.0,
                &svc_label,
                "DisplayName",
                truncated,
                skipped_scopes,
            )
            .unwrap_or_default(),
            image_path,
            service_dll,
            start_type: format_service_start(query_reg_dword(sk.0, "Start")),
            service_type: format_service_type(query_reg_dword(sk.0, "Type")),
            object_name: query_reg_string_tracked(
                sk.0,
                &svc_label,
                "ObjectName",
                truncated,
                skipped_scopes,
            )
            .unwrap_or_default(),
            binary: None,
            service_dll_binary: None,
        });
    }
}

fn push_autorun(
    out: &mut Vec<AutorunEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
    category: &str,
    location: String,
    name: String,
    value: String,
) {
    if out.len() >= MAX_AUTORUNS {
        *truncated = true;
        push_reg_skip(skipped_scopes, "autoruns_cap", &location);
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
    skipped_scopes: &mut Vec<String>,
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
            push_reg_skip(skipped_scopes, "autoruns_deadline", sub);
            return;
        }
        let label = format!(r"HKLM\{sub}");
        if let Some(k) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, sub, &label, truncated, skipped_scopes) {
            let vals = enum_string_values_tracked(k.0, &label, 128, false, truncated, skipped_scopes);
            for (n, v) in vals {
                push_autorun(out, truncated, skipped_scopes, cat, label.clone(), n, v);
            }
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
        for vn in ["Shell", "Userinit", "AppSetup", "Notify"] {
            if let Some(v) = query_reg_string_tracked(k.0, winlogon_label, vn, truncated, skipped_scopes) {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        skipped_scopes,
                        "winlogon",
                        winlogon_label.into(),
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
        let label = format!(r"HKLM\{sub}");
        if let Some(k) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, sub, &label, truncated, skipped_scopes) {
            if let Some(v) = query_reg_string_tracked(k.0, &label, "AppInit_DLLs", truncated, skipped_scopes) {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        skipped_scopes,
                        "appinit_dlls",
                        label,
                        "AppInit_DLLs".into(),
                        v,
                    );
                }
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
        for vn in ["Security Packages", "Notification Packages", "Authentication Packages"] {
            if let Some(v) = query_reg_string_tracked(k.0, lsa_label, vn, truncated, skipped_scopes) {
                if !v.trim().is_empty() {
                    push_autorun(
                        out,
                        truncated,
                        skipped_scopes,
                        "lsa_package",
                        lsa_label.into(),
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
        let root_label = format!(r"HKLM\{base_sub}");
        if let Some(root) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, base_sub, &root_label, truncated, skipped_scopes) {
            let subs = enum_subkeys_tracked(root.0, &root_label, 256, truncated, skipped_scopes);
            for s in subs {
                if Instant::now() >= deadline {
                    *truncated = true;
                    push_reg_skip(skipped_scopes, "autoruns_deadline", &root_label);
                    return;
                }
                let sub_label = format!(r"{root_label}\{s}");
                if let Some(sk) = open_reg_key_tracked(root.0, &s, &sub_label, truncated, skipped_scopes) {
                    if let Some(v) = query_reg_string_tracked(sk.0, &sub_label, vname, truncated, skipped_scopes) {
                        if !v.trim().is_empty() {
                            push_autorun(
                                out,
                                truncated,
                                skipped_scopes,
                                cat,
                                sub_label,
                                vname.into(),
                                v,
                            );
                        }
                    }
                }
            }
        }
    }

    let sids = enum_subkeys_tracked(HKEY_USERS, "HKU", 64, truncated, skipped_scopes);
    for sid in sids {
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "autoruns_deadline", "HKU");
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
            let label = format!(r"HKU\{sub}");
            if let Some(k) = open_reg_key_tracked(HKEY_USERS, &sub, &label, truncated, skipped_scopes) {
                let vals = enum_string_values_tracked(k.0, &label, 64, false, truncated, skipped_scopes);
                for (n, v) in vals {
                    push_autorun(out, truncated, skipped_scopes, cat, label.clone(), n, v);
                }
            }
        }
    }
}

fn collect_defender_state(
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> DefenderStateSnapshot {
    let mut snap = DefenderStateSnapshot::default();
    let base_keys = [
        r"SOFTWARE\Microsoft\Windows Defender",
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
    ];
    for base in base_keys {
        match open_reg_key_rc(HKEY_LOCAL_MACHINE, base) {
            Ok(k) => {
                snap.present = true;
                if let Some(v) = query_reg_dword(k.0, "DisableAntiSpyware") {
                    snap.antispyware_disabled = Some(snap.antispyware_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_reg_dword(k.0, "DisableAntiVirus") {
                    snap.antispyware_disabled = Some(snap.antispyware_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_reg_dword(k.0, "PassiveMode") {
                    snap.passive_mode = Some(snap.passive_mode.unwrap_or(false) || v != 0);
                }
            }
            Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
            Err(rc) if rc != ERROR_FILE_NOT_FOUND => {
                *truncated = true;
                push_reg_skip(skipped_scopes, "defender_unreadable", base);
            }
            Err(_) => {}
        }

        let rtp = format!(r"{base}\Real-Time Protection");
        match open_reg_key_rc(HKEY_LOCAL_MACHINE, &rtp) {
            Ok(k) => {
                snap.present = true;
                if let Some(v) = query_reg_dword(k.0, "DisableRealtimeMonitoring") {
                    snap.realtime_disabled = Some(snap.realtime_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_reg_dword(k.0, "DisableBehaviorMonitoring") {
                    snap.behavior_monitoring_disabled =
                        Some(snap.behavior_monitoring_disabled.unwrap_or(false) || v != 0);
                }
                if let Some(v) = query_reg_dword(k.0, "DisableIOAVProtection") {
                    snap.ioav_disabled = Some(snap.ioav_disabled.unwrap_or(false) || v != 0);
                }
            }
            Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
            Err(rc) if rc != ERROR_FILE_NOT_FOUND => {
                *truncated = true;
                push_reg_skip(skipped_scopes, "defender_unreadable", &rtp);
            }
            Err(_) => {}
        }

        for (sub_leaf, target_vec) in [
            ("Paths", &mut snap.exclusion_paths),
            ("Processes", &mut snap.exclusion_processes),
            ("Extensions", &mut snap.exclusion_extensions),
            ("IpAddresses", &mut snap.exclusion_ips),
        ] {
            let ex_key = format!(r"{base}\Exclusions\{sub_leaf}");
            let ex_label = format!(r"HKLM\{ex_key}");
            match open_reg_key_rc(HKEY_LOCAL_MACHINE, &ex_key) {
                Ok(k) => {
                    snap.present = true;
                    let vals = enum_string_values_tracked(
                        k.0,
                        &ex_label,
                        MAX_EXCLUSIONS_PER_KIND,
                        true,
                        truncated,
                        skipped_scopes,
                    );
                    for (name, val) in vals {
                        let item = if !name.is_empty() { name } else { val };
                        if item.is_empty()
                            || target_vec.iter().any(|e| e.eq_ignore_ascii_case(&item))
                        {
                            continue;
                        }
                        if target_vec.len() >= MAX_EXCLUSIONS_PER_KIND {
                            *truncated = true;
                            push_reg_skip(skipped_scopes, "defender_exclusions_cap", &ex_label);
                            break;
                        }
                        target_vec.push(item);
                    }
                }
                Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
                Err(rc) if rc != ERROR_FILE_NOT_FOUND => {
                    *truncated = true;
                    push_reg_skip(skipped_scopes, "defender_unreadable", &ex_label);
                }
                Err(_) => {}
            }
        }
    }

    let feat_key = r"SOFTWARE\Microsoft\Windows Defender\Features";
    match open_reg_key_rc(HKEY_LOCAL_MACHINE, feat_key) {
        Ok(fk) => {
            snap.present = true;
            snap.tamper_protection = query_reg_dword(fk.0, "TamperProtection");
        }
        Err(rc) if rc == ERROR_ACCESS_DENIED => snap.access_denied = true,
        Err(rc) if rc != ERROR_FILE_NOT_FOUND => {
            *truncated = true;
            push_reg_skip(skipped_scopes, "defender_unreadable", feat_key);
        }
        Err(_) => {}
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
        collect_autoruns_inventory(
            deadline,
            &mut snap.autoruns,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    if scope.includes(PersistenceScopeKind::Wmi) {
        match collect_wmi_subscriptions(MAX_WMI_ENTRIES) {
            Ok((entries, trunc)) => {
                snap.wmi_subscriptions = entries;
                if trunc {
                    snap.truncated = true;
                    push_reg_skip(&mut snap.skipped_scopes, "wmi_cap", r"ROOT\subscription");
                }
            }
            Err(err) => {
                snap.truncated = true;
                snap.wmi_error = Some(err.to_string());
                push_reg_skip(&mut snap.skipped_scopes, "wmi_unavailable", err);
            }
        }
    }
    if scope.includes(PersistenceScopeKind::Defender) {
        let def = collect_defender_state(&mut snap.truncated, &mut snap.skipped_scopes);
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

fn collect_httpsys_url_acls(
    out: &mut Vec<HttpSysUrlAclEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let label = r"HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo";
    let Some(k) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo",
        label,
        truncated,
        skipped_scopes,
    ) else {
        return;
    };
    let entries = enum_binary_values_tracked(k.0, label, MAX_URL_ACLS, truncated, skipped_scopes);
    for (prefix, sd_bytes) in entries {
        let sddl = sd_bytes_to_sddl(&sd_bytes, truncated);
        out.push(HttpSysUrlAclEntry {
            url_prefix: prefix,
            sddl,
        });
    }
}

fn collect_httpsys_ssl_bindings(
    out: &mut Vec<HttpSysSslBindingEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let label = r"HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo";
    let Some(k) = open_reg_key_tracked(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo",
        label,
        truncated,
        skipped_scopes,
    ) else {
        return;
    };
    let subs = enum_subkeys_tracked(k.0, label, MAX_SSL_BINDINGS, truncated, skipped_scopes);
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
                    let (site_mods, web_trunc) = parse_iis_site_web_config_xml(&xml, &site.name);
                    if web_trunc {
                        snap.truncated = true;
                        push_reg_skip(&mut snap.skipped_scopes, "web_config_truncated", &site.name);
                    }
                    for m in site_mods {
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
    collect_httpsys_url_acls(&mut snap.url_acls, &mut snap.truncated, &mut snap.skipped_scopes);
    collect_httpsys_ssl_bindings(
        &mut snap.ssl_bindings,
        &mut snap.truncated,
        &mut snap.skipped_scopes,
    );
    let (listeners, l_trunc) = collect_httpsys_and_iis_listeners();
    snap.listeners = listeners;
    if l_trunc {
        snap.truncated = true;
    }
    let _ = windows_system_drive(); // keep import clean if needed
    Ok(snap)
}
