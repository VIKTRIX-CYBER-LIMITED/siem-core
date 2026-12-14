//! Isolated Win32 read-only collectors for `collect_posture` (RUST-INV0).
//!
//! Zero `OpenProcess` calls on any PID: listening-socket owning images are resolved via
//! `NtQuerySystemInformation(SystemProcessIdInformation = 88)` + `QueryDosDeviceW` so
//! Sysmon Event ID 10 (`ProcessAccess`) never fires against `lsass.exe`, `services.exe`,
//! `wininit.exe`, `csrss.exe`, or `MsMpEng.exe`.

use crate::collect_posture_types::{
    nt_device_path_to_dos, CollectPostureSnapshot, FileCacheKey, PostureAutorunRaw, PosturePortRaw,
    PostureServiceRaw,
};
use crate::network::list_all_listening_sockets;
use crate::process::collect_toolhelp_entries;
use crate::reg_bounds::push_reg_skip;
use crate::util::to_wide;
use crate::win_reg::{
    enum_string_values_tracked, enum_subkeys_tracked, open_reg_key_tracked,
    query_reg_dword_tracked, query_reg_string_tracked,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::mem::{align_of, size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_MORE_DATA, HANDLE, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, QueryDosDeviceW,
    BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO,
};
use windows_sys::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_PAUSED,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const SYSTEM_PROCESS_ID_INFORMATION: i32 = 88;
const MAX_SCM_BUFFER_BYTES: usize = 1024 * 1024;
const MAX_COLLECT_SERVICES: usize = 512;
const MAX_COLLECT_PORTS: usize = 512;
const MAX_COLLECT_AUTORUNS: usize = 128;
const MAX_NT_IMAGE_BYTES: usize = 4_096;

const _: () = assert!(align_of::<usize>() >= align_of::<ENUM_SERVICE_STATUS_PROCESSW>());

#[repr(C)]
struct SystemProcessIdInformation {
    process_id: *mut core::ffi::c_void,
    image_name: UNICODE_STRING,
}

struct OwnedScHandle(SC_HANDLE);

impl Drop for OwnedScHandle {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Release stale mapped catalog/page-cache pages from the process working set during
/// cold multi-hundred-binary `WinVerifyTrust` passes so transient peak working set stays
/// strictly bounded on customer endpoints.
#[allow(unsafe_code)]
pub fn trim_process_working_set() {
    unsafe {
        let _ = EmptyWorkingSet(GetCurrentProcess());
    }
}

/// Extract NTFS `(volume_serial, file_index_hi, file_index_lo, file_size, change_time_100ns)`
/// directly from an already-open verified file handle for `pe_sig_cache.v1`.
#[allow(unsafe_code)]
pub fn query_file_cache_key(file: &File) -> Option<FileCacheKey> {
    let raw = file.as_raw_handle() as HANDLE;
    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = zeroed();
        if GetFileInformationByHandle(raw, &mut info) == 0 {
            return None;
        }
        let mut basic: FILE_BASIC_INFO = zeroed();
        if GetFileInformationByHandleEx(
            raw,
            FileBasicInfo,
            (&raw mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        ) == 0
        {
            return None;
        }
        let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        Some(FileCacheKey {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_hi: info.nFileIndexHigh,
            file_index_lo: info.nFileIndexLow,
            file_size,
            change_time_100ns: basic.ChangeTime,
        })
    }
}

#[allow(unsafe_code)]
fn build_dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide = to_wide(&drive);
        let n = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let slice = &buf[..(n as usize).min(buf.len())];
            let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            if nul > 0 {
                let target = String::from_utf16_lossy(&slice[..nul]);
                if target.starts_with(r"\Device\") {
                    map.push((target, drive));
                }
            }
        }
    }
    // Longest NT device prefix first so \Device\HarddiskVolume10 beats \Device\HarddiskVolume1.
    map.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    map
}

#[allow(unsafe_code)]
fn query_pid_image_no_open(pid: u32, device_map: &[(String, String)]) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    let mut wide_buf = vec![0u16; 512];
    for attempt in 0..2 {
        let byte_cap = (wide_buf.len() * 2).min(MAX_NT_IMAGE_BYTES);
        let mut info = SystemProcessIdInformation {
            process_id: pid as usize as *mut core::ffi::c_void,
            image_name: UNICODE_STRING {
                Length: 0,
                MaximumLength: byte_cap as u16,
                Buffer: wide_buf.as_mut_ptr(),
            },
        };
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_ID_INFORMATION,
                (&raw mut info).cast(),
                size_of::<SystemProcessIdInformation>() as u32,
                null_mut(),
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && attempt == 0 {
            let needed = (info.image_name.MaximumLength as usize).min(MAX_NT_IMAGE_BYTES);
            if needed == 0 {
                return None;
            }
            wide_buf.resize(needed.div_ceil(2), 0);
            continue;
        }
        if status < 0 || info.image_name.Length == 0 {
            return None;
        }
        let u16_len = ((info.image_name.Length as usize) / 2).min(wide_buf.len());
        let nt_path = String::from_utf16_lossy(&wide_buf[..u16_len]);
        return nt_device_path_to_dos(&nt_path, device_map).or(Some(nt_path));
    }
    None
}

#[allow(unsafe_code)]
fn read_pwstr_bounded(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < max_chars && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

fn map_scm_state(state: u32) -> &'static str {
    match state {
        SERVICE_RUNNING => "running",
        SERVICE_STOPPED => "stopped",
        SERVICE_PAUSED => "paused",
        SERVICE_START_PENDING => "start_pending",
        SERVICE_STOP_PENDING => "stop_pending",
        _ => "unknown",
    }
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

struct ScmSvcMeta {
    name: String,
    display_name: String,
    status: &'static str,
    pid: Option<u32>,
}

#[allow(unsafe_code)]
fn enum_scm_win32_services(
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> BTreeMap<String, ScmSvcMeta> {
    let mut map = BTreeMap::new();
    let scm_raw = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm_raw.is_null() {
        *truncated = true;
        push_reg_skip(skipped_scopes, "scm_open_failed", "LocalSCM");
        return map;
    }
    let scm = OwnedScHandle(scm_raw);
    let mut resume_handle: u32 = 0;
    let mut buf_bytes: usize = 65_536;

    for _ in 0..8 {
        let words = buf_bytes.div_ceil(size_of::<usize>());
        let mut buf = vec![0usize; words];
        let cap_bytes = (words * size_of::<usize>()).min(MAX_SCM_BUFFER_BYTES) as u32;
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast::<u8>(),
                cap_bytes,
                &mut needed,
                &mut returned,
                &mut resume_handle,
                null(),
            )
        };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        if ok != 0 || err == ERROR_MORE_DATA {
            let max_entries = (cap_bytes as usize) / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let count = (returned as usize).min(max_entries);
            if count > 0 {
                let entries = unsafe {
                    std::slice::from_raw_parts(
                        buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                        count,
                    )
                };
                for e in entries {
                    let name = read_pwstr_bounded(e.lpServiceName, 256);
                    if name.is_empty() {
                        continue;
                    }
                    let display_name = read_pwstr_bounded(e.lpDisplayName, 256);
                    let status = map_scm_state(e.ServiceStatusProcess.dwCurrentState);
                    let pid = if e.ServiceStatusProcess.dwProcessId > 0 {
                        Some(e.ServiceStatusProcess.dwProcessId)
                    } else {
                        None
                    };
                    map.insert(
                        name.to_ascii_lowercase(),
                        ScmSvcMeta {
                            name,
                            display_name,
                            status,
                            pid,
                        },
                    );
                    if map.len() >= MAX_COLLECT_SERVICES {
                        *truncated = true;
                        push_reg_skip(skipped_scopes, "scm_services_cap", "LocalSCM");
                        return map;
                    }
                }
            }
            if ok != 0 {
                break;
            }
            buf_bytes = (needed as usize).clamp(65_536, MAX_SCM_BUFFER_BYTES);
            continue;
        }
        *truncated = true;
        push_reg_skip(skipped_scopes, "scm_enum_failed", "LocalSCM");
        break;
    }
    map
}

fn collect_win_services(
    deadline: Instant,
    out: &mut Vec<PostureServiceRaw>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let scm_map = enum_scm_win32_services(truncated, skipped_scopes);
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

    let mut seen_lower = std::collections::BTreeSet::new();
    let subkeys = enum_subkeys_tracked(root.0, root_label, 1024, truncated, skipped_scopes);
    for sub_name in subkeys {
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "services_deadline", root_label);
            return;
        }
        if out.len() >= MAX_COLLECT_SERVICES {
            *truncated = true;
            push_reg_skip(skipped_scopes, "services_cap", root_label);
            return;
        }
        let low = sub_name.to_ascii_lowercase();
        let scm_entry = scm_map.get(&low);

        let svc_label = format!(r"{root_label}\{sub_name}");
        let Some(sk) = open_reg_key_tracked(root.0, &sub_name, &svc_label, truncated, skipped_scopes)
        else {
            continue;
        };
        let raw_type = query_reg_dword_tracked(sk.0, &svc_label, "Type", truncated, skipped_scopes);
        let is_win32_reg = raw_type.is_some_and(|t| (t & 0x30) != 0);
        if scm_entry.is_none() && !is_win32_reg {
            continue;
        }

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
        if scm_entry.is_none() && image_path.is_empty() && service_dll.is_empty() {
            continue;
        }

        let reg_display =
            query_reg_string_tracked(sk.0, &svc_label, "DisplayName", truncated, skipped_scopes)
                .unwrap_or_default();
        let display_name = match scm_entry {
            Some(m) if !m.display_name.is_empty() => m.display_name.clone(),
            _ => reg_display,
        };
        let status = scm_entry
            .map(|m| m.status.to_string())
            .unwrap_or_else(|| "registry_only".to_string());
        let pid = scm_entry.and_then(|m| m.pid);
        let start_type = format_service_start(query_reg_dword_tracked(
            sk.0,
            &svc_label,
            "Start",
            truncated,
            skipped_scopes,
        ));
        let service_type = format_service_type(raw_type);
        let user_account =
            query_reg_string_tracked(sk.0, &svc_label, "ObjectName", truncated, skipped_scopes)
                .unwrap_or_default();

        seen_lower.insert(low);
        out.push(PostureServiceRaw {
            name: scm_entry
                .map(|m| m.name.clone())
                .unwrap_or(sub_name),
            display_name,
            status,
            start_type,
            service_type,
            image_path,
            service_dll,
            user_account,
            pid,
        });
    }

    // Preserve any SCM-reported service whose registry key was unreadable.
    for (low, m) in &scm_map {
        if seen_lower.contains(low) || out.len() >= MAX_COLLECT_SERVICES {
            continue;
        }
        out.push(PostureServiceRaw {
            name: m.name.clone(),
            display_name: m.display_name.clone(),
            status: m.status.to_string(),
            start_type: String::new(),
            service_type: "win32_service".to_string(),
            image_path: String::new(),
            service_dll: String::new(),
            user_account: String::new(),
            pid: m.pid,
        });
    }
}

fn collect_win_listening_ports(
    deadline: Instant,
    out: &mut Vec<PosturePortRaw>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let sockets = match list_all_listening_sockets(MAX_COLLECT_PORTS) {
        Ok((socks, trunc)) => {
            if trunc {
                *truncated = true;
                push_reg_skip(skipped_scopes, "ports_cap", "iphelper");
            }
            socks
        }
        Err(err) => {
            *truncated = true;
            push_reg_skip(skipped_scopes, "ports_unavailable", err);
            return;
        }
    };

    let mut pid_names: BTreeMap<u32, String> = BTreeMap::new();
    match collect_toolhelp_entries() {
        Ok((procs, proc_trunc)) => {
            if proc_trunc {
                *truncated = true;
                push_reg_skip(skipped_scopes, "ports_proc_cap", "toolhelp");
            }
            for (pid, _ppid, name) in procs {
                pid_names.entry(pid).or_insert(name);
            }
        }
        Err(err) => {
            *truncated = true;
            push_reg_skip(skipped_scopes, "ports_toolhelp_unavailable", err);
        }
    }

    let device_map = build_dos_device_map();
    let mut pid_images: BTreeMap<u32, String> = BTreeMap::new();

    for sock in sockets {
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "ports_deadline", "iphelper");
            return;
        }
        let protocol = match (sock.protocol, sock.ip_version) {
            ("tcp", 6) => "tcp6",
            ("tcp", _) => "tcp",
            ("udp", 6) => "udp6",
            _ => "udp",
        };
        let state = if sock.protocol == "tcp" {
            "listening"
        } else {
            "bound"
        };
        let executable_path = if sock.pid == 4 || sock.pid == 0 {
            String::new()
        } else {
            pid_images
                .entry(sock.pid)
                .or_insert_with(|| query_pid_image_no_open(sock.pid, &device_map).unwrap_or_default())
                .clone()
        };
        let process_name = if sock.pid == 4 {
            "System".to_string()
        } else {
            pid_names
                .get(&sock.pid)
                .cloned()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| {
                    executable_path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or("")
                        .to_string()
                })
        };
        out.push(PosturePortRaw {
            protocol: protocol.to_string(),
            local_address: sock.local_ip,
            local_port: sock.local_port,
            state: state.to_string(),
            pid: sock.pid,
            process_name,
            executable_path,
        });
    }
}

fn collect_win_autoruns(
    deadline: Instant,
    out: &mut Vec<PostureAutorunRaw>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    let hklm_keys = [
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "runonce"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "policy_run"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "run_wow64"),
        (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "runonce_wow64"),
    ];
    for (sub, cat) in hklm_keys {
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "autoruns_deadline", sub);
            return;
        }
        let label = format!(r"HKLM\{sub}");
        if let Some(k) = open_reg_key_tracked(HKEY_LOCAL_MACHINE, sub, &label, truncated, skipped_scopes) {
            let vals = enum_string_values_tracked(k.0, &label, 128, false, truncated, skipped_scopes);
            for (name, value) in vals {
                if out.len() >= MAX_COLLECT_AUTORUNS {
                    *truncated = true;
                    push_reg_skip(skipped_scopes, "autoruns_cap", &label);
                    return;
                }
                out.push(PostureAutorunRaw {
                    category: cat.to_string(),
                    location: label.clone(),
                    name,
                    value,
                });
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
                for (name, value) in vals {
                    if out.len() >= MAX_COLLECT_AUTORUNS {
                        *truncated = true;
                        push_reg_skip(skipped_scopes, "autoruns_cap", &label);
                        return;
                    }
                    out.push(PostureAutorunRaw {
                        category: cat.to_string(),
                        location: label.clone(),
                        name,
                        value,
                    });
                }
            }
        }
    }
}

pub fn collect_posture_inventory(
    include_services: bool,
    include_listening_ports: bool,
    include_autoruns: bool,
    deadline: Instant,
) -> Result<CollectPostureSnapshot, &'static str> {
    let mut snap = CollectPostureSnapshot::default();
    if include_services {
        collect_win_services(
            deadline,
            &mut snap.services,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    if include_listening_ports {
        collect_win_listening_ports(
            deadline,
            &mut snap.listening_ports,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    if include_autoruns {
        collect_win_autoruns(
            deadline,
            &mut snap.autoruns,
            &mut snap.truncated,
            &mut snap.skipped_scopes,
        );
    }
    Ok(snap)
}
