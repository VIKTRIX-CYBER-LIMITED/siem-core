//! Cross-platform data structures and path helpers for `inventory_persistence` and
//! `inspect_iis_and_httpsys` (RUST-AR2). Pure safe Rust (zero unsafe).

use crate::network::ProcessSocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceScopeKind {
    All,
    Tasks,
    Services,
    Autoruns,
    Wmi,
    Defender,
}

impl PersistenceScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Tasks => "tasks",
            Self::Services => "services",
            Self::Autoruns => "autoruns",
            Self::Wmi => "wmi",
            Self::Defender => "defender",
        }
    }

    pub fn includes(self, target: Self) -> bool {
        self == Self::All || self == target
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BinaryIdentity {
    pub path: String,
    pub sha256: Option<String>,
    pub signature_status: String,
    pub signature_state_id: u8,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScheduledTaskEntry {
    pub task_path: String,
    pub command: String,
    pub arguments: String,
    pub working_dir: String,
    pub user_id: String,
    pub run_level: String,
    pub com_clsid: String,
    pub enabled: bool,
    pub binary: Option<BinaryIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
    pub service_dll: String,
    pub start_type: String,
    pub service_type: String,
    pub object_name: String,
    pub binary: Option<BinaryIdentity>,
    pub service_dll_binary: Option<BinaryIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutorunEntry {
    pub category: String,
    pub location: String,
    pub name: String,
    pub value: String,
    pub binary: Option<BinaryIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WmiSubscriptionEntry {
    pub kind: String,
    pub name: String,
    pub query: String,
    pub namespace: String,
    pub command_line: String,
    pub executable_path: String,
    pub scripting_engine: String,
    pub script_filename: String,
    pub filter_ref: String,
    pub consumer_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefenderStateSnapshot {
    pub present: bool,
    pub access_denied: bool,
    pub realtime_disabled: Option<bool>,
    pub behavior_monitoring_disabled: Option<bool>,
    pub ioav_disabled: Option<bool>,
    pub antispyware_disabled: Option<bool>,
    pub passive_mode: Option<bool>,
    pub tamper_protection: Option<u32>,
    pub exclusion_paths: Vec<String>,
    pub exclusion_processes: Vec<String>,
    pub exclusion_extensions: Vec<String>,
    pub exclusion_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PersistenceInventorySnapshot {
    pub tasks: Vec<ScheduledTaskEntry>,
    pub services: Vec<ServiceEntry>,
    pub autoruns: Vec<AutorunEntry>,
    pub wmi_subscriptions: Vec<WmiSubscriptionEntry>,
    pub defender: Option<DefenderStateSnapshot>,
    pub truncated: bool,
    pub skipped_scopes: Vec<String>,
    pub wmi_error: Option<String>,
}

/// Canonical IIS module `kind` vocabulary shared between Rust producers
/// (`xml_allowlist.rs`, `win_posture.rs`), the Rust enricher (`iis.rs`), and the
/// Python server consumer (`core/ar_posture.py`). Never construct ad-hoc kind strings.
pub const IIS_KIND_NATIVE_MODULE: &str = "native_module";
pub const IIS_KIND_NATIVE_MODULE_REF: &str = "native_module_ref";
pub const IIS_KIND_MANAGED_MODULE: &str = "managed_module";
pub const IIS_KIND_ISAPI_FILTER: &str = "isapi_filter";
pub const IIS_KIND_NATIVE_HANDLER: &str = "native_handler";
pub const IIS_KIND_MANAGED_HANDLER: &str = "managed_handler";
pub const IIS_KIND_BIN_DLL: &str = "bin_dll";

pub const IIS_ALL_MODULE_KINDS: &[&str] = &[
    IIS_KIND_NATIVE_MODULE,
    IIS_KIND_NATIVE_MODULE_REF,
    IIS_KIND_MANAGED_MODULE,
    IIS_KIND_ISAPI_FILTER,
    IIS_KIND_NATIVE_HANDLER,
    IIS_KIND_MANAGED_HANDLER,
    IIS_KIND_BIN_DLL,
];

pub const IIS_FILE_BACKED_MODULE_KINDS: &[&str] = &[
    IIS_KIND_NATIVE_MODULE,
    IIS_KIND_ISAPI_FILTER,
    IIS_KIND_NATIVE_HANDLER,
    IIS_KIND_BIN_DLL,
];

pub fn is_iis_file_backed_kind(kind: &str) -> bool {
    IIS_FILE_BACKED_MODULE_KINDS.contains(&kind)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IisModuleEntry {
    pub scope: String,
    pub kind: String,
    pub name: String,
    pub path_or_type: String,
    pub site_name: String,
    pub binary: Option<BinaryIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IisAppPoolEntry {
    pub name: String,
    pub runtime_version: String,
    pub identity_type: String,
    pub user_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IisSiteEntry {
    pub name: String,
    pub id: String,
    pub physical_path: String,
    pub bindings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpSysUrlAclEntry {
    pub url_prefix: String,
    pub sddl: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpSysSslBindingEntry {
    pub binding: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IisHttpSysSnapshot {
    pub iis_installed: bool,
    pub config_error: Option<String>,
    pub modules: Vec<IisModuleEntry>,
    pub app_pools: Vec<IisAppPoolEntry>,
    pub sites: Vec<IisSiteEntry>,
    pub url_acls: Vec<HttpSysUrlAclEntry>,
    pub ssl_bindings: Vec<HttpSysSslBindingEntry>,
    pub listeners: Vec<ProcessSocket>,
    pub truncated: bool,
    pub skipped_scopes: Vec<String>,
}

pub fn map_signature_state_id(status: &str) -> u8 {
    match status {
        "Valid" => 1,
        "NotSigned" => 99,
        "HashMismatch" => 9,
        "Revoked" => 3,
        "Expired" => 2,
        "unc_path_unverified" => 99,
        _ => 0,
    }
}

pub fn is_microsoft_signed_valid(status: &str, signer_subject: &str) -> bool {
    if status != "Valid" {
        return false;
    }
    signer_subject
        .split(',')
        .any(|rdn| rdn.trim().eq_ignore_ascii_case("o=microsoft corporation"))
}

pub fn is_unc_path(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches('"');
    trimmed.starts_with(r"\\") && !trimmed.starts_with(r"\\?\")
}

/// Expand standard Windows environment prefixes (`%SystemRoot%`, `%WinDir%`, `%SystemDrive%`,
/// `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%`, `%ComSpec%`) without reading
/// attacker-controlled process env vars.
pub fn expand_known_win_env(raw: &str, system_root: &str) -> String {
    let sr = system_root.trim_end_matches('\\');
    let drive = if sr.len() >= 2 && sr.as_bytes()[1] == b':' {
        &sr[..2]
    } else {
        "C:"
    };
    let mut out = raw.to_string();
    let pairs = [
        ("%systemroot%", sr.to_string()),
        ("%windir%", sr.to_string()),
        ("%systemdrive%", drive.to_string()),
        ("%programfiles%", format!(r"{drive}\Program Files")),
        (
            "%programfiles(x86)%",
            format!(r"{drive}\Program Files (x86)"),
        ),
        ("%programdata%", format!(r"{drive}\ProgramData")),
        ("%comspec%", format!(r"{sr}\System32\cmd.exe")),
    ];
    for (needle, repl) in pairs {
        let lower = out.to_ascii_lowercase();
        if let Some(pos) = lower.find(needle) {
            let mut rebuilt = String::with_capacity(out.len() + repl.len());
            rebuilt.push_str(&out[..pos]);
            rebuilt.push_str(&repl);
            rebuilt.push_str(&out[pos + needle.len()..]);
            out = rebuilt;
        }
    }
    out
}

/// Extract a canonical local Windows executable/DLL path from a service `ImagePath`,
/// `ServiceDll`, task `<Command>`, autorun value, or IIS module `image`.
/// Returns `None` for empty strings, UNC paths (caller checks `is_unc_path` first), or
/// non-local commands.
pub fn extract_windows_binary_path(raw: &str, system_root: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_unc_path(trimmed) {
        return None;
    }
    let expanded = expand_known_win_env(trimmed, system_root);
    let candidate = if let Some(rest) = expanded.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim()
    } else {
        let low = expanded.to_ascii_lowercase();
        let mut found_end = None;
        for ext in [".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".vbs"] {
            if let Some(idx) = low.find(ext) {
                let end = idx + ext.len();
                let next_ok = matches!(
                    expanded.as_bytes().get(end),
                    None | Some(b' ' | b'\t' | b'"' | b',')
                );
                if next_ok {
                    found_end = Some(end);
                    break;
                }
            }
        }
        match found_end {
            Some(end) => expanded[..end].trim(),
            None => expanded.split_whitespace().next().unwrap_or("").trim(),
        }
    };
    if candidate.is_empty() || is_unc_path(candidate) {
        return None;
    }
    let sr = system_root.trim_end_matches('\\');
    let normalized = if let Some(rest) = candidate.strip_prefix(r"\??\") {
        rest.to_string()
    } else if candidate
        .as_bytes()
        .get(..12)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"\SystemRoot\"))
    {
        format!(r"{sr}\{}", &candidate[12..])
    } else if candidate
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(br"System32\"))
    {
        format!(r"{sr}\{candidate}")
    } else if !candidate.contains('\\') && !candidate.contains('/') && !candidate.contains(':') {
        let lower = candidate.to_ascii_lowercase();
        let with_ext = if lower.ends_with(".exe") || lower.ends_with(".dll") {
            candidate.to_string()
        } else {
            format!("{candidate}.exe")
        };
        format!(r"{sr}\System32\{with_ext}")
    } else {
        candidate.to_string()
    };

    let clean = normalized.replace('/', "\\");
    let b = clean.as_bytes();
    if b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some(clean)
    } else {
        None
    }
}

#[cfg(test)]
mod posture_path_tests {
    use super::*;

    #[test]
    fn extracts_quoted_systemroot_and_bare_paths_and_rejects_unc() {
        let sr = r"C:\Windows";
        assert_eq!(
            extract_windows_binary_path(r#""C:\Program Files\App\svc.exe" --arg 1"#, sr).as_deref(),
            Some(r"C:\Program Files\App\svc.exe")
        );
        assert_eq!(
            extract_windows_binary_path(r"\SystemRoot\System32\drivers\foo.sys", sr).as_deref(),
            Some(r"C:\Windows\System32\drivers\foo.sys")
        );
        assert_eq!(
            extract_windows_binary_path(r"%SystemRoot%\System32\svchost.exe -k netsvcs", sr)
                .as_deref(),
            Some(r"C:\Windows\System32\svchost.exe")
        );
        assert_eq!(
            extract_windows_binary_path(r"System32\drivers\http.sys", sr).as_deref(),
            Some(r"C:\Windows\System32\drivers\http.sys")
        );
        assert_eq!(
            extract_windows_binary_path("powershell.exe", sr).as_deref(),
            Some(r"C:\Windows\System32\powershell.exe")
        );
        assert!(is_unc_path(r"\\192.0.2.1\share\evil.dll"));
        assert_eq!(
            extract_windows_binary_path(r"\\192.0.2.1\share\evil.dll", sr),
            None
        );
    }
}
