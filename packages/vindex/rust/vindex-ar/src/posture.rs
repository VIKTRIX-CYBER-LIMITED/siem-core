//! Read-only persistence posture inventory (`inventory_persistence`) for Responder v1 slice 2.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]` via crate root). Every secret-bearing
//! text field is redacted via `redact_secret_text`, UNC paths are flagged
//! `unc_path_unverified` with zero file opens, and receipts are deterministically
//! trimmed to the `4 x 16 KiB` chunked receipt budget.

use crate::envelope::VerifiedIntent;
use crate::inspect::authenticode_state_id;
use crate::receipt::{
    max_chunked_payload_bytes, redact_secret_text, sanitize_field, ArReceiptBody,
    MAX_RECEIPT_PART_BYTES,
};
use crate::target::InventoryPersistenceTarget;
use crate::{finish_outcome, stream_sha256_bounded, verified_body, EndpointHost, ExecutionOutcome};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom};
use std::time::{Duration, Instant};
use vindex_ar_win32::{
    extract_windows_binary_path, is_microsoft_signed_valid, is_unc_path, map_signature_state_id,
    AutorunEntry, BinaryIdentity, DefenderStateSnapshot, ScheduledTaskEntry, ServiceEntry,
};

pub const PERSISTENCE_DEADLINE_SECS: u64 = 30;
pub const MAX_POSTURE_HASH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENRICHED_BINARIES: usize = 640;
const MAX_TASKS_RETURNED: usize = 128;
const MAX_SERVICES_RETURNED: usize = 256;
const MAX_AUTORUNS_RETURNED: usize = 128;
const MAX_WMI_RETURNED: usize = 64;

const LOLBIN_BASENAMES: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "schtasks.exe",
    "wmic.exe",
    "msiexec.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msbuild.exe",
    "forfiles.exe",
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BinaryIdentityReceipt {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub signature_status: String,
    pub signature_state_id: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signer_subject: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    pub catalog: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScheduledTaskReceipt {
    pub task_path: String,
    pub command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub arguments: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub run_level: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub com_clsid: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryIdentityReceipt>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceReceipt {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub image_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service_dll: String,
    pub start_type: String,
    pub service_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub object_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryIdentityReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_dll_binary: Option<BinaryIdentityReceipt>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AutorunReceipt {
    pub category: String,
    pub location: String,
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryIdentityReceipt>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WmiSubscriptionReceipt {
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub query: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command_line: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub executable_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scripting_engine: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub script_filename: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub filter_ref: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub consumer_ref: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DefenderStateReceipt {
    pub present: bool,
    pub access_denied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realtime_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior_monitoring_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ioav_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub antispyware_disabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passive_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamper_protection: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclusion_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclusion_processes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclusion_extensions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclusion_ips: Vec<String>,
}

fn is_lolbin_path(path: &str) -> bool {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    LOLBIN_BASENAMES
        .iter()
        .any(|lb| base.eq_ignore_ascii_case(lb))
}

fn is_windows_system_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.starts_with(r"c:\windows\")
        || low.starts_with(r"c:\program files\")
        || low.starts_with(r"c:\program files (x86)\")
}

pub(crate) fn binary_from_snapshot(id: BinaryIdentity) -> BinaryIdentityReceipt {
    BinaryIdentityReceipt {
        path: sanitize_field(&id.path, 384),
        sha256: id.sha256.map(|s| sanitize_field(&s, 64)),
        signature_status: sanitize_field(&id.signature_status, 64),
        signature_state_id: id.signature_state_id,
        signer_subject: sanitize_field(&id.signer_subject, 256),
        issuer: sanitize_field(&id.issuer, 256),
        catalog: id.catalog,
    }
}

pub(crate) fn binary_is_ms_valid(bin: &Option<BinaryIdentityReceipt>) -> bool {
    match bin {
        Some(b) => is_microsoft_signed_valid(&b.signature_status, &b.signer_subject),
        None => false,
    }
}

pub(crate) fn binary_is_valid(bin: &Option<BinaryIdentityReceipt>) -> bool {
    match bin {
        Some(b) => b.signature_state_id == 1 && b.signature_status == "Valid",
        None => false,
    }
}

pub(crate) struct BinaryEnricher<'a> {
    host: &'a dyn EndpointHost,
    deadline: Instant,
    cache: BTreeMap<String, BinaryIdentityReceipt>,
    pub(crate) truncated: bool,
}

impl<'a> BinaryEnricher<'a> {
    pub(crate) fn new(host: &'a dyn EndpointHost, deadline: Instant) -> Self {
        Self {
            host,
            deadline,
            cache: BTreeMap::new(),
            truncated: false,
        }
    }

    pub(crate) fn enrich(
        &mut self,
        prepopulated: Option<BinaryIdentity>,
        raw_spec: &str,
    ) -> Option<BinaryIdentityReceipt> {
        self.enrich_with_hash_policy(prepopulated, raw_spec, true)
    }

    pub(crate) fn enrich_with_hash_policy(
        &mut self,
        prepopulated: Option<BinaryIdentity>,
        raw_spec: &str,
        hash_ms_windows: bool,
    ) -> Option<BinaryIdentityReceipt> {
        if let Some(existing) = prepopulated {
            return Some(binary_from_snapshot(existing));
        }
        let trimmed = raw_spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        if is_unc_path(trimmed) {
            return Some(BinaryIdentityReceipt {
                path: sanitize_field(trimmed, 384),
                sha256: None,
                signature_status: "unc_path_unverified".to_string(),
                signature_state_id: map_signature_state_id("unc_path_unverified"),
                signer_subject: String::new(),
                issuer: String::new(),
                catalog: false,
            });
        }
        let resolved = extract_windows_binary_path(trimmed, r"C:\Windows")?;
        let key = resolved.to_ascii_lowercase();
        if let Some(cached) = self.cache.get(&key) {
            return Some(cached.clone());
        }
        if Instant::now() > self.deadline || self.cache.len() >= MAX_ENRICHED_BINARIES {
            self.truncated = true;
            return Some(BinaryIdentityReceipt {
                path: sanitize_field(&resolved, 384),
                sha256: None,
                signature_status: "deadline_skipped".to_string(),
                signature_state_id: 0,
                signer_subject: String::new(),
                issuer: String::new(),
                catalog: false,
            });
        }
        let receipt = match self.host.open_verified_file(&resolved) {
            Ok((mut file, final_path)) if final_path.eq_ignore_ascii_case(&resolved) => {
                let auth = self.host.verify_authenticode(&resolved, Some(&file));
                let skip_hash = !hash_ms_windows
                    && is_microsoft_signed_valid(auth.status, &auth.signer_subject)
                    && is_windows_system_path(&resolved)
                    && !is_lolbin_path(&resolved);
                let sha256 = if skip_hash {
                    None
                } else {
                    match file
                        .seek(SeekFrom::Start(0))
                        .map_err(|_| "hash_failed")
                        .and_then(|_| {
                            stream_sha256_bounded(&mut file, MAX_POSTURE_HASH_BYTES, self.deadline)
                        }) {
                        Ok(h) => Some(h),
                        Err(_) => {
                            self.truncated = true;
                            None
                        }
                    }
                };
                BinaryIdentityReceipt {
                    path: sanitize_field(&final_path, 384),
                    sha256,
                    signature_status: auth.status.to_string(),
                    signature_state_id: authenticode_state_id(auth.status),
                    signer_subject: sanitize_field(&auth.signer_subject, 256),
                    issuer: sanitize_field(&auth.issuer, 256),
                    catalog: auth.catalog,
                }
            }
            Ok(_) => BinaryIdentityReceipt {
                path: sanitize_field(&resolved, 384),
                sha256: None,
                signature_status: "reparse_target_mismatch".to_string(),
                signature_state_id: 0,
                signer_subject: String::new(),
                issuer: String::new(),
                catalog: false,
            },
            Err(err_code) => BinaryIdentityReceipt {
                path: sanitize_field(&resolved, 384),
                sha256: None,
                signature_status: err_code.to_string(),
                signature_state_id: map_signature_state_id(err_code),
                signer_subject: String::new(),
                issuer: String::new(),
                catalog: false,
            },
        };
        self.cache.insert(key, receipt.clone());
        Some(receipt)
    }
}

fn is_confirmed_adverse(bin: &Option<BinaryIdentityReceipt>) -> bool {
    match bin {
        Some(b) => !binary_is_valid(bin) && b.signature_status != "deadline_skipped",
        None => false,
    }
}

fn service_pre_priority(entry: &ServiceEntry) -> u8 {
    let dll = entry.service_dll.trim();
    if !dll.is_empty() {
        if is_unc_path(dll) {
            return 0;
        }
        let resolved = extract_windows_binary_path(dll, r"C:\Windows");
        if resolved.as_deref().is_none_or(|p| !is_windows_system_path(p)) {
            return 0;
        }
    }
    let img = entry.image_path.trim();
    if !img.is_empty() {
        if is_unc_path(img) {
            return 1;
        }
        let resolved = extract_windows_binary_path(img, r"C:\Windows");
        if resolved.as_deref().is_none_or(|p| !is_windows_system_path(p)) {
            return 1;
        }
    }
    if !dll.is_empty() {
        2
    } else {
        3
    }
}

fn build_task_receipts(
    mut entries: Vec<ScheduledTaskEntry>,
    include_ms: bool,
    enricher: &mut BinaryEnricher<'_>,
) -> (Vec<ScheduledTaskReceipt>, bool) {
    // Enrich custom (non-\Microsoft\) tasks before built-in Windows tasks.
    entries.sort_by_key(|e| {
        let is_ms = e.task_path.to_ascii_lowercase().starts_with(r"\microsoft\");
        let is_com_only = e.command.trim().is_empty() && !e.com_clsid.trim().is_empty();
        (u8::from(is_ms), u8::from(is_com_only), e.task_path.to_ascii_lowercase())
    });
    let mut out = Vec::new();
    for entry in entries {
        let is_ms_builtin_path = entry
            .task_path
            .to_ascii_lowercase()
            .starts_with(r"\microsoft\");
        let is_com_only = entry.command.trim().is_empty() && !entry.com_clsid.trim().is_empty();
        if !include_ms && is_ms_builtin_path && is_com_only {
            continue;
        }
        let bin = enricher.enrich_with_hash_policy(
            entry.binary,
            &entry.command,
            include_ms || !is_ms_builtin_path,
        );
        let cmd_lolbin = bin
            .as_ref()
            .map(|b| is_lolbin_path(&b.path))
            .unwrap_or_else(|| is_lolbin_path(&entry.command));
        let skip_ms = !include_ms
            && is_ms_builtin_path
            && !cmd_lolbin
            && binary_is_ms_valid(&bin)
            && bin
                .as_ref()
                .map(|b| is_windows_system_path(&b.path))
                .unwrap_or(false);
        if skip_ms {
            continue;
        }
        out.push(ScheduledTaskReceipt {
            task_path: sanitize_field(&entry.task_path, 256),
            command: redact_secret_text(&entry.command, 384),
            arguments: redact_secret_text(&entry.arguments, 384),
            working_dir: sanitize_field(&entry.working_dir, 256),
            user_id: sanitize_field(&entry.user_id, 128),
            run_level: sanitize_field(&entry.run_level, 64),
            com_clsid: sanitize_field(&entry.com_clsid, 96),
            enabled: entry.enabled,
            binary: bin,
        });
    }
    out.sort_by_key(|t| {
        let is_ms = t.task_path.to_ascii_lowercase().starts_with(r"\microsoft\");
        let is_com_only = t.command.is_empty() && !t.com_clsid.is_empty();
        let tier = if !is_ms {
            0u8
        } else if is_confirmed_adverse(&t.binary)
            || t.binary.as_ref().is_some_and(|b| is_lolbin_path(&b.path))
        {
            1u8
        } else if !is_com_only && !binary_is_ms_valid(&t.binary) {
            2u8
        } else if !is_com_only {
            3u8
        } else {
            4u8
        };
        (tier, t.task_path.to_ascii_lowercase())
    });
    let truncated = out.len() > MAX_TASKS_RETURNED;
    out.truncate(MAX_TASKS_RETURNED);
    (out, truncated)
}

fn build_service_receipts(
    mut entries: Vec<ServiceEntry>,
    include_ms: bool,
    enricher: &mut BinaryEnricher<'_>,
) -> (Vec<ServiceReceipt>, bool) {
    // Pre-sort so custom/non-Windows ServiceDlls and ImagePaths enrich BEFORE OS drivers.
    entries.sort_by_key(|e| (service_pre_priority(e), e.name.to_ascii_lowercase()));
    let mut out = Vec::new();
    for entry in entries {
        let img_bin = enricher.enrich_with_hash_policy(
            entry.binary,
            &entry.image_path,
            include_ms || !entry.service_dll.trim().is_empty(),
        );
        let dll_bin = if entry.service_dll.trim().is_empty() && entry.service_dll_binary.is_none() {
            None
        } else {
            enricher.enrich_with_hash_policy(entry.service_dll_binary, &entry.service_dll, include_ms)
        };
        let img_ms_win = binary_is_ms_valid(&img_bin)
            && img_bin
                .as_ref()
                .map(|b| is_windows_system_path(&b.path) && !is_lolbin_path(&b.path))
                .unwrap_or(false);
        let dll_ms_win = match &dll_bin {
            None => true,
            Some(b) => {
                is_microsoft_signed_valid(&b.signature_status, &b.signer_subject)
                    && is_windows_system_path(&b.path)
            }
        };
        if !include_ms && img_ms_win && dll_ms_win {
            continue;
        }
        out.push(ServiceReceipt {
            name: sanitize_field(&entry.name, 128),
            display_name: sanitize_field(&entry.display_name, 192),
            image_path: redact_secret_text(&entry.image_path, 384),
            service_dll: sanitize_field(&entry.service_dll, 384),
            start_type: sanitize_field(&entry.start_type, 32),
            service_type: sanitize_field(&entry.service_type, 32),
            object_name: sanitize_field(&entry.object_name, 128),
            binary: img_bin,
            service_dll_binary: dll_bin,
        });
    }
    out.sort_by_key(|s| {
        let tier = if is_confirmed_adverse(&s.service_dll_binary) {
            0u8
        } else if is_confirmed_adverse(&s.binary) {
            1u8
        } else if s.service_dll_binary.is_some() && !binary_is_ms_valid(&s.service_dll_binary) {
            2u8
        } else if !binary_is_ms_valid(&s.binary) {
            3u8
        } else {
            4u8
        };
        (tier, s.name.to_ascii_lowercase())
    });
    let truncated = out.len() > MAX_SERVICES_RETURNED;
    out.truncate(MAX_SERVICES_RETURNED);
    (out, truncated)
}

fn build_autorun_receipts(
    entries: Vec<AutorunEntry>,
    include_ms: bool,
    enricher: &mut BinaryEnricher<'_>,
) -> (Vec<AutorunReceipt>, bool) {
    let mut out = Vec::new();
    for entry in entries {
        let bin = enricher.enrich(entry.binary, &entry.value);
        let high_signal_cat = !matches!(
            entry.category.as_str(),
            "run" | "runonce" | "run_wow64" | "runonce_wow64" | "user_run" | "user_runonce"
        );
        let is_lolbin = bin.as_ref().is_some_and(|b| is_lolbin_path(&b.path));
        let skip_ms = !include_ms
            && !high_signal_cat
            && !is_lolbin
            && binary_is_ms_valid(&bin)
            && bin
                .as_ref()
                .map(|b| is_windows_system_path(&b.path))
                .unwrap_or(false);
        if skip_ms {
            continue;
        }
        out.push(AutorunReceipt {
            category: sanitize_field(&entry.category, 32),
            location: sanitize_field(&entry.location, 256),
            name: sanitize_field(&entry.name, 128),
            value: redact_secret_text(&entry.value, 384),
            binary: bin,
        });
    }
    out.sort_by_key(|a| {
        let tier = if !binary_is_valid(&a.binary)
            || !matches!(a.category.as_str(), "run" | "run_once")
        {
            0u8
        } else if !binary_is_ms_valid(&a.binary) {
            1u8
        } else {
            2u8
        };
        (
            tier,
            a.category.to_ascii_lowercase(),
            a.location.to_ascii_lowercase(),
            a.name.to_ascii_lowercase(),
        )
    });
    let truncated = out.len() > MAX_AUTORUNS_RETURNED;
    out.truncate(MAX_AUTORUNS_RETURNED);
    (out, truncated)
}

fn build_defender_receipt(def: DefenderStateSnapshot) -> (DefenderStateReceipt, bool) {
    let mut capped = false;
    let mut clean_vec = |items: Vec<String>| -> Vec<String> {
        if items.len() > 64 {
            capped = true;
        }
        items
            .into_iter()
            .take(64)
            .map(|s| sanitize_field(&s, 256))
            .filter(|s| !s.is_empty())
            .collect()
    };
    let receipt = DefenderStateReceipt {
        present: def.present,
        access_denied: def.access_denied,
        realtime_disabled: def.realtime_disabled,
        behavior_monitoring_disabled: def.behavior_monitoring_disabled,
        ioav_disabled: def.ioav_disabled,
        antispyware_disabled: def.antispyware_disabled,
        passive_mode: def.passive_mode,
        tamper_protection: def.tamper_protection,
        exclusion_paths: clean_vec(def.exclusion_paths),
        exclusion_processes: clean_vec(def.exclusion_processes),
        exclusion_extensions: clean_vec(def.exclusion_extensions),
        exclusion_ips: clean_vec(def.exclusion_ips),
    };
    (receipt, capped)
}

pub(crate) fn canonical_body_len(body: &ArReceiptBody) -> usize {
    serde_json::to_value(body)
        .ok()
        .and_then(|v| serde_json::to_string(&v).ok())
        .map(|s| s.len())
        .unwrap_or(usize::MAX)
}

fn mark_posture_trimmed(body: &mut ArReceiptBody) {
    body.posture_truncated = Some(true);
    body.status = "partial".to_string();
    let scopes = body.skipped_scopes.get_or_insert_with(Vec::new);
    if scopes.len() < 32 && !scopes.iter().any(|s| s == "budget_trimmed") {
        scopes.push("budget_trimmed".to_string());
    }
}

fn pop_defender_exclusion(def: &mut DefenderStateReceipt) -> bool {
    for list in [
        &mut def.exclusion_paths,
        &mut def.exclusion_processes,
        &mut def.exclusion_extensions,
        &mut def.exclusion_ips,
    ] {
        if list.pop().is_some() {
            return true;
        }
    }
    false
}

fn trim_persistence_to_budget(body: &mut ArReceiptBody, has_hmac: bool) {
    let budget = max_chunked_payload_bytes(body, has_hmac, MAX_RECEIPT_PART_BYTES);
    if budget == 0 {
        mark_posture_trimmed(body);
        return;
    }
    while canonical_body_len(body) > budget {
        let svcs_len = body.services.as_ref().map_or(0, Vec::len);
        let tasks_len = body.tasks.as_ref().map_or(0, Vec::len);
        let autos_len = body.autoruns.as_ref().map_or(0, Vec::len);
        // Proportional trimming above floor=8 so neither tasks nor services starve the other.
        let popped = if svcs_len > 8 && svcs_len >= tasks_len && svcs_len >= autos_len {
            body.services.as_mut().and_then(Vec::pop).is_some()
        } else if tasks_len > 8 && tasks_len >= autos_len {
            body.tasks.as_mut().and_then(Vec::pop).is_some()
        } else if autos_len > 8 {
            body.autoruns.as_mut().and_then(Vec::pop).is_some()
        } else {
            body.services.as_mut().and_then(Vec::pop).is_some()
                || body.tasks.as_mut().and_then(Vec::pop).is_some()
                || body.autoruns.as_mut().and_then(Vec::pop).is_some()
                || body.wmi_subscriptions.as_mut().and_then(Vec::pop).is_some()
                || body.defender.as_mut().is_some_and(pop_defender_exclusion)
        };
        mark_posture_trimmed(body);
        if !popped {
            break;
        }
    }
}

pub fn run_inventory_persistence(
    verified: &VerifiedIntent,
    alert_id: &str,
    target: InventoryPersistenceTarget,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let deadline = Instant::now() + Duration::from_secs(PERSISTENCE_DEADLINE_SECS);
    let snap = match host.collect_persistence_inventory(target.scope, deadline) {
        Ok(s) => s,
        Err(err_code) => {
            let mut body = verified_body(
                verified,
                alert_id,
                "inventory_persistence",
                false,
                "error",
            );
            body.ocsf_class_uids = vec![5010, 5016, 5022, 205005, 5002];
            body.scope = Some(target.scope.as_str().to_string());
            body.include_microsoft_signed = Some(target.include_microsoft_signed);
            body.error = Some(err_code.to_string());
            return finish_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };

    let mut enricher = BinaryEnricher::new(host, deadline);
    // Enrich compact, high-signal scopes (autoruns, tasks) BEFORE ~700 services so OS
    // drivers can never starve Run/Winlogon/IFEO/AppInit/LSA or scheduled task verification.
    let (autoruns, autos_trunc) =
        build_autorun_receipts(snap.autoruns, target.include_microsoft_signed, &mut enricher);
    let (tasks, tasks_trunc) =
        build_task_receipts(snap.tasks, target.include_microsoft_signed, &mut enricher);
    let (services, svcs_trunc) =
        build_service_receipts(snap.services, target.include_microsoft_signed, &mut enricher);

    let mut wmi: Vec<WmiSubscriptionReceipt> = snap
        .wmi_subscriptions
        .into_iter()
        .map(|w| WmiSubscriptionReceipt {
            kind: sanitize_field(&w.kind, 48),
            name: sanitize_field(&w.name, 192),
            query: redact_secret_text(&w.query, 384),
            namespace: sanitize_field(&w.namespace, 128),
            command_line: redact_secret_text(&w.command_line, 384),
            executable_path: sanitize_field(&w.executable_path, 384),
            scripting_engine: sanitize_field(&w.scripting_engine, 64),
            script_filename: sanitize_field(&w.script_filename, 384),
            filter_ref: sanitize_field(&w.filter_ref, 256),
            consumer_ref: sanitize_field(&w.consumer_ref, 256),
        })
        .collect();
    wmi.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    let wmi_trunc = wmi.len() > MAX_WMI_RETURNED;
    wmi.truncate(MAX_WMI_RETURNED);

    let (defender, def_trunc) = match snap.defender.map(build_defender_receipt) {
        Some((d, c)) => (Some(d), c),
        None => (None, false),
    };
    let mut skipped_scopes: Vec<String> = snap
        .skipped_scopes
        .into_iter()
        .take(32)
        .map(|s| sanitize_field(&s, 96))
        .collect();
    for (flag, marker) in [
        (tasks_trunc, "tasks_cap"),
        (svcs_trunc, "services_cap"),
        (autos_trunc, "autoruns_cap"),
        (wmi_trunc, "wmi_cap"),
        (def_trunc, "defender_exclusions_cap"),
        (enricher.truncated, "enricher_cap"),
    ] {
        if flag && skipped_scopes.len() < 32 && !skipped_scopes.iter().any(|s| s == marker) {
            skipped_scopes.push(marker.to_string());
        }
    }
    let truncated = snap.truncated
        || enricher.truncated
        || tasks_trunc
        || svcs_trunc
        || autos_trunc
        || wmi_trunc
        || def_trunc;
    let partial = truncated || !skipped_scopes.is_empty() || snap.wmi_error.is_some();

    let mut body = verified_body(
        verified,
        alert_id,
        "inventory_persistence",
        true,
        if partial { "partial" } else { "ok" },
    );
    body.ocsf_class_uids = vec![5010, 5016, 5022, 205005, 5002];
    body.scope = Some(target.scope.as_str().to_string());
    body.include_microsoft_signed = Some(target.include_microsoft_signed);
    body.tasks = Some(tasks);
    body.services = Some(services);
    body.autoruns = Some(autoruns);
    body.wmi_subscriptions = Some(wmi);
    body.defender = defender;
    body.wmi_error = snap.wmi_error.map(|e| sanitize_field(&e, 128));
    body.skipped_scopes = Some(skipped_scopes);
    body.posture_truncated = Some(truncated);

    trim_persistence_to_budget(&mut body, hmac_key.is_some());
    finish_outcome(0, true, None, body, hmac_key)
}

#[cfg(test)]
mod posture_tests {
    use super::*;
    use crate::envelope::CompiledAction;
    use crate::target::{validate_inspect_iis_target, validate_inventory_persistence_target};
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use serde_json::Value;
    use std::cell::Cell;
    use std::fs::File;
    use std::net::IpAddr;
    use vindex_ar_win32::{
        AuthenticodeInfo, PersistenceInventorySnapshot, PersistenceScopeKind,
        ProcessModulesSnapshot, ProcessSocket, ProcessTreeSnapshot, TcpOwner, WmiSubscriptionEntry,
    };

    struct FakePostureHost {
        persistence: PersistenceInventorySnapshot,
        open_calls: Cell<usize>,
        sample_file: Option<std::path::PathBuf>,
    }

    impl EndpointHost for FakePostureHost {
        fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
            self.open_calls.set(self.open_calls.get() + 1);
            if let Some(p) = &self.sample_file {
                let f = File::open(p).map_err(|_| "file_not_found")?;
                return Ok((f, canonical_target.to_string()));
            }
            Err("file_not_found")
        }
        fn read_zone_identifier(&self, _open_file: &File) -> Option<String> { None }
        fn verify_authenticode(&self, path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
            let lower = path.to_ascii_lowercase();
            if lower.contains("svchost.exe") || lower.contains(r"\windows\system32\drivers\") {
                AuthenticodeInfo {
                    status: "Valid",
                    signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                    issuer: "CN=Microsoft Windows Production PCA 2011".to_string(),
                    catalog: true,
                }
            } else {
                AuthenticodeInfo { status: "NotSigned", signer_subject: String::new(), issuer: String::new(), catalog: false }
            }
        }
        fn lookup_tcp_owner(&self, _: IpAddr) -> Result<Option<TcpOwner>, &'static str> { Err("unused") }
        fn enumerate_process_modules(&self, _: u32, _: u64) -> Result<ProcessModulesSnapshot, &'static str> { Err("unused") }
        fn snapshot_process_tree(&self, _: u32, _: u8, _: usize) -> Result<ProcessTreeSnapshot, &'static str> { Err("unused") }
        fn list_sockets_for_pids(&self, _: &[u32], _: usize) -> Result<(Vec<ProcessSocket>, bool), &'static str> { Err("unused") }
        fn collect_persistence_inventory(&self, _: PersistenceScopeKind, _: Instant) -> Result<PersistenceInventorySnapshot, &'static str> {
            Ok(self.persistence.clone())
        }
    }

    fn fake_verified(action: CompiledAction, target: &str) -> VerifiedIntent {
        VerifiedIntent {
            action,
            target: target.to_string(),
            tenant_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            wazuh_instance_id: "wazuh-dev".to_string(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".to_string(),
            execution_id: "11111111-1111-4111-8111-111111111111".to_string(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
            key_id: "ed25519:0123456789abcdef".to_string(),
            intent_sha256: "b".repeat(64),
        }
    }

    #[test]
    fn target_validators_accept_canonical_and_reject_bad_forms() {
        let p = validate_inventory_persistence_target("scope=all,include_microsoft_signed=0")
            .expect("valid persistence target");
        assert_eq!(p.scope, PersistenceScopeKind::All);
        assert!(!p.include_microsoft_signed);

        assert_eq!(
            validate_inventory_persistence_target("scope=bogus,include_microsoft_signed=0"),
            Err("invalid_persistence_scope")
        );
        assert_eq!(
            validate_inventory_persistence_target("scope=tasks,include_microsoft_signed=true"),
            Err("invalid_flag")
        );
        assert_eq!(
            validate_inventory_persistence_target("scope=tasks,include_microsoft_signed=0,x=1"),
            Err("invalid_target")
        );

        let iis = validate_inspect_iis_target("include_signed_modules=1,max_sites=32")
            .expect("valid iis target");
        assert!(iis.include_signed_modules);
        assert_eq!(iis.max_sites, 32);

        assert_eq!(
            validate_inspect_iis_target("include_signed_modules=0,max_sites=0"),
            Err("invalid_max_sites")
        );
        assert_eq!(
            validate_inspect_iis_target("include_signed_modules=0,max_sites=33"),
            Err("invalid_max_sites")
        );
        assert_eq!(
            validate_inspect_iis_target("include_signed_modules=0,max_sites=01"),
            Err("invalid_max_sites")
        );
    }

    #[test]
    fn persistence_redacts_secrets_flags_unc_zero_opens_and_keeps_unsigned_service_dll() {
        let tmp_dir = std::env::temp_dir().join(format!("vindex-ar2-posture-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let dummy_bin = tmp_dir.join("sample.bin");
        std::fs::write(&dummy_bin, b"MZ-sample-unsigned-dll").unwrap();

        let snap = PersistenceInventorySnapshot {
            tasks: vec![ScheduledTaskEntry {
                task_path: r"\VindexLabTask".to_string(),
                command: r"C:\Windows\System32\cmd.exe".to_string(),
                arguments: "/c echo ok --password SuperSecretTask999 /rp RunAsPass888".to_string(),
                working_dir: String::new(),
                user_id: "SYSTEM".to_string(),
                run_level: "HighestAvailable".to_string(),
                com_clsid: String::new(),
                enabled: true,
                binary: None,
            }],
            services: vec![
                ServiceEntry {
                    name: "MsCleanSvc".to_string(),
                    display_name: "Clean MS Service".to_string(),
                    image_path: r"C:\Windows\System32\svchost.exe -k netsvcs".to_string(),
                    service_dll: String::new(),
                    start_type: "auto".to_string(),
                    service_type: "win32_share_process".to_string(),
                    object_name: "LocalSystem".to_string(),
                    binary: None,
                    service_dll_binary: None,
                },
                ServiceEntry {
                    name: "LabUnsignedDllSvc".to_string(),
                    display_name: "Lab Unsigned ServiceDll".to_string(),
                    image_path: r"C:\Windows\System32\svchost.exe -k netsvcs".to_string(),
                    service_dll: r"C:\vindex-ar-lab\unsigned_svc.dll".to_string(),
                    start_type: "demand".to_string(),
                    service_type: "win32_share_process".to_string(),
                    object_name: "LocalSystem".to_string(),
                    binary: None,
                    service_dll_binary: None,
                },
                ServiceEntry {
                    name: "UncEvilSvc".to_string(),
                    display_name: "UNC Service".to_string(),
                    image_path: r"\\192.0.2.55\share\evil.exe".to_string(),
                    service_dll: r"\\192.0.2.55\share\evil.dll".to_string(),
                    start_type: "auto".to_string(),
                    service_type: "win32_own_process".to_string(),
                    object_name: "LocalSystem".to_string(),
                    binary: None,
                    service_dll_binary: None,
                },
            ],
            autoruns: vec![AutorunEntry {
                category: "run".to_string(),
                location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
                name: "LabRun".to_string(),
                value: r"C:\Users\Public\agent.exe --token ghp_1234567890abcdef123456".to_string(),
                binary: None,
            }],
            wmi_subscriptions: vec![WmiSubscriptionEntry {
                kind: "command_line_consumer".to_string(),
                name: "EvilConsumer".to_string(),
                command_line: "powershell.exe -enc AAA --secret WmiSecret777".to_string(),
                ..Default::default()
            }],
            defender: Some(DefenderStateSnapshot {
                present: true,
                access_denied: false,
                realtime_disabled: Some(false),
                exclusion_paths: vec![r"C:\vindex-ar-lab\tmp".to_string()],
                ..Default::default()
            }),
            truncated: false,
            skipped_scopes: Vec::new(),
            wmi_error: None,
        };

        let host = FakePostureHost {
            persistence: snap,
            open_calls: Cell::new(0),
            sample_file: Some(dummy_bin.clone()),
        };
        let target = InventoryPersistenceTarget {
            scope: PersistenceScopeKind::All,
            include_microsoft_signed: false,
        };
        let verified = fake_verified(
            CompiledAction::InventoryPersistence(target),
            "scope=all,include_microsoft_signed=0",
        );
        let key = [0x42u8; 32];
        let out = run_inventory_persistence(&verified, "alert-1", target, &host, Some(&key));
        assert!(out.ok);
        assert_eq!(out.exit_code, 0);
        // Zero secret leaks across entire serialized receipt
        assert!(!out.receipt_json.contains("SuperSecretTask999"));
        assert!(!out.receipt_json.contains("RunAsPass888"));
        assert!(!out.receipt_json.contains("ghp_1234567890abcdef123456"));
        assert!(!out.receipt_json.contains("WmiSecret777"));

        let parsed: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        let svcs = parsed["services"].as_array().unwrap();
        // MsCleanSvc was MS-signed under C:\Windows with no ServiceDll -> filtered out
        assert_eq!(svcs.len(), 2);
        let names: Vec<&str> = svcs.iter().map(|s| s["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"LabUnsignedDllSvc"));
        assert!(names.contains(&"UncEvilSvc"));
        assert!(!names.contains(&"MsCleanSvc"));

        let lab_svc = svcs.iter().find(|s| s["name"] == "LabUnsignedDllSvc").unwrap();
        assert_eq!(lab_svc["service_dll_binary"]["signature_status"], "NotSigned");
        assert!(lab_svc["service_dll_binary"]["sha256"].as_str().unwrap().len() == 64);

        let unc_svc = svcs.iter().find(|s| s["name"] == "UncEvilSvc").unwrap();
        assert_eq!(unc_svc["binary"]["signature_status"], "unc_path_unverified");
        assert_eq!(
            unc_svc["service_dll_binary"]["signature_status"],
            "unc_path_unverified"
        );
        // Unique local binaries opened: cmd.exe, svchost.exe (cached across 2 svcs!), unsigned_svc.dll, agent.exe = 4 (0 for UNC!)
        assert_eq!(host.open_calls.get(), 4);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn chunked_three_part_persistence_receipt_reassembles_cleanly() {
        let mut services = Vec::new();
        for i in 0..85 {
            services.push(ServiceEntry {
                name: format!("LabService_{i:03}"),
                display_name: format!("Lab Test Service Number {i:03} For Chunked Receipt Proof"),
                image_path: format!(r"C:\ProgramData\LabApp\service_{i:03}\worker_{i:03}.exe --run"),
                service_dll: format!(r"C:\ProgramData\LabApp\service_{i:03}\payload_{i:03}.dll"),
                start_type: "auto".to_string(),
                service_type: "win32_share_process".to_string(),
                object_name: "LocalSystem".to_string(),
                binary: Some(BinaryIdentity {
                    path: format!(r"C:\ProgramData\LabApp\service_{i:03}\worker_{i:03}.exe"),
                    sha256: Some(format!("{i:064x}")),
                    signature_status: "NotSigned".to_string(),
                    signature_state_id: 99,
                    signer_subject: String::new(),
                    issuer: String::new(),
                    catalog: false,
                }),
                service_dll_binary: None,
            });
        }
        let host = FakePostureHost {
            persistence: PersistenceInventorySnapshot {
                services,
                ..Default::default()
            },
            open_calls: Cell::new(0),
            sample_file: None,
        };
        let target = InventoryPersistenceTarget {
            scope: PersistenceScopeKind::Services,
            include_microsoft_signed: true,
        };
        let verified = fake_verified(
            CompiledAction::InventoryPersistence(target),
            "scope=services,include_microsoft_signed=1",
        );
        let key = [0x11u8; 32];
        let out = run_inventory_persistence(&verified, "alert-chunk3", target, &host, Some(&key));
        assert!(out.ok);
        assert!(
            out.receipt_lines.len() >= 3 && out.receipt_lines.len() <= 4,
            "expected 3-4 parts, got {}",
            out.receipt_lines.len()
        );
        let mut raw_payload = Vec::new();
        for (idx, line) in out.receipt_lines.iter().enumerate() {
            assert!(line.len() <= MAX_RECEIPT_PART_BYTES);
            let v: Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["part_index"].as_u64(), Some(idx as u64));
            assert_eq!(v["part_count"].as_u64(), Some(out.receipt_lines.len() as u64));
            let chunk = BASE64
                .decode(v["payload_chunk_b64"].as_str().unwrap())
                .unwrap();
            raw_payload.extend_from_slice(&chunk);
        }
        let reassembled: Value = serde_json::from_slice(&raw_payload).unwrap();
        assert_eq!(reassembled["soc_ar"], "inventory_persistence");
        assert!(reassembled["services"].as_array().unwrap().len() >= 50);
    }

    #[test]
    fn non_ms_services_and_tasks_not_starved_by_os_baselines() {
        let tmp_dir = std::env::temp_dir().join(format!("vindex-ar2-starve-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let dummy_bin = tmp_dir.join("unsigned.dll");
        std::fs::write(&dummy_bin, b"MZ-unsigned-lab-dll").unwrap();

        let mut tasks = Vec::new();
        for i in 0..150 {
            tasks.push(ScheduledTaskEntry {
                task_path: format!(r"\Microsoft\Windows\Baseline\ComTask_{i:03}"),
                command: String::new(),
                arguments: String::new(),
                working_dir: String::new(),
                user_id: "SYSTEM".to_string(),
                run_level: "LeastPrivilege".to_string(),
                com_clsid: format!("{{00000000-0000-0000-0000-{i:012}}}"),
                enabled: true,
                binary: None,
            });
        }
        tasks.push(ScheduledTaskEntry {
            task_path: r"\VindexLabTask".to_string(),
            command: r"C:\Windows\System32\cmd.exe".to_string(),
            arguments: "/c echo ok".to_string(),
            working_dir: String::new(),
            user_id: "SYSTEM".to_string(),
            run_level: "HighestAvailable".to_string(),
            com_clsid: String::new(),
            enabled: true,
            binary: None,
        });

        let mut services = Vec::new();
        for i in 0..260 {
            services.push(ServiceEntry {
                name: format!("AaaOsDriver_{i:03}"),
                display_name: format!("OS Driver {i:03}"),
                image_path: format!(r"C:\Windows\System32\drivers\drv_{i:03}.sys"),
                service_dll: String::new(),
                start_type: "demand".to_string(),
                service_type: "kernel_driver".to_string(),
                object_name: String::new(),
                binary: None,
                service_dll_binary: None,
            });
        }
        services.push(ServiceEntry {
            name: "ZzzLabUnsignedDllSvc".to_string(),
            display_name: "Lab Unsigned ServiceDll".to_string(),
            image_path: r"C:\Windows\System32\svchost.exe -k netsvcs".to_string(),
            service_dll: r"C:\vindex-ar-lab\tmp\lab_unsigned_svc.dll".to_string(),
            start_type: "demand".to_string(),
            service_type: "win32_share_process".to_string(),
            object_name: "LocalSystem".to_string(),
            binary: None,
            service_dll_binary: None,
        });

        let host = FakePostureHost {
            persistence: PersistenceInventorySnapshot {
                tasks,
                services,
                ..Default::default()
            },
            open_calls: Cell::new(0),
            sample_file: Some(dummy_bin),
        };
        let target = InventoryPersistenceTarget {
            scope: PersistenceScopeKind::All,
            include_microsoft_signed: false,
        };
        let verified = fake_verified(
            CompiledAction::InventoryPersistence(target),
            "scope=all,include_microsoft_signed=0",
        );
        let key = [0x22u8; 32];
        let out = run_inventory_persistence(&verified, "alert-starve", target, &host, Some(&key));
        assert!(out.ok);
        let parsed: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        let out_tasks = parsed["tasks"].as_array().unwrap();
        assert_eq!(out_tasks.len(), 1);
        assert_eq!(out_tasks[0]["task_path"], r"\VindexLabTask");
        let out_svcs = parsed["services"].as_array().unwrap();
        assert_eq!(out_svcs.len(), 1);
        assert_eq!(out_svcs[0]["name"], "ZzzLabUnsignedDllSvc");
        assert_eq!(out_svcs[0]["service_dll_binary"]["signature_status"], "NotSigned");
        assert!(out_svcs[0]["service_dll_binary"]["sha256"].as_str().unwrap().len() == 64);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn n6_defender_exclusion_cap_and_oversize_trim_mark_partial() {
        let long_path = format!(r"C:\excl\{}", "x".repeat(220));
        let def = DefenderStateSnapshot {
            present: true,
            exclusion_paths: (0..66).map(|i| format!("{long_path}_{i:02}")).collect(),
            exclusion_processes: (0..64).map(|i| format!("{long_path}_p{i:02}.exe")).collect(),
            exclusion_extensions: (0..64).map(|i| format!(".ext{i:02}_{}", "e".repeat(200))).collect(),
            exclusion_ips: (0..64).map(|i| format!("10.0.{}.{}/32_{}", i / 256, i % 256, "i".repeat(180))).collect(),
            ..Default::default()
        };
        let host = FakePostureHost {
            persistence: PersistenceInventorySnapshot { defender: Some(def), ..Default::default() },
            open_calls: Cell::new(0),
            sample_file: None,
        };
        let target = InventoryPersistenceTarget { scope: PersistenceScopeKind::Defender, include_microsoft_signed: false };
        let verified = fake_verified(CompiledAction::InventoryPersistence(target), "scope=defender,include_microsoft_signed=0");
        let out = run_inventory_persistence(&verified, "alert-def-n6", target, &host, Some(&[0x11u8; 32]));
        assert!(out.ok && out.receipt_lines.len() <= 4);
        let raw: Vec<u8> = out.receipt_lines.iter().flat_map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            BASE64.decode(v["payload_chunk_b64"].as_str().unwrap()).unwrap()
        }).collect();
        let body: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!((&body["status"], &body["posture_truncated"]), (&serde_json::json!("partial"), &serde_json::json!(true)));
        let skips: Vec<&str> = body["skipped_scopes"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(skips.contains(&"defender_exclusions_cap") && skips.contains(&"budget_trimmed"), "skips={skips:?}");
    }
}
