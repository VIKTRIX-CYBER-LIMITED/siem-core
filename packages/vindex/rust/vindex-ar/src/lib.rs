#![forbid(unsafe_code)]

pub mod client_keys;
pub mod collect_posture;
pub mod envelope;
pub mod hunt;
pub mod hunt_walk;
pub mod iis;
pub mod inspect;
pub mod nonce;
pub mod pe_cache;
pub mod pinned_keys;
pub mod posture;
pub mod receipt;
pub mod target;

use client_keys::LocalAgentIdentity;
use collect_posture::run_collect_posture;
use envelope::{verify_intent, CompiledAction, OuterEchoes, RawArIntent, VerifiedIntent};
use hunt::{run_hunt_ioc, HuntLimits};
use iis::run_inspect_iis_and_httpsys;
use inspect::{run_inspect_process_modules, run_inspect_process_tree_sockets};
use nonce::NonceStore;
use pinned_keys::PinnedKey;
use posture::run_inventory_persistence;
use receipt::{
    parse_zone_identifier, sanitize_field, serialize_receipt_parts, ArReceiptBody,
    AuthenticodeReceipt, ReceiptMeta, ZoneIdentifierReceipt, MAX_ZONE_ADS_BYTES,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use vindex_ar_win32::{
    AuthenticodeInfo, CollectPostureSnapshot, FileCacheKey, HuntDiscoveryResult,
    HuntPersistenceResult, HuntProcessEnumResult, IisHttpSysSnapshot,
    PersistenceInventorySnapshot, PersistenceScopeKind, ProcessModulesSnapshot, ProcessSocket,
    ProcessTreeSnapshot, TcpOwner,
};

pub const MAX_STDIN_BYTES: usize = 65_536;
pub const HASH_TIMEOUT_SECS: u64 = 15;
pub const MAX_HASH_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap

/// Runtime boundary for endpoint OS reads (real Win32 in production; fakeable in unit tests).
pub trait EndpointHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str>;
    fn read_zone_identifier(&self, open_file: &File) -> Option<String>;
    fn verify_authenticode(&self, path: &str, open_handle: Option<&File>) -> AuthenticodeInfo;
    fn lookup_tcp_owner(&self, target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str>;
    fn enumerate_process_modules(
        &self,
        pid: u32,
        create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str>;
    fn snapshot_process_tree(
        &self,
        pid: u32,
        max_depth: u8,
        max_procs: usize,
    ) -> Result<ProcessTreeSnapshot, &'static str>;
    fn list_sockets_for_pids(
        &self,
        pids: &[u32],
        max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str>;
    fn hunt_os_name(&self) -> &'static str {
        if cfg!(windows) {
            "windows"
        } else {
            "linux"
        }
    }
    fn hunt_limits(&self) -> HuntLimits {
        HuntLimits::default()
    }
    fn discover_hunt_roots(&self, extra_roots: &[String], max_roots: usize) -> HuntDiscoveryResult {
        vindex_ar_win32::discover_hunt_roots(extra_roots, max_roots)
    }
    fn enumerate_hunt_processes(
        &self,
        max_procs: usize,
    ) -> Result<HuntProcessEnumResult, &'static str> {
        vindex_ar_win32::enumerate_hunt_processes(max_procs)
    }
    fn collect_hunt_persistence(
        &self,
        deadline: Instant,
        max_items: usize,
    ) -> HuntPersistenceResult {
        vindex_ar_win32::collect_hunt_persistence(deadline, max_items)
    }
    fn open_hunt_file(&self, path: &Path) -> Result<File, &'static str> {
        vindex_ar_win32::open_hunt_file(path)
    }
    fn collect_persistence_inventory(
        &self,
        scope: PersistenceScopeKind,
        deadline: Instant,
    ) -> Result<PersistenceInventorySnapshot, &'static str> {
        vindex_ar_win32::collect_persistence_inventory(scope, deadline)
    }
    fn collect_iis_and_httpsys(
        &self,
        max_sites: u8,
        deadline: Instant,
    ) -> Result<IisHttpSysSnapshot, &'static str> {
        vindex_ar_win32::collect_iis_and_httpsys(max_sites, deadline)
    }
    fn collect_posture_inventory(
        &self,
        include_services: bool,
        include_listening_ports: bool,
        include_autoruns: bool,
        deadline: Instant,
    ) -> Result<CollectPostureSnapshot, &'static str> {
        vindex_ar_win32::collect_posture_inventory(
            include_services,
            include_listening_ports,
            include_autoruns,
            deadline,
        )
    }
    fn query_file_cache_key(&self, open_file: &File) -> Option<FileCacheKey> {
        vindex_ar_win32::query_file_cache_key(open_file)
    }
    fn query_verified_file_cache_key(
        &self,
        canonical_target: &str,
    ) -> Result<(FileCacheKey, String), &'static str> {
        let (file, final_path) = self.open_verified_file(canonical_target)?;
        let fkey = self
            .query_file_cache_key(&file)
            .ok_or("cache_key_unavailable")?;
        Ok((fkey, final_path))
    }
    fn pe_cache_path(&self) -> Option<std::path::PathBuf> {
        None
    }
}

pub struct NativeEndpointHost;

impl EndpointHost for NativeEndpointHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        vindex_ar_win32::open_verified_disk_file(canonical_target)
    }

    fn query_verified_file_cache_key(
        &self,
        canonical_target: &str,
    ) -> Result<(FileCacheKey, String), &'static str> {
        let (file, final_path) =
            vindex_ar_win32::open_verified_disk_file_metadata(canonical_target)?;
        let fkey = vindex_ar_win32::query_file_cache_key(&file).ok_or("cache_key_unavailable")?;
        Ok((fkey, final_path))
    }

    fn read_zone_identifier(&self, open_file: &File) -> Option<String> {
        vindex_ar_win32::read_zone_identifier_from_handle(open_file, MAX_ZONE_ADS_BYTES)
    }

    fn verify_authenticode(&self, path: &str, open_handle: Option<&File>) -> AuthenticodeInfo {
        vindex_ar_win32::verify_authenticode(path, open_handle)
    }

    fn lookup_tcp_owner(&self, target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        vindex_ar_win32::lookup_tcp_owner(target_ip)
    }

    fn enumerate_process_modules(
        &self,
        pid: u32,
        create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str> {
        vindex_ar_win32::enumerate_process_modules(pid, create_time_100ns)
    }

    fn snapshot_process_tree(
        &self,
        pid: u32,
        max_depth: u8,
        max_procs: usize,
    ) -> Result<ProcessTreeSnapshot, &'static str> {
        vindex_ar_win32::snapshot_process_tree(pid, max_depth, max_procs)
    }

    fn list_sockets_for_pids(
        &self,
        pids: &[u32],
        max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        vindex_ar_win32::list_sockets_for_pids(pids, max_sockets)
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub receipt_json: String,
    pub receipt_lines: Vec<String>,
    pub ok: bool,
    pub error: Option<&'static str>,
}

pub(crate) fn finish_outcome(
    exit_code: i32,
    ok: bool,
    error: Option<&'static str>,
    body: ArReceiptBody,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let receipt_lines = serialize_receipt_parts(body, hmac_key);
    let receipt_json = receipt_lines.join("\n");
    ExecutionOutcome {
        exit_code,
        receipt_json,
        receipt_lines,
        ok,
        error,
    }
}

fn opt_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|val| val.as_str()).map(ToString::to_string)
}

fn extract_outer_echoes(msg: &Value) -> OuterEchoes {
    let alert = msg.pointer("/parameters/alert");
    let data = msg.pointer("/parameters/alert/data");
    let alert_id = opt_str(data.and_then(|d| d.get("origin_alert_id")))
        .or_else(|| opt_str(alert.and_then(|a| a.get("id"))))
        .unwrap_or_default();
    let agent_id = opt_str(data.and_then(|d| d.get("agent_id")))
        .or_else(|| opt_str(alert.and_then(|a| a.pointer("/agent/id"))));
    OuterEchoes {
        alert_id: sanitize_field(alert_id.trim(), 128),
        agent_id,
        execution_id: opt_str(data.and_then(|d| d.get("execution_id"))),
        tenant_uuid: opt_str(data.and_then(|d| d.get("tenant_uuid"))),
        wazuh_instance_id: opt_str(data.and_then(|d| d.get("wazuh_instance_id"))),
        enrollment_ref: opt_str(data.and_then(|d| d.get("enrollment_ref"))),
        action: opt_str(data.and_then(|d| d.get("action"))),
        target_path: opt_str(data.and_then(|d| d.get("target_path"))),
        dest_ip: opt_str(data.and_then(|d| d.get("dest_ip"))),
        srcip: opt_str(data.and_then(|d| d.get("srcip"))),
    }
}

fn refusal_receipt(
    soc_ar: &str,
    execution_id: &str,
    agent_id: &str,
    alert_id: &str,
    reason: &'static str,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let mut body = ArReceiptBody::base(
        soc_ar,
        false,
        "refused",
        ReceiptMeta {
            execution_id: sanitize_field(execution_id, 64),
            agent_id: sanitize_field(agent_id, 16),
            alert_id: sanitize_field(alert_id, 128),
            nonce: String::new(),
            intent_sha256: String::new(),
        },
    );
    body.error = Some(reason.to_string());
    finish_outcome(2, false, Some(reason), body, hmac_key)
}

pub(crate) fn stream_sha256_bounded(
    file: &mut File,
    max_bytes: u64,
    deadline: Instant,
) -> Result<String, &'static str> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total: u64 = 0;
    loop {
        if Instant::now() > deadline {
            return Err("hash_timeout");
        }
        let n = file.read(&mut buf).map_err(|_| "hash_failed")?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err("file_too_large");
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

pub(crate) fn verified_body(
    verified: &VerifiedIntent,
    alert_id: &str,
    soc_ar: &str,
    ok: bool,
    status: &str,
) -> ArReceiptBody {
    ArReceiptBody::base(
        soc_ar,
        ok,
        status,
        ReceiptMeta {
            execution_id: verified.execution_id.clone(),
            agent_id: verified.agent_id.clone(),
            alert_id: alert_id.to_string(),
            nonce: verified.nonce.clone(),
            intent_sha256: verified.intent_sha256.clone(),
        },
    )
}

fn run_hash_file(
    verified: &VerifiedIntent,
    alert_id: &str,
    canonical_path: &str,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let opened = host.open_verified_file(canonical_path);
    let (mut file, final_path) = match opened {
        Ok(pair) => pair,
        Err(err_code) => {
            let is_refusal = matches!(
                err_code,
                "drive_not_fixed"
                    | "reparse_target_mismatch"
                    | "final_path_unavailable"
                    | "path_denied"
            );
            let mut body = verified_body(
                verified,
                alert_id,
                "hash_file",
                false,
                if is_refusal { "refused" } else { "error" },
            );
            body.path = Some(canonical_path.to_string());
            body.error = Some(err_code.to_string());
            return finish_outcome(
                if is_refusal { 2 } else { 1 },
                false,
                Some(err_code),
                body,
                hmac_key,
            );
        }
    };

    if !final_path.eq_ignore_ascii_case(canonical_path) {
        let mut body = verified_body(verified, alert_id, "hash_file", false, "refused");
        body.path = Some(canonical_path.to_string());
        body.error = Some("reparse_target_mismatch".to_string());
        return finish_outcome(2, false, Some("reparse_target_mismatch"), body, hmac_key);
    }

    let deadline = Instant::now() + Duration::from_secs(HASH_TIMEOUT_SECS);
    let sha256 = match stream_sha256_bounded(&mut file, MAX_HASH_FILE_BYTES, deadline) {
        Ok(digest) => digest,
        Err(err_code) => {
            let mut body = verified_body(verified, alert_id, "hash_file", false, "error");
            body.path = Some(canonical_path.to_string());
            body.error = Some(err_code.to_string());
            return finish_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };

    let _ = file.seek(SeekFrom::Start(0));
    let auth_info = host.verify_authenticode(canonical_path, Some(&file));
    let zone: Option<ZoneIdentifierReceipt> = host
        .read_zone_identifier(&file)
        .and_then(|raw| parse_zone_identifier(&raw));

    let mut body = verified_body(verified, alert_id, "hash_file", true, "ok");
    body.path = Some(canonical_path.to_string());
    body.sha256 = Some(sha256);
    body.authenticode = Some(AuthenticodeReceipt::from(auth_info));
    body.zone_identifier = zone;
    finish_outcome(0, true, None, body, hmac_key)
}

fn run_investigate_ip(
    verified: &VerifiedIntent,
    alert_id: &str,
    target_ip: IpAddr,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let dest_ip = target_ip.to_string();
    match host.lookup_tcp_owner(target_ip) {
        Ok(Some(owner)) => {
            let auth = host.verify_authenticode(&owner.image_path, None);
            let mut body = verified_body(verified, alert_id, "investigate_ip", true, "ok");
            body.dest_ip = Some(dest_ip);
            body.pid = Some(owner.pid);
            body.image = Some(sanitize_field(&owner.image_path, 512));
            body.signature_status = Some(auth.status.to_string());
            body.signer = Some(sanitize_field(&auth.signer_subject, 512));
            finish_outcome(0, true, None, body, hmac_key)
        }
        Ok(None) => {
            let mut body = verified_body(verified, alert_id, "investigate_ip", false, "error");
            body.dest_ip = Some(dest_ip);
            body.error = Some("no_live_conn".to_string());
            finish_outcome(1, false, Some("no_live_conn"), body, hmac_key)
        }
        Err(err_code) => {
            let mut body = verified_body(verified, alert_id, "investigate_ip", false, "error");
            body.dest_ip = Some(dest_ip);
            body.error = Some(err_code.to_string());
            finish_outcome(1, false, Some(err_code), body, hmac_key)
        }
    }
}

/// Process a single bounded Wazuh `execd` JSON line end-to-end (verify -> dispatch -> receipt).
pub fn execute_stdin_line(
    raw_line: &str,
    pinned_keys: &[PinnedKey],
    local_identity: Result<&LocalAgentIdentity, &'static str>,
    nonce_store: &mut dyn NonceStore,
    host: &dyn EndpointHost,
    now_unix: i64,
    verify_only: bool,
) -> ExecutionOutcome {
    if raw_line.len() > MAX_STDIN_BYTES {
        return refusal_receipt("unknown", "", "", "", "stdin_too_large", None);
    }
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return refusal_receipt("unknown", "", "", "", "empty_stdin", None);
    }
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return refusal_receipt("unknown", "", "", "", "bad_json", None),
    };

    let echoes = extract_outer_echoes(&msg);
    let exec_hint = echoes.execution_id.as_deref().unwrap_or("");
    let agent_hint = echoes.agent_id.as_deref().unwrap_or("");

    let command = msg
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if command != "add" {
        return refusal_receipt(
            "unknown",
            exec_hint,
            agent_hint,
            &echoes.alert_id,
            "unsupported_command",
            None,
        );
    }

    let Some(intent_val) = msg.pointer("/parameters/alert/data/ar_intent") else {
        return refusal_receipt(
            "unknown",
            exec_hint,
            agent_hint,
            &echoes.alert_id,
            "unsigned_intent",
            None,
        );
    };
    let raw_intent: RawArIntent = match serde_json::from_value(intent_val.clone()) {
        Ok(parsed) => parsed,
        Err(_) => {
            return refusal_receipt(
                "unknown",
                exec_hint,
                agent_hint,
                &echoes.alert_id,
                "invalid_intent",
                None,
            )
        }
    };
    let action_hint = match raw_intent.action.as_str() {
        "hash_file" => "hash_file",
        "investigate_ip" => "investigate_ip",
        "inspect_process_modules" => "inspect_process_modules",
        "inspect_process_tree_sockets" => "inspect_process_tree_sockets",
        "hunt_ioc" => "hunt_ioc",
        "inventory_persistence" => "inventory_persistence",
        "inspect_iis_and_httpsys" => "inspect_iis_and_httpsys",
        "collect_posture" => "collect_posture",
        _ => "unknown",
    };

    let identity = match local_identity {
        Ok(id) => id,
        Err(err_code) => {
            return refusal_receipt(
                action_hint,
                &raw_intent.execution_id,
                &raw_intent.agent_id,
                &echoes.alert_id,
                err_code,
                None,
            )
        }
    };

    let verified = match verify_intent(
        &raw_intent,
        &echoes,
        pinned_keys,
        identity,
        nonce_store,
        now_unix,
    ) {
        Ok(v) => v,
        Err(reason) => {
            let hmac_key = identity
                .compute_incarnation_ref(&raw_intent.tenant_uuid, &raw_intent.wazuh_instance_id)
                .ok()
                .and_then(|inc| identity.derive_receipt_key(&inc).ok());
            return refusal_receipt(
                action_hint,
                &raw_intent.execution_id,
                &raw_intent.agent_id,
                &echoes.alert_id,
                reason,
                hmac_key.as_deref(),
            );
        }
    };

    let receipt_key = identity.derive_receipt_key(&verified.enrollment_ref).ok();

    if verify_only {
        let mut body = verified_body(
            &verified,
            &echoes.alert_id,
            verified.action.as_str(),
            true,
            "verified",
        );
        match &verified.action {
            CompiledAction::HashFile { canonical_path } => {
                body.path = Some(canonical_path.clone());
            }
            CompiledAction::InvestigateIp { target_ip } => {
                body.dest_ip = Some(target_ip.to_string());
            }
            CompiledAction::InspectProcessModules {
                pid,
                create_time_100ns,
            } => {
                body.ocsf_class_uids = vec![5011];
                body.pid = Some(*pid);
                body.create_time_100ns = Some(*create_time_100ns);
            }
            CompiledAction::InspectProcessTreeSockets { pid, max_depth } => {
                body.ocsf_class_uids = vec![5015, 5012];
                body.pid = Some(*pid);
                body.max_depth = Some(*max_depth);
            }
            CompiledAction::HuntIoc(_) => {
                body.ocsf_class_uids = vec![6007];
            }
            CompiledAction::InventoryPersistence(t) => {
                body.ocsf_class_uids = vec![5010, 5016, 5022, 205005, 5002];
                body.scope = Some(t.scope.as_str().to_string());
                body.include_microsoft_signed = Some(t.include_microsoft_signed);
            }
            CompiledAction::InspectIisAndHttpSys(t) => {
                body.ocsf_class_uids = vec![5002, 5011, 5012];
                body.include_signed_modules = Some(t.include_signed_modules);
                body.max_sites = Some(t.max_sites);
            }
            CompiledAction::CollectPosture(t) => {
                if t.include_listening_ports {
                    body.ocsf_class_uids.push(5012);
                }
                if t.include_services || t.include_autoruns {
                    body.ocsf_class_uids.push(5022);
                }
            }
        }
        return finish_outcome(0, true, None, body, receipt_key.as_deref());
    }

    match &verified.action {
        CompiledAction::HashFile { canonical_path } => run_hash_file(
            &verified,
            &echoes.alert_id,
            canonical_path,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::InvestigateIp { target_ip } => run_investigate_ip(
            &verified,
            &echoes.alert_id,
            *target_ip,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::InspectProcessModules {
            pid,
            create_time_100ns,
        } => run_inspect_process_modules(
            &verified,
            &echoes.alert_id,
            *pid,
            *create_time_100ns,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::InspectProcessTreeSockets { pid, max_depth } => {
            run_inspect_process_tree_sockets(
                &verified,
                &echoes.alert_id,
                *pid,
                *max_depth,
                host,
                receipt_key.as_deref(),
            )
        }
        CompiledAction::HuntIoc(query) => run_hunt_ioc(
            &verified,
            &echoes.alert_id,
            query,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::InventoryPersistence(target) => run_inventory_persistence(
            &verified,
            &echoes.alert_id,
            *target,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::InspectIisAndHttpSys(target) => run_inspect_iis_and_httpsys(
            &verified,
            &echoes.alert_id,
            *target,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::CollectPosture(target) => run_collect_posture(
            &verified,
            &echoes.alert_id,
            target,
            host,
            now_unix,
            receipt_key.as_deref(),
        ),
    }
}
