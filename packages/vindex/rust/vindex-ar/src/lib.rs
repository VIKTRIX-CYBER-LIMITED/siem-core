#![forbid(unsafe_code)]

pub mod client_keys;
pub mod envelope;
pub mod hunt;
pub mod hunt_walk;
pub mod iis;
pub mod inspect;
pub mod isolation;
pub mod kill;
pub mod nonce;
pub mod pinned_keys;
pub mod posture;
pub mod receipt;
pub mod target;

use client_keys::LocalAgentIdentity;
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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vindex_ar_win32::{
    AuthenticodeInfo, HuntDiscoveryResult, HuntPersistenceResult, HuntProcessEnumResult,
    IisHttpSysSnapshot, PersistenceInventorySnapshot, PersistenceScopeKind, ProcessModulesSnapshot,
    ProcessSocket, ProcessTreeSnapshot, TcpOwner,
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

    // --- Containment (RUST-AR0B) ---------------------------------------------------------
    fn current_pid(&self) -> u32 {
        std::process::id()
    }
    fn process_create_time(&self, _pid: u32) -> Option<u64> {
        None
    }
    fn process_ancestors(&self, _pid: u32, _max: usize) -> Vec<u32> {
        Vec::new()
    }
    fn suspend_process(&self, _pid: u32, _expected_ct: u64) -> Result<(), &'static str> {
        Err("unsupported_action")
    }
    fn resume_process(&self, _pid: u32) -> Result<(), &'static str> {
        Err("unsupported_action")
    }
    fn terminate_process(&self, _pid: u32, _expected_ct: Option<u64>) -> Result<(), &'static str> {
        Err("unsupported_action")
    }
    fn is_protected_endpoint_process(&self, _name: &str, _image: &str) -> bool {
        false
    }
    fn isolation_state_path(&self) -> std::path::PathBuf {
        std::path::PathBuf::from("isolation.v1.json")
    }
    fn isolation_mode(&self) -> &'static str {
        "unsupported"
    }
    fn manager_addresses(&self) -> Result<Vec<String>, &'static str> {
        Err("unsupported_action")
    }
    fn isolation_capture(&self) -> Result<Vec<vindex_ar_win32::ProfilePolicy>, &'static str> {
        Ok(Vec::new())
    }
    fn isolation_apply(
        &self,
        _rule_group: &str,
        _manager_ips: &[String],
    ) -> Result<usize, &'static str> {
        Err("unsupported_action")
    }
    fn isolation_revert(
        &self,
        _rule_group: &str,
        _previous: &[vindex_ar_win32::ProfilePolicy],
    ) -> Result<(), &'static str> {
        Err("unsupported_action")
    }
    fn spawn_isolation_watchdog(
        &self,
        _revert_at: i64,
        _state_path: &std::path::Path,
    ) -> Result<(), &'static str> {
        Err("unsupported_action")
    }
    fn recover_expired_isolation(
        &self,
    ) -> Option<Result<isolation::IsolationReceipt, &'static str>> {
        None
    }
}

pub struct NativeEndpointHost;

impl EndpointHost for NativeEndpointHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        vindex_ar_win32::open_verified_disk_file(canonical_target)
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

    fn process_create_time(&self, pid: u32) -> Option<u64> {
        vindex_ar_win32::process_create_time_100ns(pid)
    }

    fn process_ancestors(&self, pid: u32, max: usize) -> Vec<u32> {
        vindex_ar_win32::process_ancestors(pid, max)
    }

    fn suspend_process(&self, pid: u32, expected_ct: u64) -> Result<(), &'static str> {
        vindex_ar_win32::suspend_process_fenced(pid, expected_ct)
    }

    fn resume_process(&self, pid: u32) -> Result<(), &'static str> {
        vindex_ar_win32::resume_process(pid)
    }

    fn terminate_process(&self, pid: u32, expected_ct: Option<u64>) -> Result<(), &'static str> {
        vindex_ar_win32::terminate_process_fenced(pid, expected_ct)
    }

    fn is_protected_endpoint_process(&self, name: &str, image: &str) -> bool {
        vindex_ar_win32::is_protected_kill_target(name, image)
    }

    fn isolation_state_path(&self) -> std::path::PathBuf {
        agent_layout().1.join("state").join("isolation.v1.json")
    }

    fn isolation_mode(&self) -> &'static str {
        vindex_ar_win32::isolation_mode()
    }

    fn manager_addresses(&self) -> Result<Vec<String>, &'static str> {
        vindex_ar_win32::manager_addresses(&agent_layout().0.join("ossec.conf"))
    }

    fn isolation_capture(&self) -> Result<Vec<vindex_ar_win32::ProfilePolicy>, &'static str> {
        vindex_ar_win32::isolation_capture()
    }

    fn isolation_apply(
        &self,
        rule_group: &str,
        manager_ips: &[String],
    ) -> Result<usize, &'static str> {
        vindex_ar_win32::apply_isolation(rule_group, manager_ips)
    }

    fn isolation_revert(
        &self,
        rule_group: &str,
        previous: &[vindex_ar_win32::ProfilePolicy],
    ) -> Result<(), &'static str> {
        vindex_ar_win32::revert_isolation(rule_group, previous)
    }

    fn spawn_isolation_watchdog(
        &self,
        revert_at: i64,
        state_path: &std::path::Path,
    ) -> Result<(), &'static str> {
        let exe = std::env::current_exe().map_err(|_| "watchdog_unavailable")?;
        // Run the watchdog from a copy. A watchdog executing the installed `vindex-ar.exe`
        // holds the image open and blocks a WPK/installer upgrade until its deadline (up to
        // one hour). The copy lives beside the state file and is removed best-effort on the
        // next apply once it is no longer running.
        if let Some(dir) = state_path.parent() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if name.starts_with("vindex-ar-watchdog-") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
        let name = if cfg!(windows) {
            format!("vindex-ar-watchdog-{}.exe", std::process::id())
        } else {
            format!("vindex-ar-watchdog-{}", std::process::id())
        };
        let watchdog = state_path.with_file_name(name);
        std::fs::copy(&exe, &watchdog).map_err(|_| "watchdog_unavailable")?;
        let deadline = revert_at.to_string();
        spawn_detached(&watchdog, state_path, &deadline)
    }

    fn recover_expired_isolation(
        &self,
    ) -> Option<Result<isolation::IsolationReceipt, &'static str>> {
        isolation::revert_if_expired(self)
    }
}

/// `(agent_root, active_response_dir)` for the installed layout
/// `<agent>\active-response\bin\vindex-ar.exe`.
fn agent_layout() -> (std::path::PathBuf, std::path::PathBuf) {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let bin_dir = exe
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let ar_dir = bin_dir
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| bin_dir.clone());
    let agent_root = ar_dir
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| ar_dir.clone());
    (agent_root, ar_dir)
}

#[cfg(windows)]
fn spawn_detached(
    exe: &std::path::Path,
    state: &std::path::Path,
    deadline: &str,
) -> Result<(), &'static str> {
    use std::os::windows::process::CommandExt;
    let state = state.to_str().ok_or("watchdog_unavailable")?;
    std::process::Command::new(exe)
        .args(["--revert-isolation", state, "--revert-at", deadline])
        .creation_flags(0x0800_0000 | 0x0000_0008)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|_| "watchdog_unavailable")
}

#[cfg(not(windows))]
fn spawn_detached(
    exe: &std::path::Path,
    state: &std::path::Path,
    deadline: &str,
) -> Result<(), &'static str> {
    let state = state.to_str().ok_or("watchdog_unavailable")?;
    let setsid = if std::path::Path::new("/usr/bin/setsid").is_file() {
        "/usr/bin/setsid"
    } else if std::path::Path::new("/bin/setsid").is_file() {
        "/bin/setsid"
    } else {
        "setsid"
    };
    let spawned = std::process::Command::new(setsid)
        .arg(exe)
        .args(["--revert-isolation", state, "--revert-at", deadline])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if spawned.is_ok() {
        return Ok(());
    }
    std::process::Command::new(exe)
        .args(["--revert-isolation", state, "--revert-at", deadline])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|_| "watchdog_unavailable")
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

fn receipt_isolation(value: isolation::IsolationReceipt) -> receipt::IsolationReceipt {
    receipt::IsolationReceipt {
        mode: value.mode,
        rule_group: value.rule_group,
        revert_at_unix: value.revert_at_unix,
        rules_applied: value.rules_applied,
        manager_addr_count: value.manager_addr_count,
        dns_allowed: value.dns_allowed,
        dhcp_allowed: value.dhcp_allowed,
        reverted: value.reverted,
    }
}

fn run_kill_process_tree(
    verified: &VerifiedIntent,
    alert_id: &str,
    pid: u32,
    create_time_100ns: u64,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let self_pid = host.current_pid();
    match kill::kill_process_tree(host, pid, create_time_100ns, self_pid) {
        Ok(report) => {
            let ok = report.failed_pids.is_empty();
            let status = if ok { "ok" } else { "partial" };
            let mut body = verified_body(verified, alert_id, "kill_process_tree", ok, status);
            body.ocsf_class_uids = vec![7003, 5015, 5012];
            body.pid = Some(report.pid);
            body.create_time_100ns = Some(report.create_time_100ns);
            if !report.image.is_empty() {
                body.image = Some(report.image);
            }
            body.failed_pids = Some(report.failed_pids.clone());
            body.processes = Some(report.processes);
            body.processes_truncated = Some(report.processes_truncated);
            body.sockets = if report.sockets.is_empty() {
                None
            } else {
                Some(report.sockets)
            };
            body.sockets_truncated = Some(report.sockets_truncated);
            finish_outcome(if ok { 0 } else { 1 }, ok, None, body, hmac_key)
        }
        Err(err_code) => {
            let refused = matches!(
                err_code,
                "protected_target" | "pid_reused_or_exited" | "unverified_target" | "pid_not_found"
            );
            let mut body = verified_body(
                verified,
                alert_id,
                "kill_process_tree",
                false,
                if refused { "refused" } else { "error" },
            );
            body.ocsf_class_uids = vec![7003];
            body.pid = Some(pid);
            body.create_time_100ns = Some(create_time_100ns);
            body.error = Some(err_code.to_string());
            finish_outcome(
                if refused { 2 } else { 1 },
                false,
                Some(err_code),
                body,
                hmac_key,
            )
        }
    }
}

fn run_isolate_host(
    verified: &VerifiedIntent,
    alert_id: &str,
    ttl_seconds: u32,
    revert: bool,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let outcome = if revert {
        isolation::revert_signed(host)
    } else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        isolation::apply(
            host,
            &isolation::IsolationSpec {
                execution_id: verified.execution_id.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                enrollment_ref: verified.enrollment_ref.clone(),
                ttl_seconds,
            },
            now,
        )
    };
    match outcome {
        Ok(receipt) => {
            let status = if revert { "reverted" } else { "applied" };
            let mut body = verified_body(verified, alert_id, "isolate_host", true, status);
            body.ocsf_class_uids = vec![7003];
            if revert {
                body.op = Some("revert".to_string());
            }
            body.isolation = Some(receipt_isolation(receipt));
            finish_outcome(0, true, None, body, hmac_key)
        }
        Err(err_code) => {
            let refused = matches!(
                err_code,
                "invalid_ttl"
                    | "manager_addresses_unavailable"
                    | "manager_config_unreadable"
                    | "isolation_already_active"
                    | "invalid_execution_id"
            );
            let mut body = verified_body(
                verified,
                alert_id,
                "isolate_host",
                false,
                if refused { "refused" } else { "error" },
            );
            body.ocsf_class_uids = vec![7003];
            body.error = Some(err_code.to_string());
            finish_outcome(
                if refused { 2 } else { 1 },
                false,
                Some(err_code),
                body,
                hmac_key,
            )
        }
    }
}

fn revert_on_manager_delete(host: &dyn EndpointHost, echoes: &OuterEchoes) -> ExecutionOutcome {
    let path = host.isolation_state_path();
    let meta = ReceiptMeta {
        execution_id: sanitize_field(echoes.execution_id.as_deref().unwrap_or(""), 64),
        agent_id: sanitize_field(echoes.agent_id.as_deref().unwrap_or(""), 16),
        alert_id: echoes.alert_id.clone(),
        nonce: String::new(),
        intent_sha256: String::new(),
    };
    match isolation::revert(host, &path) {
        Ok(receipt) => {
            let mut body = ArReceiptBody::base("isolate_host", true, "reverted", meta);
            body.ocsf_class_uids = vec![7003];
            body.isolation = Some(receipt_isolation(receipt));
            finish_outcome(0, true, None, body, None)
        }
        Err(err_code) => {
            let mut body = ArReceiptBody::base("isolate_host", false, "error", meta);
            body.ocsf_class_uids = vec![7003];
            body.error = Some(err_code.to_string());
            finish_outcome(1, false, Some(err_code), body, None)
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

    // A host that rebooted mid-isolation has no watchdog; heal on the next manager command.
    let _ = host.recover_expired_isolation();

    let echoes = extract_outer_echoes(&msg);
    let exec_hint = echoes.execution_id.as_deref().unwrap_or("");
    let agent_hint = echoes.agent_id.as_deref().unwrap_or("");

    let command = msg
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if command == "delete" {
        let explicit_isolate = echoes.action.as_deref() == Some("isolate_host");
        let has_state = host.isolation_state_path().is_file();
        if explicit_isolate || has_state {
            return revert_on_manager_delete(host, &echoes);
        }
    }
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
        "kill_process_tree" => "kill_process_tree",
        "isolate_host" => "isolate_host",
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
            CompiledAction::KillProcessTree {
                pid,
                create_time_100ns,
            } => {
                body.ocsf_class_uids = vec![7003];
                body.pid = Some(*pid);
                body.create_time_100ns = Some(*create_time_100ns);
            }
            CompiledAction::IsolateHost { .. } => {
                body.ocsf_class_uids = vec![7003];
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
        CompiledAction::KillProcessTree {
            pid,
            create_time_100ns,
        } => run_kill_process_tree(
            &verified,
            &echoes.alert_id,
            *pid,
            *create_time_100ns,
            host,
            receipt_key.as_deref(),
        ),
        CompiledAction::IsolateHost {
            ttl_seconds,
            revert,
        } => run_isolate_host(
            &verified,
            &echoes.alert_id,
            *ttl_seconds,
            *revert,
            host,
            receipt_key.as_deref(),
        ),
    }
}
