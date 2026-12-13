#![forbid(unsafe_code)]

pub mod client_keys;
pub mod envelope;
pub mod nonce;
pub mod pinned_keys;
pub mod receipt;
pub mod target;

use client_keys::LocalAgentIdentity;
use envelope::{verify_intent, CompiledAction, OuterEchoes, RawArIntent, VerifiedIntent};
use nonce::NonceStore;
use pinned_keys::PinnedKey;
use receipt::{
    parse_zone_identifier, sanitize_field, serialize_receipt, ArReceiptBody, AuthenticodeReceipt,
    ZoneIdentifierReceipt, MAX_ZONE_ADS_BYTES,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use vindex_ar_win32::{AuthenticodeInfo, TcpOwner};

pub const MAX_STDIN_BYTES: usize = 65_536;
pub const HASH_TIMEOUT_SECS: u64 = 15;
pub const MAX_HASH_FILE_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap

/// Runtime boundary for endpoint OS reads (real Win32 in production; fakeable in unit tests).
pub trait EndpointHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str>;
    fn read_zone_identifier(&self, canonical_target: &str) -> Option<String>;
    fn verify_authenticode(&self, path: &str, open_handle: Option<&File>) -> AuthenticodeInfo;
    fn lookup_tcp_owner(&self, target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str>;
}

pub struct NativeEndpointHost;

impl EndpointHost for NativeEndpointHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        vindex_ar_win32::open_verified_disk_file(canonical_target)
    }

    fn read_zone_identifier(&self, canonical_target: &str) -> Option<String> {
        let ads_path = format!("{canonical_target}:Zone.Identifier");
        let file = File::open(&ads_path).ok()?;
        let mut buf = String::new();
        file.take(MAX_ZONE_ADS_BYTES as u64)
            .read_to_string(&mut buf)
            .ok()?;
        Some(buf)
    }

    fn verify_authenticode(&self, path: &str, open_handle: Option<&File>) -> AuthenticodeInfo {
        vindex_ar_win32::verify_authenticode(path, open_handle)
    }

    fn lookup_tcp_owner(&self, target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        vindex_ar_win32::lookup_tcp_owner(target_ip)
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub receipt_json: String,
    pub ok: bool,
    pub error: Option<&'static str>,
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
    let body = ArReceiptBody {
        vindex_ar_v: 1,
        soc_ar: soc_ar.to_string(),
        ok: false,
        status: "refused".to_string(),
        execution_id: sanitize_field(execution_id, 64),
        agent_id: sanitize_field(agent_id, 16),
        alert_id: sanitize_field(alert_id, 128),
        nonce: String::new(),
        intent_sha256: String::new(),
        path: None,
        sha256: None,
        authenticode: None,
        zone_identifier: None,
        dest_ip: None,
        pid: None,
        image: None,
        signature_status: None,
        signer: None,
        error: Some(reason.to_string()),
    };
    ExecutionOutcome {
        exit_code: 2,
        receipt_json: serialize_receipt(body, hmac_key),
        ok: false,
        error: Some(reason),
    }
}

fn stream_sha256_bounded(file: &mut File) -> Result<String, &'static str> {
    let deadline = Instant::now() + Duration::from_secs(HASH_TIMEOUT_SECS);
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
        if total > MAX_HASH_FILE_BYTES {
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
                "drive_not_fixed" | "reparse_target_mismatch" | "final_path_unavailable" | "path_denied"
            );
            let body = ArReceiptBody {
                vindex_ar_v: 1,
                soc_ar: "hash_file".to_string(),
                ok: false,
                status: if is_refusal { "refused" } else { "error" }.to_string(),
                execution_id: verified.execution_id.clone(),
                agent_id: verified.agent_id.clone(),
                alert_id: alert_id.to_string(),
                nonce: verified.nonce.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                path: Some(canonical_path.to_string()),
                sha256: None,
                authenticode: None,
                zone_identifier: None,
                dest_ip: None,
                pid: None,
                image: None,
                signature_status: None,
                signer: None,
                error: Some(err_code.to_string()),
            };
            return ExecutionOutcome {
                exit_code: if is_refusal { 2 } else { 1 },
                receipt_json: serialize_receipt(body, hmac_key),
                ok: false,
                error: Some(err_code),
            };
        }
    };

    if !final_path.eq_ignore_ascii_case(canonical_path) {
        let body = ArReceiptBody {
            vindex_ar_v: 1,
            soc_ar: "hash_file".to_string(),
            ok: false,
            status: "refused".to_string(),
            execution_id: verified.execution_id.clone(),
            agent_id: verified.agent_id.clone(),
            alert_id: alert_id.to_string(),
            nonce: verified.nonce.clone(),
            intent_sha256: verified.intent_sha256.clone(),
            path: Some(canonical_path.to_string()),
            sha256: None,
            authenticode: None,
            zone_identifier: None,
            dest_ip: None,
            pid: None,
            image: None,
            signature_status: None,
            signer: None,
            error: Some("reparse_target_mismatch".to_string()),
        };
        return ExecutionOutcome {
            exit_code: 2,
            receipt_json: serialize_receipt(body, hmac_key),
            ok: false,
            error: Some("reparse_target_mismatch"),
        };
    }

    let sha256 = match stream_sha256_bounded(&mut file) {
        Ok(digest) => digest,
        Err(err_code) => {
            let body = ArReceiptBody {
                vindex_ar_v: 1,
                soc_ar: "hash_file".to_string(),
                ok: false,
                status: "error".to_string(),
                execution_id: verified.execution_id.clone(),
                agent_id: verified.agent_id.clone(),
                alert_id: alert_id.to_string(),
                nonce: verified.nonce.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                path: Some(canonical_path.to_string()),
                sha256: None,
                authenticode: None,
                zone_identifier: None,
                dest_ip: None,
                pid: None,
                image: None,
                signature_status: None,
                signer: None,
                error: Some(err_code.to_string()),
            };
            return ExecutionOutcome {
                exit_code: 1,
                receipt_json: serialize_receipt(body, hmac_key),
                ok: false,
                error: Some(err_code),
            };
        }
    };

    let auth_info = host.verify_authenticode(canonical_path, Some(&file));
    let zone: Option<ZoneIdentifierReceipt> = host
        .read_zone_identifier(canonical_path)
        .and_then(|raw| parse_zone_identifier(&raw));

    let body = ArReceiptBody {
        vindex_ar_v: 1,
        soc_ar: "hash_file".to_string(),
        ok: true,
        status: "ok".to_string(),
        execution_id: verified.execution_id.clone(),
        agent_id: verified.agent_id.clone(),
        alert_id: alert_id.to_string(),
        nonce: verified.nonce.clone(),
        intent_sha256: verified.intent_sha256.clone(),
        path: Some(canonical_path.to_string()),
        sha256: Some(sha256),
        authenticode: Some(AuthenticodeReceipt::from(auth_info)),
        zone_identifier: zone,
        dest_ip: None,
        pid: None,
        image: None,
        signature_status: None,
        signer: None,
        error: None,
    };
    ExecutionOutcome {
        exit_code: 0,
        receipt_json: serialize_receipt(body, hmac_key),
        ok: true,
        error: None,
    }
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
            let body = ArReceiptBody {
                vindex_ar_v: 1,
                soc_ar: "investigate_ip".to_string(),
                ok: true,
                status: "ok".to_string(),
                execution_id: verified.execution_id.clone(),
                agent_id: verified.agent_id.clone(),
                alert_id: alert_id.to_string(),
                nonce: verified.nonce.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                path: None,
                sha256: None,
                authenticode: None,
                zone_identifier: None,
                dest_ip: Some(dest_ip),
                pid: Some(owner.pid),
                image: Some(sanitize_field(&owner.image_path, 512)),
                signature_status: Some(auth.status.to_string()),
                signer: Some(sanitize_field(&auth.signer_subject, 512)),
                error: None,
            };
            ExecutionOutcome {
                exit_code: 0,
                receipt_json: serialize_receipt(body, hmac_key),
                ok: true,
                error: None,
            }
        }
        Ok(None) => {
            let body = ArReceiptBody {
                vindex_ar_v: 1,
                soc_ar: "investigate_ip".to_string(),
                ok: false,
                status: "error".to_string(),
                execution_id: verified.execution_id.clone(),
                agent_id: verified.agent_id.clone(),
                alert_id: alert_id.to_string(),
                nonce: verified.nonce.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                path: None,
                sha256: None,
                authenticode: None,
                zone_identifier: None,
                dest_ip: Some(dest_ip),
                pid: None,
                image: None,
                signature_status: None,
                signer: None,
                error: Some("no_live_conn".to_string()),
            };
            ExecutionOutcome {
                exit_code: 1,
                receipt_json: serialize_receipt(body, hmac_key),
                ok: false,
                error: Some("no_live_conn"),
            }
        }
        Err(err_code) => {
            let body = ArReceiptBody {
                vindex_ar_v: 1,
                soc_ar: "investigate_ip".to_string(),
                ok: false,
                status: "error".to_string(),
                execution_id: verified.execution_id.clone(),
                agent_id: verified.agent_id.clone(),
                alert_id: alert_id.to_string(),
                nonce: verified.nonce.clone(),
                intent_sha256: verified.intent_sha256.clone(),
                path: None,
                sha256: None,
                authenticode: None,
                zone_identifier: None,
                dest_ip: Some(dest_ip),
                pid: None,
                image: None,
                signature_status: None,
                signer: None,
                error: Some(err_code.to_string()),
            };
            ExecutionOutcome {
                exit_code: 1,
                receipt_json: serialize_receipt(body, hmac_key),
                ok: false,
                error: Some(err_code),
            }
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
        let body = ArReceiptBody {
            vindex_ar_v: 1,
            soc_ar: verified.action.as_str().to_string(),
            ok: true,
            status: "verified".to_string(),
            execution_id: verified.execution_id.clone(),
            agent_id: verified.agent_id.clone(),
            alert_id: echoes.alert_id.clone(),
            nonce: verified.nonce.clone(),
            intent_sha256: verified.intent_sha256.clone(),
            path: match &verified.action {
                CompiledAction::HashFile { canonical_path } => Some(canonical_path.clone()),
                CompiledAction::InvestigateIp { .. } => None,
            },
            sha256: None,
            authenticode: None,
            zone_identifier: None,
            dest_ip: match &verified.action {
                CompiledAction::InvestigateIp { target_ip } => Some(target_ip.to_string()),
                CompiledAction::HashFile { .. } => None,
            },
            pid: None,
            image: None,
            signature_status: None,
            signer: None,
            error: None,
        };
        return ExecutionOutcome {
            exit_code: 0,
            receipt_json: serialize_receipt(body, receipt_key.as_deref()),
            ok: true,
            error: None,
        };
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
    }
}
