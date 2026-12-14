use crate::client_keys::LocalAgentIdentity;
use crate::nonce::{replay_digest, NonceStore};
use crate::pinned_keys::{ct_str_eq, lookup_pinned_key, PinnedKey};
use crate::target::{
    validate_collect_posture_target, validate_hash_file_target, validate_hunt_ioc_target,
    validate_inspect_iis_target, validate_inspect_process_modules_target,
    validate_inspect_process_tree_sockets_target, validate_inventory_persistence_target,
    validate_investigate_ip_target, CollectPostureTarget, HuntQuery, InspectIisTarget,
    InventoryPersistenceTarget,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub const INTENT_VERSION: i64 = 1;
pub const INTENT_DOMAIN: &str = "vindex-ar-intent-v1";
pub const MAX_DIAGNOSTIC_INTENT_TTL_SECONDS: i64 = 300;
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 60;
pub const NONCE_RETENTION_GRACE_SECONDS: i64 = 300;

/// Closed compiled read-only action set (`hash_file`, `investigate_ip`,
/// `inspect_process_modules`, `inspect_process_tree_sockets`, `hunt_ioc`,
/// `inventory_persistence`, `inspect_iis_and_httpsys`).
/// Zero shell interpreters, zero dynamic/arbitrary queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledAction {
    HashFile { canonical_path: String },
    InvestigateIp { target_ip: IpAddr },
    InspectProcessModules { pid: u32, create_time_100ns: u64 },
    InspectProcessTreeSockets { pid: u32, max_depth: u8 },
    HuntIoc(HuntQuery),
    InventoryPersistence(InventoryPersistenceTarget),
    InspectIisAndHttpSys(InspectIisTarget),
    CollectPosture(CollectPostureTarget),
}

impl CompiledAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HashFile { .. } => "hash_file",
            Self::InvestigateIp { .. } => "investigate_ip",
            Self::InspectProcessModules { .. } => "inspect_process_modules",
            Self::InspectProcessTreeSockets { .. } => "inspect_process_tree_sockets",
            Self::HuntIoc(_) => "hunt_ioc",
            Self::InventoryPersistence(_) => "inventory_persistence",
            Self::InspectIisAndHttpSys(_) => "inspect_iis_and_httpsys",
            Self::CollectPosture(_) => "collect_posture",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawArIntent {
    pub v: i64,
    pub action: String,
    pub op: String,
    pub target: String,
    pub tenant_uuid: String,
    pub wazuh_instance_id: String,
    pub enrollment_ref: String,
    pub agent_id: String,
    pub execution_id: String,
    pub dispatch_lease_ref: String,
    pub expected_state: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub ttl_seconds: i64,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Default)]
pub struct OuterEchoes {
    pub alert_id: String,
    pub agent_id: Option<String>,
    pub execution_id: Option<String>,
    pub tenant_uuid: Option<String>,
    pub wazuh_instance_id: Option<String>,
    pub enrollment_ref: Option<String>,
    pub action: Option<String>,
    pub target_path: Option<String>,
    pub dest_ip: Option<String>,
    pub srcip: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedIntent {
    pub action: CompiledAction,
    pub target: String,
    pub tenant_uuid: String,
    pub wazuh_instance_id: String,
    pub enrollment_ref: String,
    pub agent_id: String,
    pub execution_id: String,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: String,
    pub intent_sha256: String,
}

fn is_canonical_lower_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, ch) in b.iter().enumerate() {
        let is_hyphen = matches!(i, 8 | 13 | 18 | 23);
        if is_hyphen {
            if *ch != b'-' {
                return false;
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(ch)) {
            return false;
        }
    }
    true
}

fn is_valid_instance_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn is_valid_sha256_ref(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_valid_agent_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 6
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().unwrap_or(0) != 0
}

fn is_valid_nonce(s: &str) -> bool {
    (32..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_valid_key_id(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("ed25519:") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Exact byte-for-byte match with `core/ar_signing.py:canonical_intent_bytes`.
pub fn canonical_intent_bytes(intent: &RawArIntent) -> Vec<u8> {
    let joined = format!(
        "{domain}\n\
         action={action}\n\
         agent_id={agent_id}\n\
         dispatch_lease_ref={lease}\n\
         enrollment_ref={enrollment}\n\
         execution_id={exec_id}\n\
         expected_state={expected}\n\
         expires_at={expires}\n\
         issued_at={issued}\n\
         key_id={key_id}\n\
         nonce={nonce}\n\
         op={op}\n\
         target={target}\n\
         tenant_uuid={tenant}\n\
         ttl_seconds={ttl}\n\
         wazuh_instance_id={manager}",
        domain = INTENT_DOMAIN,
        action = intent.action,
        agent_id = intent.agent_id,
        lease = intent.dispatch_lease_ref,
        enrollment = intent.enrollment_ref,
        exec_id = intent.execution_id,
        expected = intent.expected_state,
        expires = intent.expires_at,
        issued = intent.issued_at,
        key_id = intent.key_id,
        nonce = intent.nonce,
        op = intent.op,
        target = intent.target,
        tenant = intent.tenant_uuid,
        ttl = intent.ttl_seconds,
        manager = intent.wazuh_instance_id,
    );
    joined.into_bytes()
}

fn verify_outer_echoes(intent: &RawArIntent, echoes: &OuterEchoes) -> Result<(), &'static str> {
    let checks: &[(&Option<String>, &str)] = &[
        (&echoes.execution_id, &intent.execution_id),
        (&echoes.agent_id, &intent.agent_id),
        (&echoes.tenant_uuid, &intent.tenant_uuid),
        (&echoes.wazuh_instance_id, &intent.wazuh_instance_id),
        (&echoes.enrollment_ref, &intent.enrollment_ref),
        (&echoes.action, &intent.action),
    ];
    for (outer, signed) in checks {
        if let Some(val) = outer {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !ct_str_eq(trimmed, signed) {
                return Err("outer_field_mismatch");
            }
        }
    }
    match intent.action.as_str() {
        "hash_file" => {
            if let Some(val) = &echoes.target_path {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !ct_str_eq(trimmed, &intent.target) {
                    return Err("outer_field_mismatch");
                }
            }
        }
        "investigate_ip" => {
            for val in [&echoes.dest_ip, &echoes.srcip].into_iter().flatten() {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !ct_str_eq(trimmed, &intent.target) {
                    return Err("outer_field_mismatch");
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Fail-closed verification of an `ar-intent:v1` envelope against:
/// 1. Closed schema, compiled `Action` enum, strict target validator, and outer echoes.
/// 2. Wall-clock validity bounds (`issued_at`, `expires_at`, skew <= 60s).
/// 3. RFC 8032 strict Ed25519 signature against pinned `.rdata` keys.
/// 4. Local `client.keys` `agent_id` + `incarnation_ref` binding.
/// 5. Atomic persistent replay nonce claim.
pub fn verify_intent(
    raw: &RawArIntent,
    echoes: &OuterEchoes,
    pinned_keys: &[PinnedKey],
    local_identity: &LocalAgentIdentity,
    nonce_store: &mut dyn NonceStore,
    now_unix: i64,
) -> Result<VerifiedIntent, &'static str> {
    if raw.sig.trim().is_empty() {
        return Err("unsigned_intent");
    }
    if raw.v != INTENT_VERSION {
        return Err("invalid_version");
    }
    if raw.op != "run" {
        return Err("invalid_op");
    }
    if raw.ttl_seconds != 0 {
        return Err("invalid_ttl");
    }
    if !raw.dispatch_lease_ref.is_empty() {
        return Err("invalid_lease");
    }
    if !raw.expected_state.is_empty() {
        return Err("unexpected_expected_state");
    }

    let compiled_action = match raw.action.as_str() {
        "hash_file" => {
            validate_hash_file_target(&raw.target)?;
            CompiledAction::HashFile {
                canonical_path: raw.target.clone(),
            }
        }
        "investigate_ip" => {
            let ip = validate_investigate_ip_target(&raw.target)?;
            CompiledAction::InvestigateIp { target_ip: ip }
        }
        "inspect_process_modules" => {
            let (pid, create_time_100ns) = validate_inspect_process_modules_target(&raw.target)?;
            CompiledAction::InspectProcessModules {
                pid,
                create_time_100ns,
            }
        }
        "inspect_process_tree_sockets" => {
            let (pid, max_depth) = validate_inspect_process_tree_sockets_target(&raw.target)?;
            CompiledAction::InspectProcessTreeSockets { pid, max_depth }
        }
        "hunt_ioc" => {
            let query = validate_hunt_ioc_target(&raw.target)?;
            CompiledAction::HuntIoc(query)
        }
        "inventory_persistence" => {
            let target = validate_inventory_persistence_target(&raw.target)?;
            CompiledAction::InventoryPersistence(target)
        }
        "inspect_iis_and_httpsys" => {
            let target = validate_inspect_iis_target(&raw.target)?;
            CompiledAction::InspectIisAndHttpSys(target)
        }
        "collect_posture" => {
            let target = validate_collect_posture_target(&raw.target)?;
            CompiledAction::CollectPosture(target)
        }
        _ => return Err("unsupported_action"),
    };

    if !is_canonical_lower_uuid(&raw.tenant_uuid) {
        return Err("invalid_tenant_uuid");
    }
    if !is_valid_instance_id(&raw.wazuh_instance_id) {
        return Err("invalid_wazuh_instance_id");
    }
    if !is_valid_sha256_ref(&raw.enrollment_ref) {
        return Err("invalid_enrollment_ref");
    }
    if !is_valid_agent_id(&raw.agent_id) {
        return Err("invalid_agent_id");
    }
    if !is_canonical_lower_uuid(&raw.execution_id) {
        return Err("invalid_execution_id");
    }
    if !is_valid_nonce(&raw.nonce) {
        return Err("invalid_nonce");
    }
    if !is_valid_key_id(&raw.key_id) {
        return Err("invalid_key_id");
    }
    if raw.issued_at <= 0
        || raw.expires_at <= raw.issued_at
        || (raw.expires_at - raw.issued_at) > MAX_DIAGNOSTIC_INTENT_TTL_SECONDS
    {
        return Err("invalid_timestamps");
    }

    verify_outer_echoes(raw, echoes)?;

    if raw.issued_at > now_unix.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        return Err("intent_not_yet_valid");
    }
    if now_unix > raw.expires_at {
        return Err("intent_expired");
    }

    // Verify Ed25519 signature BEFORE mutating the replay nonce store.
    let pinned = lookup_pinned_key(pinned_keys, &raw.key_id)?;
    let sig_bytes = BASE64
        .decode(raw.sig.trim().as_bytes())
        .map_err(|_| "bad_signature")?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "bad_signature")?;
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key =
        VerifyingKey::from_bytes(&pinned.raw_pubkey).map_err(|_| "bad_signature")?;
    let msg_bytes = canonical_intent_bytes(raw);
    verifying_key
        .verify_strict(&msg_bytes, &signature)
        .map_err(|_| "bad_signature")?;

    // Verify host enrollment binding from local client.keys (eliminates sidecar secrets).
    if !ct_str_eq(&local_identity.agent_id, &raw.agent_id) {
        return Err("incarnation_mismatch");
    }
    let expected_incarnation =
        local_identity.compute_incarnation_ref(&raw.tenant_uuid, &raw.wazuh_instance_id)?;
    if !ct_str_eq(&expected_incarnation, &raw.enrollment_ref) {
        return Err("incarnation_mismatch");
    }

    // Claim persistent replay nonce strictly after signature + incarnation succeed.
    let digest = replay_digest(&raw.action, &raw.op, &raw.key_id, &raw.nonce);
    let keep_until = raw.expires_at.saturating_add(NONCE_RETENTION_GRACE_SECONDS);
    nonce_store.claim(digest, keep_until, now_unix)?;

    let intent_hash_bytes = Sha256::digest(&msg_bytes);
    let mut intent_sha256 = String::with_capacity(64);
    for b in intent_hash_bytes {
        use std::fmt::Write as _;
        let _ = write!(intent_sha256, "{b:02x}");
    }

    Ok(VerifiedIntent {
        action: compiled_action,
        target: raw.target.clone(),
        tenant_uuid: raw.tenant_uuid.clone(),
        wazuh_instance_id: raw.wazuh_instance_id.clone(),
        enrollment_ref: raw.enrollment_ref.clone(),
        agent_id: raw.agent_id.clone(),
        execution_id: raw.execution_id.clone(),
        nonce: raw.nonce.clone(),
        issued_at: raw.issued_at,
        expires_at: raw.expires_at,
        key_id: raw.key_id.clone(),
        intent_sha256,
    })
}
