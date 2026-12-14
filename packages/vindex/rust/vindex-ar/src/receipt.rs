use crate::collect_posture::PostureSnapshotReceipt;
use crate::iis::{
    HttpSysSslBindingReceipt, HttpSysUrlAclReceipt, IisAppPoolReceipt, IisModuleReceipt,
    IisSiteReceipt,
};
use crate::posture::{
    AutorunReceipt, DefenderStateReceipt, ScheduledTaskReceipt, ServiceReceipt,
    WmiSubscriptionReceipt,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vindex_ar_win32::AuthenticodeInfo;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_RECEIPT_PART_BYTES: usize = 16_384;
pub const MAX_RECEIPT_PARTS: usize = 4;
pub const MAX_RECEIPT_TOTAL_BYTES: usize = MAX_RECEIPT_PART_BYTES * MAX_RECEIPT_PARTS;
pub const MAX_COLLECT_POSTURE_PART_BYTES: usize = 12_288;
pub const MAX_COLLECT_POSTURE_PARTS: usize = 16;
pub const MAX_COLLECT_POSTURE_TOTAL_BYTES: usize =
    MAX_COLLECT_POSTURE_PART_BYTES * MAX_COLLECT_POSTURE_PARTS;
pub const MAX_ZONE_ADS_BYTES: usize = 4_096;
pub const MAX_CMDLINE_LEN: usize = 512;
const MAX_URL_LEN: usize = 512;
const MAX_CMDLINE_SCAN_BYTES: usize = 2_048;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthenticodeReceipt {
    pub status: String,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

impl From<AuthenticodeInfo> for AuthenticodeReceipt {
    fn from(info: AuthenticodeInfo) -> Self {
        Self {
            status: info.status.to_string(),
            signer_subject: sanitize_field(&info.signer_subject, 512),
            issuer: sanitize_field(&info.issuer, 512),
            catalog: info.catalog,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ZoneIdentifierReceipt {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer_url: Option<String>,
}

/// One loaded module record for `inspect_process_modules` (OCSF 5011).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModuleReceipt {
    pub path: String,
    pub name: String,
    pub base_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub signature_status: String,
    pub signature_state_id: u8,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

/// One process node record for `inspect_process_tree_sockets` (OCSF 5015).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProcessNodeReceipt {
    pub pid: u32,
    pub ppid: u32,
    pub depth: i8,
    pub relation: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_time_100ns: Option<u64>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cmd_line: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_sid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub integrity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity_id: Option<u8>,
}

/// One live TCP/UDP socket record for `inspect_process_tree_sockets` (OCSF 5012).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SocketReceipt {
    pub pid: u32,
    pub protocol: String,
    pub ip_version: u8,
    pub local_ip: String,
    pub local_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    pub state: String,
    pub state_id: u8,
    pub direction_id: u8,
}

/// One IOC hit returned by `hunt_ioc` (OCSF 6007).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HuntHitReceipt {
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subtype: String,
    pub location: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Per-root coverage accounting for `hunt_ioc` (F4: makes truncation/deadline/skips explicit).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HuntRootCoverageReceipt {
    pub root: String,
    pub priority: u8,
    pub files_discovered: usize,
    pub files_scanned: usize,
    pub files_hashed: usize,
    pub files_skipped: usize,
    pub hits: usize,
    pub truncated: bool,
    pub deadline_reached: bool,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArReceiptBody {
    pub vindex_ar_v: u8,
    pub soc_ar: String,
    pub ok: bool,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub execution_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub alert_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub intent_sha256: String,
    pub part_index: u8,
    pub part_count: u8,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ocsf_class_uids: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<AuthenticodeReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_identifier: Option<ZoneIdentifierReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create_time_100ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules: Option<Vec<ModuleReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_modules: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes: Option<Vec<ProcessNodeReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockets: Option<Vec<SocketReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockets_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clean: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_reached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncation_reasons: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roots_discovered: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roots_completed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_coverage: Option<Vec<HuntRootCoverageReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_processes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_persistence: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashed_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hits: Option<Vec<HuntHitReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_microsoft_signed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tasks: Option<Vec<ScheduledTaskReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autoruns: Option<Vec<AutorunReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wmi_subscriptions: Option<Vec<WmiSubscriptionReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defender: Option<DefenderStateReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wmi_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_signed_modules: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sites: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iis_installed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iis_modules: Option<Vec<IisModuleReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_pools: Option<Vec<IisAppPoolReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sites: Option<Vec<IisSiteReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_acls: Option<Vec<HttpSysUrlAclReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl_bindings: Option<Vec<HttpSysSslBindingReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listeners: Option<Vec<SocketReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posture_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posture_snapshot: Option<PostureSnapshotReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ReceiptMeta {
    pub execution_id: String,
    pub agent_id: String,
    pub alert_id: String,
    pub nonce: String,
    pub intent_sha256: String,
}

impl ArReceiptBody {
    pub fn base(soc_ar: &str, ok: bool, status: &str, meta: ReceiptMeta) -> Self {
        Self {
            vindex_ar_v: 1,
            soc_ar: soc_ar.to_string(),
            ok,
            status: status.to_string(),
            execution_id: meta.execution_id,
            agent_id: meta.agent_id,
            alert_id: meta.alert_id,
            nonce: meta.nonce,
            intent_sha256: meta.intent_sha256,
            part_index: 0,
            part_count: 1,
            ocsf_class_uids: Vec::new(),
            path: None,
            sha256: None,
            authenticode: None,
            zone_identifier: None,
            dest_ip: None,
            pid: None,
            image: None,
            signature_status: None,
            signer: None,
            create_time_100ns: None,
            modules: None,
            total_modules: None,
            modules_truncated: None,
            max_depth: None,
            processes: None,
            processes_truncated: None,
            sockets: None,
            sockets_truncated: None,
            os: None,
            hit_count: None,
            clean: None,
            scan_truncated: None,
            deadline_reached: None,
            truncation_reasons: None,
            skipped_scopes: None,
            skipped_count: None,
            roots_discovered: None,
            roots_completed: None,
            root_coverage: None,
            checked_scopes: None,
            scanned_processes: None,
            scanned_persistence: None,
            scanned_files: None,
            hashed_files: None,
            hits: None,
            scope: None,
            include_microsoft_signed: None,
            tasks: None,
            services: None,
            autoruns: None,
            wmi_subscriptions: None,
            defender: None,
            wmi_error: None,
            include_signed_modules: None,
            max_sites: None,
            iis_installed: None,
            config_error: None,
            iis_modules: None,
            app_pools: None,
            sites: None,
            url_acls: None,
            ssl_bindings: None,
            listeners: None,
            posture_truncated: None,
            elapsed_ms: None,
            posture_snapshot: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SignedArReceipt {
    #[serde(flatten)]
    pub body: ArReceiptBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_hmac: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ChunkedReceiptPartBody {
    vindex_ar_v: u8,
    soc_ar: String,
    ok: bool,
    status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    execution_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    agent_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    alert_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    nonce: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    intent_sha256: String,
    part_index: u8,
    part_count: u8,
    payload_sha256: String,
    payload_chunk_b64: String,
}

#[derive(Debug, Clone, Serialize)]
struct SignedChunkedReceiptPart {
    #[serde(flatten)]
    body: ChunkedReceiptPartBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_hmac: Option<String>,
}

pub fn sanitize_field(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn strip_authority_userinfo(rest: &str) -> (&str, &str) {
    let (authority, tail) = match rest.find(['/', '\\']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host_only = authority.rsplit('@').next().unwrap_or(authority);
    (host_only, tail)
}

/// Strip URL userinfo (`user:pass@`) and query/fragment tokens from `Zone.Identifier` URLs
/// to avoid exfiltrating bearer tokens or signed download SAS secrets in telemetry.
pub fn redact_zone_url(raw: &str) -> Option<String> {
    // Strip control characters up to the ADS cap BEFORE redacting so an overlong
    // userinfo token (> MAX_URL_LEN) cannot push `@` past the truncation cutoff.
    let clean = sanitize_field(raw.trim(), MAX_ZONE_ADS_BYTES);
    if clean.is_empty() {
        return None;
    }
    let without_query = clean.split(['?', '#']).next().unwrap_or("");
    if without_query.is_empty() {
        return None;
    }
    let (prefix, rest) = if let Some(scheme_pos) = without_query.find("://") {
        (
            &without_query[..scheme_pos + 3],
            &without_query[scheme_pos + 3..],
        )
    } else if let Some(after_slashes) = without_query.strip_prefix("//") {
        ("//", after_slashes)
    } else {
        ("", without_query)
    };
    let (host_only, tail) = strip_authority_userinfo(rest);
    if host_only.is_empty() && tail.is_empty() {
        return None;
    }
    let mut rebuilt = String::with_capacity(prefix.len() + host_only.len() + tail.len());
    rebuilt.push_str(prefix);
    rebuilt.push_str(host_only);
    rebuilt.push_str(tail);
    let bounded = sanitize_field(&rebuilt, MAX_URL_LEN);
    if bounded.is_empty() {
        None
    } else {
        Some(bounded)
    }
}

const NEXT_TOKEN_SECRET_FLAGS: &[&str] = &[
    "-p",
    "-pw",
    "-pwd",
    "-pass",
    "-password",
    "/p",
    "/pw",
    "/pwd",
    "/pass",
    "/password",
    "/rp",
    "--password",
    "--passwd",
    "--pass",
    "--secret",
    "--token",
    "--api-key",
    "--apikey",
    "--access-key",
    "--client-secret",
    "--auth",
    "-credential",
    "-apikey",
    "-token",
    "-secret",
    "bearer",
    "basic",
    "authorization:",
];

const INLINE_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "access-key",
    "client_secret",
    "client-secret",
    "connectionstring",
    "authorization",
    "bearer",
    "basic",
    "sas",
    "sig",
    "p",
];

const INLINE_SECRET_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "access-key",
    "private_key",
    "private-key",
    "client_secret",
    "client-secret",
    "decryptionkey",
    "validationkey",
    "connectionstring",
    "credential",
    "pgpass",
    "auth_key",
    "signing_key",
    "master_key",
];

fn is_sensitive_key_name(norm_key: &str) -> bool {
    if INLINE_SECRET_KEYS.contains(&norm_key) {
        return true;
    }
    if INLINE_SECRET_SUBSTRINGS.iter().any(|s| norm_key.contains(s)) {
        return true;
    }
    norm_key.ends_with("_key")
        || norm_key.ends_with("-key")
        || norm_key.ends_with("_pwd")
        || norm_key.ends_with("-pwd")
        || norm_key.ends_with("_pass")
        || norm_key.ends_with("-pass")
}

fn looks_like_standalone_secret(tok: &str) -> bool {
    let trimmed = tok.trim_matches(['"', '\'', ';', ',']);
    if (trimmed.starts_with("AKIA") || trimmed.starts_with("ASIA"))
        && trimmed
            .as_bytes()
            .get(..20)
            .is_some_and(|p| p.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    {
        return true;
    }
    if trimmed.starts_with("ghp_")
        || trimmed.starts_with("gho_")
        || trimmed.starts_with("github_pat_")
        || trimmed.starts_with("glpat-")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("xoxp-")
        || trimmed.starts_with("xoxa-")
        || trimmed.starts_with("sk-live-")
        || trimmed.starts_with("sk_live_")
        || trimmed.starts_with("AIza")
    {
        return trimmed.len() >= 16;
    }
    if trimmed.starts_with("eyJ") && trimmed.len() >= 24 && trimmed.matches('.').count() >= 2 {
        return true;
    }
    false
}

fn redact_single_token(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("ldap://")
        || lower.starts_with("ldaps://")
    {
        if tok.contains('@') || tok.contains('?') || tok.contains('#') {
            return redact_zone_url(tok).unwrap_or_else(|| "[REDACTED]".to_string());
        }
        return tok.to_string();
    }
    if let Some(sep_idx) = tok.find(['=', ':']) {
        let key_part = &tok[..sep_idx];
        let val_part = &tok[sep_idx + 1..];
        let norm_key = key_part
            .trim_start_matches(['-', '/', '"', '\''])
            .to_ascii_lowercase();
        if is_sensitive_key_name(&norm_key) || looks_like_standalone_secret(val_part) {
            let sep = &tok[sep_idx..sep_idx + 1];
            return format!("{key_part}{sep}[REDACTED]");
        }
    }
    if looks_like_standalone_secret(tok) {
        return "[REDACTED]".to_string();
    }
    tok.to_string()
}

/// Redact credential-like command-line arguments, env assignments (`*SECRET*`, `*TOKEN*`,
/// `*PASSWORD*`, `*KEY*`), known credential prefixes, and secret URL userinfo/query strings,
/// capping to [`MAX_CMDLINE_LEN`] bytes.
pub fn redact_cmdline(raw: &str) -> String {
    redact_secret_text(raw, MAX_CMDLINE_LEN)
}

/// Redact secrets across arbitrary line/command text and bound output to `max_len` bytes.
pub fn redact_secret_text(raw: &str, max_len: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("PRIVATE KEY-----") {
        return "[REDACTED_PRIVATE_KEY]".to_string();
    }
    let clean = sanitize_field(trimmed, MAX_CMDLINE_SCAN_BYTES);
    if clean.is_empty() {
        return String::new();
    }
    let mut out_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    for tok in clean.split_whitespace() {
        let lower = tok.trim_matches(['"', '\'']).to_ascii_lowercase();
        if redact_next {
            if matches!(lower.as_str(), "bearer" | "basic" | "digest" | "token") {
                out_tokens.push(tok.to_string());
                continue;
            }
            out_tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if NEXT_TOKEN_SECRET_FLAGS.contains(&lower.as_str()) {
            out_tokens.push(tok.to_string());
            redact_next = true;
            continue;
        }
        out_tokens.push(redact_single_token(tok));
    }
    sanitize_field(&out_tokens.join(" "), max_len)
}

pub fn parse_zone_identifier(raw: &str) -> Option<ZoneIdentifierReceipt> {
    let bounded = if raw.len() > MAX_ZONE_ADS_BYTES {
        let mut end = MAX_ZONE_ADS_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let mut in_zone_transfer = false;
    let mut zone_id: Option<u8> = None;
    let mut host_url: Option<String> = None;
    let mut referrer_url: Option<String> = None;

    for line in bounded.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_zone_transfer = trimmed.eq_ignore_ascii_case("[ZoneTransfer]");
            continue;
        }
        if !in_zone_transfer {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("ZoneId") {
            if let Ok(z) = val.parse::<u8>() {
                if z <= 4 {
                    zone_id = Some(z);
                }
            }
        } else if key.eq_ignore_ascii_case("HostUrl") {
            host_url = redact_zone_url(val);
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            referrer_url = redact_zone_url(val);
        }
    }

    if zone_id.is_none() && host_url.is_none() && referrer_url.is_none() {
        None
    } else {
        Some(ZoneIdentifierReceipt {
            zone_id,
            host_url,
            referrer_url,
        })
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn compute_hmac_hex(canonical_body: &str, hmac_key: Option<&[u8; 32]>) -> Option<String> {
    hmac_key.and_then(|key| {
        let mut mac = HmacSha256::new_from_slice(key).ok()?;
        mac.update(canonical_body.as_bytes());
        Some(hex_lower(&mac.finalize().into_bytes()))
    })
}

fn encode_canonical<T: Serialize>(value: &T) -> Option<String> {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| serde_json::to_string(&v).ok())
}

fn signed_oversized_fallback(body: &ArReceiptBody, hmac_key: Option<&[u8; 32]>) -> String {
    let mut err_body = ArReceiptBody::base(
        &body.soc_ar,
        false,
        "error",
        ReceiptMeta {
            execution_id: body.execution_id.clone(),
            agent_id: body.agent_id.clone(),
            alert_id: body.alert_id.clone(),
            nonce: body.nonce.clone(),
            intent_sha256: body.intent_sha256.clone(),
        },
    );
    err_body.error = Some("receipt_oversized".to_string());
    let Some(canonical_body) = encode_canonical(&err_body) else {
        return r#"{"error":"receipt_oversized","ok":false,"part_count":1,"part_index":0,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string();
    };
    let receipt_hmac = compute_hmac_hex(&canonical_body, hmac_key);
    let signed = SignedArReceipt {
        body: err_body,
        receipt_hmac,
    };
    let encoded = encode_canonical(&signed).unwrap_or(canonical_body);
    if encoded.len() > MAX_RECEIPT_PART_BYTES {
        r#"{"error":"receipt_oversized","ok":false,"part_count":1,"part_index":0,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string()
    } else {
        encoded
    }
}

/// Maximum raw canonical JSON payload bytes that fit across `max_parts` chunks
/// for a given envelope header overhead and per-part byte ceiling.
pub fn max_chunked_payload_bytes_with_limits(
    body: &ArReceiptBody,
    has_hmac: bool,
    max_part_bytes: usize,
    max_parts: usize,
) -> usize {
    let parts_cap = max_parts.clamp(1, MAX_COLLECT_POSTURE_PARTS);
    let total_cap = max_part_bytes.saturating_mul(parts_cap);
    let probe_body = ChunkedReceiptPartBody {
        vindex_ar_v: body.vindex_ar_v,
        soc_ar: body.soc_ar.clone(),
        ok: body.ok,
        status: body.status.clone(),
        execution_id: body.execution_id.clone(),
        agent_id: body.agent_id.clone(),
        alert_id: body.alert_id.clone(),
        nonce: body.nonce.clone(),
        intent_sha256: body.intent_sha256.clone(),
        part_index: (parts_cap - 1) as u8,
        part_count: parts_cap as u8,
        payload_sha256: "0".repeat(64),
        payload_chunk_b64: String::new(),
    };
    let probe_signed = SignedChunkedReceiptPart {
        body: probe_body,
        receipt_hmac: if has_hmac {
            Some("0".repeat(64))
        } else {
            None
        },
    };
    let Some(probe_encoded) = encode_canonical(&probe_signed) else {
        return 0;
    };
    let overhead = probe_encoded.len();
    if overhead + 4 >= max_part_bytes {
        return 0;
    }
    let avail_b64 = max_part_bytes - overhead;
    let raw_per_part = (avail_b64 / 4) * 3;
    raw_per_part.saturating_mul(parts_cap).min(total_cap)
}

/// Maximum raw canonical JSON payload bytes that fit across `MAX_RECEIPT_PARTS` chunks
/// for a given envelope header overhead and per-part byte ceiling.
pub fn max_chunked_payload_bytes(
    body: &ArReceiptBody,
    has_hmac: bool,
    max_part_bytes: usize,
) -> usize {
    max_chunked_payload_bytes_with_limits(body, has_hmac, max_part_bytes, MAX_RECEIPT_PARTS)
        .min(MAX_RECEIPT_TOTAL_BYTES)
}

/// Serialize one receipt into `1..=max_parts` HMAC-signed JSON lines, each strictly
/// `<= max_part_bytes`.
pub fn serialize_receipt_parts_with_limits(
    mut body: ArReceiptBody,
    hmac_key: Option<&[u8; 32]>,
    max_part_bytes: usize,
    max_parts: usize,
) -> Vec<String> {
    let part_cap = max_part_bytes.min(MAX_RECEIPT_PART_BYTES);
    let parts_cap = max_parts.clamp(1, MAX_COLLECT_POSTURE_PARTS);
    let total_cap = part_cap.saturating_mul(parts_cap);
    body.part_index = 0;
    body.part_count = 1;

    let Some(canonical_body) = encode_canonical(&body) else {
        return vec![r#"{"error":"receipt_encode_failed","ok":false,"part_count":1,"part_index":0,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string()];
    };
    let single_hmac = compute_hmac_hex(&canonical_body, hmac_key);
    let signed = SignedArReceipt {
        body: body.clone(),
        receipt_hmac: single_hmac,
    };
    let single_encoded = encode_canonical(&signed).unwrap_or_else(|| canonical_body.clone());
    if single_encoded.len() <= part_cap {
        return vec![single_encoded];
    }

    let payload_bytes = canonical_body.as_bytes();
    let max_raw_total =
        max_chunked_payload_bytes_with_limits(&body, hmac_key.is_some(), part_cap, parts_cap);
    if max_raw_total == 0 || payload_bytes.len() > max_raw_total {
        return vec![signed_oversized_fallback(&body, hmac_key)];
    }

    let raw_per_part = max_raw_total / parts_cap;
    if raw_per_part == 0 {
        return vec![signed_oversized_fallback(&body, hmac_key)];
    }
    let chunks: Vec<&[u8]> = payload_bytes.chunks(raw_per_part).collect();
    if chunks.len() < 2 || chunks.len() > parts_cap {
        return vec![signed_oversized_fallback(&body, hmac_key)];
    }

    let payload_sha256 = hex_lower(&Sha256::digest(payload_bytes));
    let part_count = chunks.len() as u8;
    let mut lines = Vec::with_capacity(chunks.len());
    let mut total_wire_bytes: usize = 0;

    for (idx, chunk) in chunks.iter().enumerate() {
        let part_body = ChunkedReceiptPartBody {
            vindex_ar_v: body.vindex_ar_v,
            soc_ar: body.soc_ar.clone(),
            ok: body.ok,
            status: body.status.clone(),
            execution_id: body.execution_id.clone(),
            agent_id: body.agent_id.clone(),
            alert_id: body.alert_id.clone(),
            nonce: body.nonce.clone(),
            intent_sha256: body.intent_sha256.clone(),
            part_index: idx as u8,
            part_count,
            payload_sha256: payload_sha256.clone(),
            payload_chunk_b64: BASE64.encode(chunk),
        };
        let Some(part_canonical) = encode_canonical(&part_body) else {
            return vec![signed_oversized_fallback(&body, hmac_key)];
        };
        let part_hmac = compute_hmac_hex(&part_canonical, hmac_key);
        let part_signed = SignedChunkedReceiptPart {
            body: part_body,
            receipt_hmac: part_hmac,
        };
        let Some(part_encoded) = encode_canonical(&part_signed) else {
            return vec![signed_oversized_fallback(&body, hmac_key)];
        };
        total_wire_bytes = total_wire_bytes.saturating_add(part_encoded.len());
        if part_encoded.len() > part_cap || total_wire_bytes > total_cap {
            return vec![signed_oversized_fallback(&body, hmac_key)];
        }
        lines.push(part_encoded);
    }

    lines
}

/// Serialize one receipt into `1..=4` HMAC-signed JSON lines, each strictly
/// `<= max_part_bytes` (capped at `MAX_RECEIPT_PART_BYTES = 16 KiB` and
/// `MAX_RECEIPT_TOTAL_BYTES = 64 KiB` across `MAX_RECEIPT_PARTS = 4` parts).
pub fn serialize_receipt_parts_bounded(
    body: ArReceiptBody,
    hmac_key: Option<&[u8; 32]>,
    max_part_bytes: usize,
) -> Vec<String> {
    serialize_receipt_parts_with_limits(body, hmac_key, max_part_bytes, MAX_RECEIPT_PARTS)
}

pub fn serialize_receipt_parts(body: ArReceiptBody, hmac_key: Option<&[u8; 32]>) -> Vec<String> {
    serialize_receipt_parts_bounded(body, hmac_key, MAX_RECEIPT_PART_BYTES)
}

pub fn serialize_receipt(body: ArReceiptBody, hmac_key: Option<&[u8; 32]>) -> String {
    serialize_receipt_parts(body, hmac_key).join("\n")
}
