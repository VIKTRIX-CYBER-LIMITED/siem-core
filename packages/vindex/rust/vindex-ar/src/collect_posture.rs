//! Signed, hash-gated host posture inventory (`collect_posture`, RUST-INV0).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]` via crate root). Collects ONLY what
//! `syscollector` and event streams miss:
//! - `services` (+ `Parameters\ServiceDll`),
//! - `listening_ports` (TCP LISTEN + non-ephemeral or unsigned UDP BOUND with owning image),
//! - `autoruns` (`HKLM` + loaded `HKU` `Run`/`RunOnce`/`Policies\Explorer\Run`).
//!
//! Each row is enriched with SHA-256 + WinVerifyTrust X.500 signer backed by `pe_sig_cache.v1`.
//!
//! When every requested kind's canonical `content_sha256` matches the signed `known_*_sha256`
//! in the intent target, emits a single `< 500 B` HMAC-signed `status="unchanged"` heartbeat
//! receipt with zero row serialization. Multi-part snapshots are capped strictly at `<= 12 KiB`
//! per NDJSON line (`16 x 12 KiB` ceiling) well under Wazuh's `65,536 B` `OS_MAXSTR`.

use crate::envelope::VerifiedIntent;
use crate::inspect::authenticode_state_id;
use crate::pe_cache::{PeCacheEntry, PeSigCache};
use crate::receipt::{
    max_chunked_payload_bytes_with_limits, redact_secret_text, sanitize_field,
    serialize_receipt_parts_with_limits, ArReceiptBody, MAX_COLLECT_POSTURE_PARTS,
    MAX_COLLECT_POSTURE_PART_BYTES,
};
use crate::target::CollectPostureTarget;
use crate::{stream_sha256_bounded, verified_body, EndpointHost, ExecutionOutcome};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Seek, SeekFrom};
use std::time::{Duration, Instant};
use vindex_ar_win32::{
    extract_windows_binary_path, is_unc_path, map_signature_state_id, PostureAutorunRaw,
    PosturePortRaw, PostureServiceRaw,
};

pub const COLLECT_POSTURE_DEADLINE_SECS: u64 = 25;
pub const MAX_POSTURE_HASH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ENRICHED_BINARIES: usize = 768;
const EPHEMERAL_UDP_PORT_START: u16 = 49_152;
const FIELD_SEP: u8 = 0x1F;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompactBinaryReceipt {
    pub p: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h: Option<String>,
    pub st: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub si: Option<u16>,
    #[serde(skip_serializing_if = "is_false")]
    pub c: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompactServiceReceipt {
    pub n: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dn: String,
    pub s: String,
    pub st: String,
    pub t: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub u: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub d: Option<u16>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub img: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompactPortReceipt {
    pub pr: String,
    pub a: String,
    pub pt: u16,
    pub s: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b: Option<u16>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CompactAutorunReceipt {
    pub cat: String,
    pub loc: String,
    pub n: String,
    pub v: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b: Option<u16>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PostureSnapshotReceipt {
    pub hashes: BTreeMap<String, String>,
    pub counts: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unchanged_kinds: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<CompactBinaryReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<CompactServiceReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listening_ports: Option<Vec<CompactPortReceipt>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autoruns: Option<Vec<CompactAutorunReceipt>>,
    pub cache_hits: usize,
    pub cache_misses: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedBinary {
    path: String,
    sha256: Option<String>,
    sig_state_id: u8,
    signer_subject: String,
    catalog: bool,
}

struct PostureEnricher<'a> {
    host: &'a dyn EndpointHost,
    pe_cache: &'a mut PeSigCache,
    now_unix: i64,
    deadline: Instant,
    memo: BTreeMap<String, ResolvedBinary>,
    cache_hits: usize,
    cache_misses: usize,
    truncated: bool,
}

impl<'a> PostureEnricher<'a> {
    fn new(
        host: &'a dyn EndpointHost,
        pe_cache: &'a mut PeSigCache,
        now_unix: i64,
        deadline: Instant,
    ) -> Self {
        Self {
            host,
            pe_cache,
            now_unix,
            deadline,
            memo: BTreeMap::new(),
            cache_hits: 0,
            cache_misses: 0,
            truncated: false,
        }
    }

    fn enrich(&mut self, raw_spec: &str) -> Option<ResolvedBinary> {
        let trimmed = raw_spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        if is_unc_path(trimmed) {
            return Some(ResolvedBinary {
                path: sanitize_field(trimmed, 384),
                sha256: None,
                sig_state_id: map_signature_state_id("unc_path_unverified"),
                signer_subject: String::new(),
                catalog: false,
            });
        }
        let extracted = extract_windows_binary_path(trimmed, r"C:\Windows")?;
        let key = extracted.to_ascii_lowercase();
        if let Some(cached) = self.memo.get(&key) {
            return Some(cached.clone());
        }
        if Instant::now() >= self.deadline || self.memo.len() >= MAX_ENRICHED_BINARIES {
            self.truncated = true;
            return Some(ResolvedBinary {
                path: sanitize_field(&extracted, 384),
                sha256: None,
                sig_state_id: 0,
                signer_subject: String::new(),
                catalog: false,
            });
        }

        // Fast metadata-only path for cache-eligible paths already in `pe_sig_cache.v1`:
        // opens with `FILE_READ_ATTRIBUTES` (zero `FILE_READ_DATA` / AV scan hooks) while
        // preserving full `FILE_OPEN_REPARSE_POINT` path walk + 5-tuple NTFS key validation.
        if self.pe_cache.contains_path(&extracted) {
            if let Ok((fk, final_path)) = self.host.query_verified_file_cache_key(&extracted) {
                if final_path.eq_ignore_ascii_case(&extracted) {
                    if let Some(hit) = self
                        .pe_cache
                        .lookup(&final_path, fk, self.now_unix)
                        .cloned()
                    {
                        self.cache_hits += 1;
                        let resolved = ResolvedBinary {
                            path: sanitize_field(&final_path, 384),
                            sha256: Some(hit.sha256),
                            sig_state_id: 1,
                            signer_subject: sanitize_field(&hit.signer_subject, 256),
                            catalog: hit.catalog,
                        };
                        self.memo.insert(key, resolved.clone());
                        return Some(resolved);
                    }
                }
            }
        }

        let resolved = match self.host.open_verified_file(&extracted) {
            Ok((mut file, final_path)) => {
                if !final_path.eq_ignore_ascii_case(&extracted) {
                    ResolvedBinary {
                        path: sanitize_field(&extracted, 384),
                        sha256: None,
                        sig_state_id: 0,
                        signer_subject: String::new(),
                        catalog: false,
                    }
                } else {
                    let fkey = self.host.query_file_cache_key(&file);
                    if let Some(hit) = fkey
                        .and_then(|fk| self.pe_cache.lookup(&final_path, fk, self.now_unix).cloned())
                    {
                        self.cache_hits += 1;
                        ResolvedBinary {
                            path: sanitize_field(&final_path, 384),
                            sha256: Some(hit.sha256),
                            sig_state_id: 1,
                            signer_subject: sanitize_field(&hit.signer_subject, 256),
                            catalog: hit.catalog,
                        }
                    } else {
                        self.cache_misses += 1;
                        let sha256 =
                            stream_sha256_bounded(&mut file, MAX_POSTURE_HASH_BYTES, self.deadline)
                                .ok();
                        let _ = file.seek(SeekFrom::Start(0));
                        let auth = self.host.verify_authenticode(&final_path, Some(&file));
                        if self.cache_misses.is_multiple_of(16) {
                            vindex_ar_win32::trim_process_working_set();
                        }
                        let state_id = authenticode_state_id(auth.status);
                        let signer_clean = sanitize_field(&auth.signer_subject, 256);
                        let issuer_clean = sanitize_field(&auth.issuer, 256);
                        if state_id == 1 {
                            if let (Some(fk), Some(ref digest)) = (fkey, &sha256) {
                                self.pe_cache.insert_valid(
                                    &final_path,
                                    PeCacheEntry {
                                        volume_serial: fk.volume_serial,
                                        file_index_hi: fk.file_index_hi,
                                        file_index_lo: fk.file_index_lo,
                                        file_size: fk.file_size,
                                        change_time_100ns: fk.change_time_100ns,
                                        sha256: digest.clone(),
                                        signer_subject: signer_clean.clone(),
                                        issuer: issuer_clean,
                                        catalog: auth.catalog,
                                        verified_at_unix: self.now_unix,
                                    },
                                );
                            }
                        } else {
                            self.pe_cache.evict(&final_path);
                        }
                        ResolvedBinary {
                            path: sanitize_field(&final_path, 384),
                            sha256,
                            sig_state_id: state_id,
                            signer_subject: signer_clean,
                            catalog: auth.catalog,
                        }
                    }
                }
            }
            Err(_) => ResolvedBinary {
                path: sanitize_field(&extracted, 384),
                sha256: None,
                sig_state_id: 0,
                signer_subject: String::new(),
                catalog: false,
            },
        };
        self.memo.insert(key, resolved.clone());
        Some(resolved)
    }
}

struct EnrichedService {
    name: String,
    display_name: String,
    status: String,
    start_type: String,
    service_type: String,
    user_account: String,
    pid: Option<u32>,
    img_redacted: String,
    binary: Option<ResolvedBinary>,
    service_dll_binary: Option<ResolvedBinary>,
}

struct EnrichedPort {
    protocol: String,
    local_address: String,
    local_port: u16,
    state: String,
    pid: u32,
    process_name: String,
    binary: Option<ResolvedBinary>,
}

struct EnrichedAutorun {
    category: String,
    location: String,
    name: String,
    value_redacted: String,
    binary: Option<ResolvedBinary>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hash_record_fields(fields: &[&str]) -> String {
    let mut buf = Vec::with_capacity(128);
    for (idx, f) in fields.iter().enumerate() {
        if idx > 0 {
            buf.push(FIELD_SEP);
        }
        buf.extend_from_slice(f.as_bytes());
    }
    sha256_hex(&buf)
}

/// Deterministic canonical `content_sha256` matching `core/ar_collect_posture.py` byte-for-byte.
pub fn finalize_kind_content_sha256(kind: &str, mut row_digests: Vec<String>) -> String {
    row_digests.sort();
    row_digests.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"vindex-posture-v1:");
    hasher.update(kind.as_bytes());
    hasher.update(b"\n");
    for (idx, d) in row_digests.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\n");
        }
        hasher.update(d.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn bin_hash_tuple(b: &Option<ResolvedBinary>) -> (String, String, String, String) {
    match b {
        Some(bin) => (
            bin.path.to_ascii_lowercase(),
            bin.sha256.clone().unwrap_or_default(),
            bin.sig_state_id.to_string(),
            bin.signer_subject.clone(),
        ),
        None => (String::new(), String::new(), String::new(), String::new()),
    }
}

fn service_row_digest(svc: &EnrichedService) -> String {
    let name_low = svc.name.to_ascii_lowercase();
    let (bp, bh, bst, bs) = bin_hash_tuple(&svc.binary);
    let (dp, dh, dst, ds) = bin_hash_tuple(&svc.service_dll_binary);
    let effective_img = if svc.img_redacted.is_empty() {
        svc.binary
            .as_ref()
            .map(|b| b.path.as_str())
            .unwrap_or("")
    } else {
        svc.img_redacted.as_str()
    };
    hash_record_fields(&[
        &name_low,
        &svc.display_name,
        &svc.status,
        &svc.start_type,
        &svc.service_type,
        &svc.user_account,
        effective_img,
        &bp,
        &bh,
        &bst,
        &bs,
        &dp,
        &dh,
        &dst,
        &ds,
    ])
}

fn port_row_digest(p: &EnrichedPort) -> String {
    let addr_low = p.local_address.to_ascii_lowercase();
    let pt_str = p.local_port.to_string();
    let pid_str = p.pid.to_string();
    let pn_low = p.process_name.to_ascii_lowercase();
    let (bp, bh, bst, bs) = bin_hash_tuple(&p.binary);
    hash_record_fields(&[
        &p.protocol,
        &addr_low,
        &pt_str,
        &p.state,
        &pid_str,
        &pn_low,
        &bp,
        &bh,
        &bst,
        &bs,
    ])
}

fn autorun_row_digest(a: &EnrichedAutorun) -> String {
    let loc_low = a.location.to_ascii_lowercase();
    let name_low = a.name.to_ascii_lowercase();
    let (bp, bh, bst, bs) = bin_hash_tuple(&a.binary);
    hash_record_fields(&[
        &a.category,
        &loc_low,
        &name_low,
        &a.value_redacted,
        &bp,
        &bh,
        &bst,
        &bs,
    ])
}

type BinaryInternKey = (String, Option<String>, u8, Option<u16>, bool);

struct CompactTableBuilder {
    signers: Vec<String>,
    signer_idx: BTreeMap<String, u16>,
    binaries: Vec<CompactBinaryReceipt>,
    binary_idx: BTreeMap<BinaryInternKey, u16>,
}

impl CompactTableBuilder {
    fn new() -> Self {
        Self {
            signers: Vec::new(),
            signer_idx: BTreeMap::new(),
            binaries: Vec::new(),
            binary_idx: BTreeMap::new(),
        }
    }

    fn intern_signer(&mut self, s: &str) -> Option<u16> {
        if s.is_empty() {
            return None;
        }
        if let Some(&idx) = self.signer_idx.get(s) {
            return Some(idx);
        }
        let idx = u16::try_from(self.signers.len()).ok()?;
        self.signers.push(s.to_string());
        self.signer_idx.insert(s.to_string(), idx);
        Some(idx)
    }

    fn intern_binary(&mut self, b: &ResolvedBinary) -> Option<u16> {
        let si = self.intern_signer(&b.signer_subject);
        let key = (b.path.clone(), b.sha256.clone(), b.sig_state_id, si, b.catalog);
        if let Some(&idx) = self.binary_idx.get(&key) {
            return Some(idx);
        }
        let idx = u16::try_from(self.binaries.len()).ok()?;
        self.binaries.push(CompactBinaryReceipt {
            p: b.path.clone(),
            h: b.sha256.clone(),
            st: b.sig_state_id,
            si,
            c: b.catalog,
        });
        self.binary_idx.insert(key, idx);
        Some(idx)
    }
}

fn build_enriched_services(
    raw: Vec<PostureServiceRaw>,
    enricher: &mut PostureEnricher<'_>,
) -> Vec<EnrichedService> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let binary = enricher.enrich(&s.image_path);
        let service_dll_binary = enricher.enrich(&s.service_dll);
        let name = sanitize_field(&s.name, 128);
        let display_name = sanitize_field(&s.display_name, 192);
        let img_redacted = redact_secret_text(&s.image_path, 256);
        out.push(EnrichedService {
            name,
            display_name,
            status: sanitize_field(&s.status, 32),
            start_type: sanitize_field(&s.start_type, 32),
            service_type: sanitize_field(&s.service_type, 32),
            user_account: sanitize_field(&s.user_account, 128),
            pid: s.pid,
            img_redacted,
            binary,
            service_dll_binary,
        });
    }
    out.sort_by_key(|a| a.name.to_ascii_lowercase());
    out
}

fn build_enriched_ports(
    raw: Vec<PosturePortRaw>,
    enricher: &mut PostureEnricher<'_>,
) -> Vec<EnrichedPort> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen: BTreeSet<(String, String, u16, u32)> = BTreeSet::new();
    for p in raw {
        let proto = sanitize_field(&p.protocol, 8).to_ascii_lowercase();
        let addr = sanitize_field(&p.local_address, 128);
        if !seen.insert((proto.clone(), addr.to_ascii_lowercase(), p.local_port, p.pid)) {
            continue;
        }
        let binary = enricher.enrich(&p.executable_path);
        // Filter validly-signed RFC 6335 ephemeral UDP client sockets (>=49152) to prevent
        // outbound DNS/SSDP client churn from breaking the hash-gate. Every TCP LISTEN socket
        // and every unsigned/unverified UDP socket on any port is preserved.
        let is_udp = proto == "udp" || proto == "udp6";
        let is_valid_signed = binary.as_ref().is_some_and(|b| b.sig_state_id == 1);
        if is_udp && p.local_port >= EPHEMERAL_UDP_PORT_START && is_valid_signed {
            continue;
        }
        out.push(EnrichedPort {
            protocol: proto,
            local_address: addr,
            local_port: p.local_port,
            state: sanitize_field(&p.state, 16).to_ascii_lowercase(),
            pid: p.pid,
            process_name: sanitize_field(&p.process_name, 128),
            binary,
        });
    }
    out.sort_by(|a, b| {
        a.local_port
            .cmp(&b.local_port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_address.cmp(&b.local_address))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

fn build_enriched_autoruns(
    raw: Vec<PostureAutorunRaw>,
    enricher: &mut PostureEnricher<'_>,
) -> Vec<EnrichedAutorun> {
    let mut out = Vec::with_capacity(raw.len());
    for a in raw {
        let binary = enricher.enrich(&a.value);
        out.push(EnrichedAutorun {
            category: sanitize_field(&a.category, 32),
            location: sanitize_field(&a.location, 256),
            name: sanitize_field(&a.name, 192),
            value_redacted: redact_secret_text(&a.value, 384),
            binary,
        });
    }
    out.sort_by(|a, b| {
        a.location
            .to_ascii_lowercase()
            .cmp(&b.location.to_ascii_lowercase())
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    out
}

fn finish_posture_outcome(
    exit_code: i32,
    ok: bool,
    error: Option<&'static str>,
    body: ArReceiptBody,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let receipt_lines = serialize_receipt_parts_with_limits(
        body,
        hmac_key,
        MAX_COLLECT_POSTURE_PART_BYTES,
        MAX_COLLECT_POSTURE_PARTS,
    );
    let receipt_json = receipt_lines.join("\n");
    ExecutionOutcome {
        exit_code,
        receipt_json,
        receipt_lines,
        ok,
        error,
    }
}

struct SnapshotMeta<'a> {
    hashes: &'a BTreeMap<String, String>,
    counts: &'a BTreeMap<String, usize>,
    unchanged_kinds: &'a [String],
    cache_hits: usize,
    cache_misses: usize,
}

fn build_compact_snapshot(
    services: Option<&[EnrichedService]>,
    ports: Option<&[EnrichedPort]>,
    autoruns: Option<&[EnrichedAutorun]>,
    meta: &SnapshotMeta<'_>,
) -> PostureSnapshotReceipt {
    let mut tables = CompactTableBuilder::new();
    let compact_services = services.map(|svcs| {
        svcs.iter()
            .map(|s| {
                let b = s.binary.as_ref().and_then(|bin| tables.intern_binary(bin));
                let d = s
                    .service_dll_binary
                    .as_ref()
                    .and_then(|bin| tables.intern_binary(bin));
                let dn = if s.display_name == s.name {
                    String::new()
                } else {
                    s.display_name.clone()
                };
                let img = match &s.binary {
                    Some(bin) if s.img_redacted == bin.path => String::new(),
                    _ => s.img_redacted.clone(),
                };
                CompactServiceReceipt {
                    n: s.name.clone(),
                    dn,
                    s: s.status.clone(),
                    st: s.start_type.clone(),
                    t: s.service_type.clone(),
                    u: s.user_account.clone(),
                    pid: s.pid,
                    b,
                    d,
                    img,
                }
            })
            .collect()
    });
    let compact_ports = ports.map(|ps| {
        ps.iter()
            .map(|p| CompactPortReceipt {
                pr: p.protocol.clone(),
                a: p.local_address.clone(),
                pt: p.local_port,
                s: p.state.clone(),
                pid: p.pid,
                pn: p.process_name.clone(),
                b: p.binary.as_ref().and_then(|bin| tables.intern_binary(bin)),
            })
            .collect()
    });
    let compact_autoruns = autoruns.map(|ars| {
        ars.iter()
            .map(|a| CompactAutorunReceipt {
                cat: a.category.clone(),
                loc: a.location.clone(),
                n: a.name.clone(),
                v: a.value_redacted.clone(),
                b: a.binary.as_ref().and_then(|bin| tables.intern_binary(bin)),
            })
            .collect()
    });

    PostureSnapshotReceipt {
        hashes: meta.hashes.clone(),
        counts: meta.counts.clone(),
        unchanged_kinds: meta.unchanged_kinds.to_vec(),
        signers: tables.signers,
        binaries: tables.binaries,
        services: compact_services,
        listening_ports: compact_ports,
        autoruns: compact_autoruns,
        cache_hits: meta.cache_hits,
        cache_misses: meta.cache_misses,
    }
}

fn service_trim_priority(s: &EnrichedService) -> u8 {
    let bin_valid = s.binary.as_ref().is_none_or(|b| b.sig_state_id == 1);
    let dll_valid = s
        .service_dll_binary
        .as_ref()
        .is_none_or(|b| b.sig_state_id == 1);
    if !bin_valid || !dll_valid {
        0 // never trim unsigned/adverse before valid
    } else if s.status == "running" {
        1
    } else {
        2 // validly signed stopped service trimmed first if ever over 192 KiB wire cap
    }
}

pub fn run_collect_posture(
    verified: &VerifiedIntent,
    alert_id: &str,
    target: &CollectPostureTarget,
    host: &dyn EndpointHost,
    now_unix: i64,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(COLLECT_POSTURE_DEADLINE_SECS);
    let raw = match host.collect_posture_inventory(
        target.include_services,
        target.include_listening_ports,
        target.include_autoruns,
        deadline,
    ) {
        Ok(snap) => snap,
        Err(err_code) => {
            let mut body = verified_body(verified, alert_id, "collect_posture", false, "error");
            body.error = Some(err_code.to_string());
            return finish_posture_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };

    let cache_path = host.pe_cache_path();
    let mut pe_cache = match &cache_path {
        Some(p) => PeSigCache::load_or_empty(p),
        None => PeSigCache::new(),
    };
    let mut enricher = PostureEnricher::new(host, &mut pe_cache, now_unix, deadline);

    let mut services = if target.include_services {
        build_enriched_services(raw.services, &mut enricher)
    } else {
        Vec::new()
    };
    let mut ports = if target.include_listening_ports {
        build_enriched_ports(raw.listening_ports, &mut enricher)
    } else {
        Vec::new()
    };
    let mut autoruns = if target.include_autoruns {
        build_enriched_autoruns(raw.autoruns, &mut enricher)
    } else {
        Vec::new()
    };

    let truncated = raw.truncated || enricher.truncated;
    let cache_hits = enricher.cache_hits;
    let cache_misses = enricher.cache_misses;
    let skipped_scopes: Vec<String> = raw
        .skipped_scopes
        .into_iter()
        .take(32)
        .map(|s| sanitize_field(&s, 160))
        .collect();
    if let Some(p) = &cache_path {
        pe_cache.save_if_needed(p, now_unix);
    }

    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut unchanged_kinds: Vec<String> = Vec::new();
    let mut requested_count = 0usize;

    let mut emit_services = false;
    let mut emit_ports = false;
    let mut emit_autoruns = false;

    if target.include_autoruns {
        requested_count += 1;
        let h = finalize_kind_content_sha256(
            "autoruns",
            autoruns.iter().map(autorun_row_digest).collect(),
        );
        counts.insert("autoruns".to_string(), autoruns.len());
        if !truncated && target.known_autoruns_sha256.as_deref() == Some(h.as_str()) {
            unchanged_kinds.push("autoruns".to_string());
        } else {
            emit_autoruns = true;
        }
        hashes.insert("autoruns".to_string(), h);
    }
    if target.include_listening_ports {
        requested_count += 1;
        let h = finalize_kind_content_sha256(
            "listening_ports",
            ports.iter().map(port_row_digest).collect(),
        );
        counts.insert("listening_ports".to_string(), ports.len());
        if !truncated && target.known_ports_sha256.as_deref() == Some(h.as_str()) {
            unchanged_kinds.push("listening_ports".to_string());
        } else {
            emit_ports = true;
        }
        hashes.insert("listening_ports".to_string(), h);
    }
    if target.include_services {
        requested_count += 1;
        let h = finalize_kind_content_sha256(
            "services",
            services.iter().map(service_row_digest).collect(),
        );
        counts.insert("services".to_string(), services.len());
        if !truncated && target.known_services_sha256.as_deref() == Some(h.as_str()) {
            unchanged_kinds.push("services".to_string());
        } else {
            emit_services = true;
        }
        hashes.insert("services".to_string(), h);
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;

    // Fast path: every requested kind matched its signed known_hash -> 1 <500 B heartbeat!
    if !truncated && unchanged_kinds.len() == requested_count && requested_count > 0 {
        let mut body = verified_body(verified, alert_id, "collect_posture", true, "unchanged");
        body.elapsed_ms = Some(elapsed_ms);
        return finish_posture_outcome(0, true, None, body, hmac_key);
    }

    // Build compact snapshot containing ONLY changed kinds; trim lowest-priority rows if ever
    // exceeding the 16 x 12 KiB wire ceiling.
    let probe = verified_body(verified, alert_id, "collect_posture", true, "partial");
    let max_payload = max_chunked_payload_bytes_with_limits(
        &probe,
        hmac_key.is_some(),
        MAX_COLLECT_POSTURE_PART_BYTES,
        MAX_COLLECT_POSTURE_PARTS,
    );

    let meta = SnapshotMeta {
        hashes: &hashes,
        counts: &counts,
        unchanged_kinds: &unchanged_kinds,
        cache_hits,
        cache_misses,
    };
    let mut snap = build_compact_snapshot(
        if emit_services { Some(&services) } else { None },
        if emit_ports { Some(&ports) } else { None },
        if emit_autoruns { Some(&autoruns) } else { None },
        &meta,
    );

    let mut ocsf_uids = Vec::new();
    if emit_ports {
        ocsf_uids.push(5012);
    }
    if emit_services || emit_autoruns {
        ocsf_uids.push(5022);
    }

    let make_body = |status: &str, trunc: bool, snap_val: PostureSnapshotReceipt| {
        let mut body = verified_body(verified, alert_id, "collect_posture", true, status);
        body.ocsf_class_uids = ocsf_uids.clone();
        body.elapsed_ms = Some(elapsed_ms);
        body.posture_truncated = Some(trunc);
        if !skipped_scopes.is_empty() {
            body.skipped_scopes = Some(skipped_scopes.clone());
        }
        body.posture_snapshot = Some(snap_val);
        body
    };

    let mut body = make_body(if truncated { "partial" } else { "ok" }, truncated, snap);
    let mut encoded_len = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(usize::MAX);

    if encoded_len > max_payload {
        // Sort services so lowest-priority (valid stopped) sit at the tail for trimming.
        services.sort_by_key(service_trim_priority);
        while encoded_len > max_payload {
            let trimmed_any = if emit_services && services.len() > 16 {
                let next_len = (services.len() * 3) / 4;
                services.truncate(next_len.max(16));
                true
            } else if emit_ports && ports.len() > 16 {
                let next_len = (ports.len() * 3) / 4;
                ports.truncate(next_len.max(16));
                true
            } else if emit_autoruns && autoruns.len() > 8 {
                let next_len = (autoruns.len() * 3) / 4;
                autoruns.truncate(next_len.max(8));
                true
            } else {
                false
            };
            if !trimmed_any {
                break;
            }
            snap = build_compact_snapshot(
                if emit_services { Some(&services) } else { None },
                if emit_ports { Some(&ports) } else { None },
                if emit_autoruns { Some(&autoruns) } else { None },
                &meta,
            );
            body = make_body("partial", true, snap);
            encoded_len = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(usize::MAX);
        }
    }

    finish_posture_outcome(0, true, None, body, hmac_key)
}

#[cfg(test)]
#[path = "collect_posture_tests.rs"]
mod tests;
