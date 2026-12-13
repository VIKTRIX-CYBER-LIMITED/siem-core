#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use vindex_ar::client_keys::LocalAgentIdentity;
use vindex_ar::envelope::{canonical_intent_bytes, RawArIntent};
use vindex_ar::hunt::HuntLimits;
use vindex_ar::nonce::MemoryNonceStore;
use vindex_ar::pinned_keys::PinnedKey;
use vindex_ar::receipt::{
    redact_cmdline, serialize_receipt_parts, ArReceiptBody, HuntHitReceipt,
    HuntRootCoverageReceipt, ModuleReceipt, ReceiptMeta, MAX_CMDLINE_LEN, MAX_RECEIPT_PARTS,
    MAX_RECEIPT_PART_BYTES, MAX_RECEIPT_TOTAL_BYTES,
};
use vindex_ar::target::{
    validate_hunt_ioc_target, validate_inspect_process_modules_target,
    validate_inspect_process_tree_sockets_target,
};
use vindex_ar::{execute_stdin_line, EndpointHost};
use vindex_ar_win32::{
    collect_linux_persistence_in, decode_xml_bytes, discover_linux_hunt_roots_in,
    extract_iis_module_entries, extract_task_xml_action, is_excluded_windows_top_dir,
    is_protected_process_name, map_integrity_rid, map_tcp_state_ocsf, ntohs_u32, order_hunt_roots,
    resolve_process_tree, AuthenticodeInfo, HuntDiscoveryResult, HuntPersistenceEntry,
    HuntPersistenceResult, HuntProcessEntry, HuntProcessEnumResult, HuntRootSpec, LoadedModule,
    ProcessModulesSnapshot, ProcessSnapshotEntry, ProcessSocket, TcpOwner,
};

const TENANT_UUID: &str = "00000000-0000-4000-8000-000000000001";
const MANAGER_ID: &str = "wazuh-primary";
const EXEC_ID: &str = "11111111-2222-4333-8444-555555555555";
const NOW_UNIX: i64 = 1_765_600_000;
const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const INTENT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CLIENT_KEYS_007: &str =
    "007 DEMO-WIN any 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

fn test_meta(alert_id: &str) -> ReceiptMeta {
    ReceiptMeta {
        execution_id: EXEC_ID.to_string(),
        agent_id: "007".to_string(),
        alert_id: alert_id.to_string(),
        nonce: NONCE.to_string(),
        intent_sha256: INTENT_SHA.to_string(),
    }
}

fn verify_part_hmac(part_json: &str, key: &[u8; 32]) -> Value {
    let val: Value = serde_json::from_str(part_json).expect("valid part JSON");
    let got = val["receipt_hmac"].as_str().expect("receipt_hmac present");
    assert_eq!(got.len(), 64);
    let mut body_only = val.clone();
    body_only.as_object_mut().unwrap().remove("receipt_hmac");
    let canonical = serde_json::to_string(&body_only).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(canonical.as_bytes());
    let expected: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, expected, "part receipt_hmac mismatch");
    val
}

fn reassemble_parts(parts: &[String], key: &[u8; 32]) -> Value {
    assert!(!parts.is_empty() && parts.len() <= MAX_RECEIPT_PARTS);
    if parts.len() == 1 {
        let obj = verify_part_hmac(&parts[0], key);
        assert_eq!(obj["part_index"], 0);
        assert_eq!(obj["part_count"], 1);
        return obj;
    }
    let mut raw_bytes = Vec::new();
    let mut expected_sha = String::new();
    for (idx, line) in parts.iter().enumerate() {
        assert!(line.len() <= MAX_RECEIPT_PART_BYTES);
        let obj = verify_part_hmac(line, key);
        assert_eq!(obj["part_index"], idx as u64);
        assert_eq!(obj["part_count"], parts.len() as u64);
        let sha = obj["payload_sha256"].as_str().unwrap();
        if expected_sha.is_empty() {
            expected_sha = sha.to_string();
        } else {
            assert_eq!(sha, expected_sha);
        }
        let chunk = BASE64
            .decode(obj["payload_chunk_b64"].as_str().unwrap().as_bytes())
            .expect("valid b64 chunk");
        raw_bytes.extend_from_slice(&chunk);
    }
    let got_sha: String = Sha256::digest(&raw_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got_sha, expected_sha);
    serde_json::from_slice(&raw_bytes).expect("reassembled JSON valid")
}

fn signed_execd(
    sk: &SigningKey,
    pinned: &PinnedKey,
    identity: &LocalAgentIdentity,
    action: &str,
    target: &str,
    nonce: &str,
) -> (Value, String) {
    let enrollment_ref = identity
        .compute_incarnation_ref(TENANT_UUID, MANAGER_ID)
        .unwrap();
    let mut raw = RawArIntent {
        v: 1,
        action: action.to_string(),
        op: "run".to_string(),
        target: target.to_string(),
        tenant_uuid: TENANT_UUID.to_string(),
        wazuh_instance_id: MANAGER_ID.to_string(),
        enrollment_ref: enrollment_ref.clone(),
        agent_id: identity.agent_id.clone(),
        execution_id: EXEC_ID.to_string(),
        dispatch_lease_ref: String::new(),
        expected_state: String::new(),
        nonce: nonce.to_string(),
        issued_at: NOW_UNIX - 5,
        expires_at: NOW_UNIX + 115,
        ttl_seconds: 0,
        key_id: pinned.key_id.clone(),
        sig: String::new(),
    };
    let msg = canonical_intent_bytes(&raw);
    raw.sig = BASE64.encode(sk.sign(&msg).to_bytes());
    let env = json!({
        "version": 1,
        "origin": { "name": "wazuh-manager", "module": "wazuh-execd" },
        "command": "add",
        "parameters": {
            "alert": {
                "id": "1765600000.99",
                "agent": { "id": identity.agent_id },
                "data": {
                    "execution_id": EXEC_ID,
                    "origin_alert_id": "1765600000.99",
                    "ar_intent": {
                        "v": raw.v,
                        "action": raw.action,
                        "op": raw.op,
                        "target": raw.target,
                        "tenant_uuid": raw.tenant_uuid,
                        "wazuh_instance_id": raw.wazuh_instance_id,
                        "enrollment_ref": raw.enrollment_ref,
                        "agent_id": raw.agent_id,
                        "execution_id": raw.execution_id,
                        "dispatch_lease_ref": raw.dispatch_lease_ref,
                        "expected_state": raw.expected_state,
                        "nonce": raw.nonce,
                        "issued_at": raw.issued_at,
                        "expires_at": raw.expires_at,
                        "ttl_seconds": raw.ttl_seconds,
                        "key_id": raw.key_id,
                        "sig": raw.sig
                    }
                }
            }
        }
    });
    (env, enrollment_ref)
}

struct InspectFakeHost {
    files_by_path: BTreeMap<String, PathBuf>,
    auth_by_path: BTreeMap<String, AuthenticodeInfo>,
    modules_result: Result<ProcessModulesSnapshot, &'static str>,
    tree_entries: Vec<ProcessSnapshotEntry>,
    sockets: Vec<ProcessSocket>,
}

impl Default for InspectFakeHost {
    fn default() -> Self {
        Self {
            files_by_path: BTreeMap::new(),
            auth_by_path: BTreeMap::new(),
            modules_result: Err("pid_reused_or_exited"),
            tree_entries: Vec::new(),
            sockets: Vec::new(),
        }
    }
}

impl EndpointHost for InspectFakeHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        let key = canonical_target.to_ascii_lowercase();
        let disk_path = self.files_by_path.get(&key).ok_or("path_missing")?;
        let file = File::open(disk_path).map_err(|_| "open_failed")?;
        Ok((file, canonical_target.to_string()))
    }

    fn read_zone_identifier(&self, _open_file: &File) -> Option<String> {
        None
    }

    fn verify_authenticode(&self, path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        self.auth_by_path
            .get(&path.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    fn lookup_tcp_owner(&self, _target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        Ok(None)
    }

    fn enumerate_process_modules(
        &self,
        _pid: u32,
        _create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str> {
        self.modules_result.clone()
    }

    fn snapshot_process_tree(
        &self,
        pid: u32,
        max_depth: u8,
        max_procs: usize,
    ) -> Result<vindex_ar_win32::ProcessTreeSnapshot, &'static str> {
        resolve_process_tree(&self.tree_entries, pid, max_depth, max_procs)
    }

    fn list_sockets_for_pids(
        &self,
        pids: &[u32],
        max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        let filtered: Vec<ProcessSocket> = self
            .sockets
            .iter()
            .filter(|s| pids.contains(&s.pid))
            .take(max_sockets)
            .cloned()
            .collect();
        let trunc = self.sockets.iter().filter(|s| pids.contains(&s.pid)).count() > max_sockets;
        Ok((filtered, trunc))
    }
}

fn synthetic_module(i: usize) -> ModuleReceipt {
    ModuleReceipt {
        path: format!(r"C:\Program Files\VendorApp\bin\module_{i:03}_long_component_name.dll"),
        name: format!("module_{i:03}_long_component_name.dll"),
        base_address: format!("0x7ff8{:08x}", i * 0x10000),
        sha256: Some(format!("{i:064x}")),
        signature_status: "NotSigned".to_string(),
        signature_state_id: 99,
        signer_subject: String::new(),
        issuer: String::new(),
        catalog: false,
    }
}

#[test]
fn chunked_receipt_single_three_part_and_over_cap_fail_closed() {
    let key = [0x42u8; 32];

    let mut small = ArReceiptBody::base("inspect_process_modules", true, "ok", test_meta("alert-1"));
    small.ocsf_class_uids = vec![5011];
    small.pid = Some(4242);
    small.modules = Some(vec![synthetic_module(0)]);
    let single_parts = serialize_receipt_parts(small, Some(&key));
    assert_eq!(single_parts.len(), 1);
    assert!(single_parts[0].len() <= MAX_RECEIPT_PART_BYTES);
    let parsed_single = verify_part_hmac(&single_parts[0], &key);
    assert_eq!(parsed_single["part_index"], 0);
    assert_eq!(parsed_single["part_count"], 1);
    assert_eq!(parsed_single["execution_id"], EXEC_ID);

    let mut three_part =
        ArReceiptBody::base("inspect_process_modules", true, "ok", test_meta("alert-3"));
    three_part.ocsf_class_uids = vec![5011];
    three_part.pid = Some(4242);
    three_part.modules = Some((0..72).map(synthetic_module).collect());
    three_part.total_modules = Some(72);
    let parts = serialize_receipt_parts(three_part, Some(&key));
    assert_eq!(parts.len(), 3, "expected 3-part chunked receipt");
    let total_wire: usize = parts.iter().map(String::len).sum();
    assert!(total_wire <= MAX_RECEIPT_TOTAL_BYTES);
    let inner = reassemble_parts(&parts, &key);
    assert_eq!(inner["execution_id"], EXEC_ID);
    assert_eq!(inner["soc_ar"], "inspect_process_modules");
    assert_eq!(inner["modules"].as_array().unwrap().len(), 72);

    let mut oversized =
        ArReceiptBody::base("inspect_process_modules", true, "ok", test_meta("alert-big"));
    oversized.modules = Some((0..200).map(synthetic_module).collect());
    let over_parts = serialize_receipt_parts(oversized, Some(&key));
    assert_eq!(over_parts.len(), 1);
    assert!(over_parts.len() <= MAX_RECEIPT_PARTS);
    let err_obj = verify_part_hmac(&over_parts[0], &key);
    assert_eq!(err_obj["ok"], false);
    assert_eq!(err_obj["status"], "error");
    assert_eq!(err_obj["error"], "receipt_oversized");
    assert_eq!(err_obj["execution_id"], EXEC_ID);
}

#[test]
fn redact_cmdline_strips_credentials_urls_and_bounds_utf8_length() {
    let raw = "curl.exe -H Authorization: Bearer eyJhbGciOi.secret.jwt \
               -p SuperSecret1 --password=Hunter2 /p:WinPass \
               https://alice:topsecret@api.example.invalid/v1?sig=sastoken#frag \
               --api-key K123456";
    let redacted = redact_cmdline(raw);
    for secret in [
        "eyJhbGciOi",
        "SuperSecret1",
        "Hunter2",
        "WinPass",
        "alice:topsecret",
        "sastoken",
        "K123456",
    ] {
        assert!(
            !redacted.contains(secret),
            "secret {secret:?} leaked into redacted cmdline: {redacted:?}"
        );
    }
    assert!(redacted.contains("https://api.example.invalid/v1"));
    assert!(redacted.contains("[REDACTED]"));

    let huge = format!("powershell.exe -Command {}", "é".repeat(400));
    let bounded = redact_cmdline(&huge);
    assert!(bounded.len() <= MAX_CMDLINE_LEN);
}

#[test]
fn inspect_process_modules_prioritizes_unsigned_hashes_non_ms_only_and_fences_protected() {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();

    let dir = std::env::temp_dir().join(format!("vindex-ar1-mods-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let f_unsigned = dir.join("test_unsigned.dll");
    let f_vendor = dir.join("vendor_signed.dll");
    let f_ms = dir.join("ntdll.dll");
    File::create(&f_unsigned)
        .unwrap()
        .write_all(b"unsigned-lab-dll")
        .unwrap();
    File::create(&f_vendor)
        .unwrap()
        .write_all(b"third-party-dll")
        .unwrap();
    File::create(&f_ms)
        .unwrap()
        .write_all(b"microsoft-os-dll")
        .unwrap();

    let p_unsigned = r"C:\vindex-ar-lab\tmp\test_unsigned.dll";
    let p_vendor = r"C:\Program Files\Acme\vendor_signed.dll";
    let p_ms = r"C:\Windows\System32\ntdll.dll";

    let mut host = InspectFakeHost::default();
    host.files_by_path
        .insert(p_unsigned.to_ascii_lowercase(), f_unsigned);
    host.files_by_path
        .insert(p_vendor.to_ascii_lowercase(), f_vendor);
    host.files_by_path.insert(p_ms.to_ascii_lowercase(), f_ms);
    host.auth_by_path.insert(
        p_unsigned.to_ascii_lowercase(),
        AuthenticodeInfo {
            status: "NotSigned",
            signer_subject: String::new(),
            issuer: String::new(),
            catalog: false,
        },
    );
    host.auth_by_path.insert(
        p_vendor.to_ascii_lowercase(),
        AuthenticodeInfo {
            status: "Valid",
            signer_subject: "CN=Acme Software Inc, O=Acme Corp, C=US".to_string(),
            issuer: "CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1".to_string(),
            catalog: false,
        },
    );
    host.auth_by_path.insert(
        p_ms.to_ascii_lowercase(),
        AuthenticodeInfo {
            status: "Valid",
            signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
                .to_string(),
            issuer: "CN=Microsoft Windows Production PCA 2026 RSA2048-SHA256, O=Microsoft Corporation, C=US"
                .to_string(),
            catalog: true,
        },
    );
    host.modules_result = Ok(ProcessModulesSnapshot {
        pid: 4242,
        create_time_100ns: 133_789_123_456_789_012,
        image_path: r"C:\Windows\System32\notepad.exe".to_string(),
        modules: vec![
            LoadedModule {
                path: p_ms.to_string(),
                base_address: 0x7ff8_0001_0000,
            },
            LoadedModule {
                path: p_vendor.to_string(),
                base_address: 0x7ff8_0002_0000,
            },
            LoadedModule {
                path: p_unsigned.to_string(),
                base_address: 0x7ff8_0003_0000,
            },
        ],
        total_observed: 3,
        truncated: false,
    });

    let mut nonces = MemoryNonceStore::default();
    let (env, inc_ref) = signed_execd(
        &sk,
        &pinned,
        &id,
        "inspect_process_modules",
        "pid=4242,create_time_100ns=133789123456789012",
        "10101010101010101010101010101010",
    );
    let out = execute_stdin_line(
        &env.to_string(),
        std::slice::from_ref(&pinned),
        Ok(&id),
        &mut nonces,
        &host,
        NOW_UNIX,
        false,
    );
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(out.exit_code, 0, "receipt={}", out.receipt_json);
    let key = id.derive_receipt_key(&inc_ref).unwrap();
    let receipt = reassemble_parts(&out.receipt_lines, &key);
    assert_eq!(receipt["ocsf_class_uids"], json!([5011]));
    let mods = receipt["modules"].as_array().unwrap();
    assert_eq!(mods.len(), 3);
    // Unsigned mutable-root DLL MUST be first with SHA-256 populated.
    assert_eq!(mods[0]["path"], p_unsigned);
    assert_eq!(mods[0]["signature_status"], "NotSigned");
    assert_eq!(mods[0]["signature_state_id"], 99);
    assert!(mods[0]["sha256"].as_str().unwrap().len() == 64);
    // Valid non-Microsoft DLL MUST be second with SHA-256 populated.
    assert_eq!(mods[1]["path"], p_vendor);
    assert_eq!(mods[1]["signature_status"], "Valid");
    assert!(mods[1]["sha256"].as_str().unwrap().len() == 64);
    // Valid Microsoft OS DLL MUST be last with SHA-256 OMITTED.
    assert_eq!(mods[2]["path"], p_ms);
    assert_eq!(mods[2]["signature_status"], "Valid");
    assert!(mods[2].get("sha256").is_none());

    // Refused lsass/csrss/PPL protected target -> exit_code 2, status=refused.
    let host_prot = InspectFakeHost {
        modules_result: Err("protected_target"),
        ..InspectFakeHost::default()
    };
    let (env_prot, _) = signed_execd(
        &sk,
        &pinned,
        &id,
        "inspect_process_modules",
        "pid=700,create_time_100ns=133789123456789012",
        "20202020202020202020202020202020",
    );
    let out_prot = execute_stdin_line(
        &env_prot.to_string(),
        std::slice::from_ref(&pinned),
        Ok(&id),
        &mut nonces,
        &host_prot,
        NOW_UNIX,
        false,
    );
    assert_eq!(out_prot.exit_code, 2);
    assert_eq!(out_prot.error, Some("protected_target"));

    // PID reuse / exited -> exit_code 1, status=error.
    let host_reused = InspectFakeHost {
        modules_result: Err("pid_reused_or_exited"),
        ..InspectFakeHost::default()
    };
    let (env_reused, _) = signed_execd(
        &sk,
        &pinned,
        &id,
        "inspect_process_modules",
        "pid=4242,create_time_100ns=999999999999999999",
        "30303030303030303030303030303030",
    );
    let out_reused = execute_stdin_line(
        &env_reused.to_string(),
        std::slice::from_ref(&pinned),
        Ok(&id),
        &mut nonces,
        &host_reused,
        NOW_UNIX,
        false,
    );
    assert_eq!(out_reused.exit_code, 1);
    assert_eq!(out_reused.error, Some("pid_reused_or_exited"));

    // Protected basename helper checks.
    assert!(is_protected_process_name(r"C:\Windows\System32\lsass.exe"));
    assert!(is_protected_process_name("CSRSS.EXE"));
    assert!(is_protected_process_name("LsaIso.exe"));
    assert!(!is_protected_process_name(r"C:\Windows\System32\notepad.exe"));
    assert!(!is_protected_process_name("w3wp.exe"));
}

#[test]
fn inspect_process_tree_sockets_resolves_ancestry_descendants_sockets_and_bounds() {
    let sk = SigningKey::from_bytes(&[0x88; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();

    let host = InspectFakeHost {
        tree_entries: vec![
            ProcessSnapshotEntry {
                pid: 1000,
                ppid: 4,
                exe_name: "explorer.exe".to_string(),
                image_path: r"C:\Windows\explorer.exe".to_string(),
                create_time_100ns: Some(100),
                cmd_line: r"C:\Windows\explorer.exe".to_string(),
                user_sid: "S-1-5-21-1-2-3-1001".to_string(),
                integrity: "Medium".to_string(),
                integrity_id: Some(3),
            },
            ProcessSnapshotEntry {
                pid: 2000,
                ppid: 1000,
                exe_name: "cmd.exe".to_string(),
                image_path: r"C:\Windows\System32\cmd.exe".to_string(),
                create_time_100ns: Some(200),
                cmd_line: "cmd.exe /c powershell.exe -p MySecretPass".to_string(),
                user_sid: "S-1-5-21-1-2-3-1001".to_string(),
                integrity: "High".to_string(),
                integrity_id: Some(4),
            },
            ProcessSnapshotEntry {
                pid: 3000,
                ppid: 2000,
                exe_name: "powershell.exe".to_string(),
                image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
                    .to_string(),
                create_time_100ns: Some(300),
                cmd_line: "powershell.exe Test-NetConnection 1.1.1.1 -Port 443".to_string(),
                user_sid: "S-1-5-21-1-2-3-1001".to_string(),
                integrity: "High".to_string(),
                integrity_id: Some(4),
            },
            // PID-reused bogus child created BEFORE parent 2000 must be excluded!
            ProcessSnapshotEntry {
                pid: 3500,
                ppid: 2000,
                exe_name: "stale_reused.exe".to_string(),
                image_path: r"C:\Windows\System32\stale_reused.exe".to_string(),
                create_time_100ns: Some(50),
                cmd_line: String::new(),
                user_sid: String::new(),
                integrity: String::new(),
                integrity_id: None,
            },
            // Unrelated process must not appear.
            ProcessSnapshotEntry {
                pid: 9999,
                ppid: 1,
                exe_name: "unrelated.exe".to_string(),
                image_path: r"C:\Windows\System32\unrelated.exe".to_string(),
                create_time_100ns: Some(250),
                cmd_line: String::new(),
                user_sid: String::new(),
                integrity: String::new(),
                integrity_id: None,
            },
        ],
        sockets: vec![
            ProcessSocket {
                pid: 3000,
                protocol: "tcp",
                ip_version: 4,
                local_ip: "192.168.4.31".to_string(),
                local_port: 51234,
                remote_ip: Some("1.1.1.1".to_string()),
                remote_port: Some(443),
                state: "ESTABLISHED",
                state_id: 1,
                direction_id: 0,
            },
            ProcessSocket {
                pid: 3000,
                protocol: "udp",
                ip_version: 4,
                local_ip: "0.0.0.0".to_string(),
                local_port: 5353,
                remote_ip: None,
                remote_port: None,
                state: "BOUND",
                state_id: 99,
                direction_id: 1,
            },
            ProcessSocket {
                pid: 9999,
                protocol: "tcp",
                ip_version: 4,
                local_ip: "192.168.4.31".to_string(),
                local_port: 9999,
                remote_ip: Some("8.8.8.8".to_string()),
                remote_port: Some(443),
                state: "ESTABLISHED",
                state_id: 1,
                direction_id: 0,
            },
        ],
        ..InspectFakeHost::default()
    };

    let mut nonces = MemoryNonceStore::default();
    let (env, inc_ref) = signed_execd(
        &sk,
        &pinned,
        &id,
        "inspect_process_tree_sockets",
        "pid=2000,max_depth=3",
        "40404040404040404040404040404040",
    );
    let out = execute_stdin_line(
        &env.to_string(),
        std::slice::from_ref(&pinned),
        Ok(&id),
        &mut nonces,
        &host,
        NOW_UNIX,
        false,
    );
    assert_eq!(out.exit_code, 0, "receipt={}", out.receipt_json);
    let key = id.derive_receipt_key(&inc_ref).unwrap();
    let receipt = reassemble_parts(&out.receipt_lines, &key);
    assert_eq!(receipt["ocsf_class_uids"], json!([5015, 5012]));
    let procs = receipt["processes"].as_array().unwrap();
    assert_eq!(procs.len(), 3);
    assert_eq!(procs[0]["pid"], 1000);
    assert_eq!(procs[0]["relation"], "ancestor");
    assert_eq!(procs[1]["pid"], 2000);
    assert_eq!(procs[1]["relation"], "target");
    assert!(!procs[1]["cmd_line"].as_str().unwrap().contains("MySecretPass"));
    assert_eq!(procs[2]["pid"], 3000);
    assert_eq!(procs[2]["relation"], "descendant");
    let socks = receipt["sockets"].as_array().unwrap();
    assert_eq!(socks.len(), 2);
    assert_eq!(socks[0]["protocol"], "tcp");
    assert_eq!(socks[0]["remote_ip"], "1.1.1.1");
    assert_eq!(socks[0]["remote_port"], 443);
    assert_eq!(socks[1]["protocol"], "udp");

    // Target validation negatives (fail closed rc=2 before host calls).
    for (bad, err) in [
        ("pid=0,max_depth=2", "invalid_pid"),
        ("pid=2000,max_depth=0", "invalid_max_depth"),
        ("pid=2000,max_depth=5", "invalid_max_depth"),
        ("pid=2000,max_depth=99", "invalid_max_depth"),
        ("pid=02000,max_depth=2", "invalid_pid"),
        ("pid=2000", "invalid_target"),
    ] {
        assert_eq!(validate_inspect_process_tree_sockets_target(bad).unwrap_err(), err);
    }
    for (bad, err) in [
        ("pid=0,create_time_100ns=1234", "invalid_pid"),
        ("pid=1234,create_time_100ns=0", "invalid_create_time"),
        ("pid=1234,create_time_100ns=0123", "invalid_create_time"),
        ("pid=1234", "invalid_target"),
    ] {
        assert_eq!(validate_inspect_process_modules_target(bad).unwrap_err(), err);
    }

    // Pure cap-64 enforcement & byte-order/mapping helpers.
    let mut wide: Vec<ProcessSnapshotEntry> = vec![ProcessSnapshotEntry {
        pid: 10,
        ppid: 1,
        exe_name: "root.exe".to_string(),
        image_path: String::new(),
        create_time_100ns: Some(10),
        cmd_line: String::new(),
        user_sid: String::new(),
        integrity: String::new(),
        integrity_id: None,
    }];
    for child in 100..200u32 {
        wide.push(ProcessSnapshotEntry {
            pid: child,
            ppid: 10,
            exe_name: format!("c{child}.exe"),
            image_path: String::new(),
            create_time_100ns: Some(20 + u64::from(child)),
            cmd_line: String::new(),
            user_sid: String::new(),
            integrity: String::new(),
            integrity_id: None,
        });
    }
    let capped = resolve_process_tree(&wide, 10, 4, 64).unwrap();
    assert_eq!(capped.nodes.len(), 64);
    assert!(capped.truncated);
    assert_eq!(ntohs_u32(0x0000_BB01), 443);
    assert_eq!(ntohs_u32(0x0000_5000), 80);
    assert_eq!(map_tcp_state_ocsf(5), ("ESTABLISHED", 1, 0));
    assert_eq!(map_tcp_state_ocsf(2), ("LISTEN", 10, 1));
    assert_eq!(map_integrity_rid(0x3000), ("High", 4));
    assert_eq!(map_integrity_rid(0x4000), ("System", 5));
}

struct FakeHuntHost {
    os_name: &'static str,
    roots: Vec<HuntRootSpec>,
    roots_truncated: bool,
    procs: Vec<HuntProcessEntry>,
    persistence: Vec<HuntPersistenceEntry>,
    limits: HuntLimits,
}

impl EndpointHost for FakeHuntHost {
    fn open_verified_file(&self, _: &str) -> Result<(File, String), &'static str> { Err("unused") }
    fn read_zone_identifier(&self, _: &File) -> Option<String> { None }
    fn verify_authenticode(&self, _: &str, _: Option<&File>) -> AuthenticodeInfo { AuthenticodeInfo::default() }
    fn lookup_tcp_owner(&self, _: IpAddr) -> Result<Option<TcpOwner>, &'static str> { Err("unused") }
    fn enumerate_process_modules(&self, _: u32, _: u64) -> Result<ProcessModulesSnapshot, &'static str> { Err("unused") }
    fn snapshot_process_tree(&self, _: u32, _: u8, _: usize) -> Result<vindex_ar_win32::ProcessTreeSnapshot, &'static str> { Err("unused") }
    fn list_sockets_for_pids(&self, _: &[u32], _: usize) -> Result<(Vec<ProcessSocket>, bool), &'static str> { Err("unused") }
    fn hunt_os_name(&self) -> &'static str { self.os_name }
    fn hunt_limits(&self) -> HuntLimits { self.limits.clone() }
    fn discover_hunt_roots(&self, extra_roots: &[String], max_roots: usize) -> HuntDiscoveryResult {
        let mut out: Vec<HuntRootSpec> = extra_roots
            .iter()
            .map(|r| HuntRootSpec { path: PathBuf::from(r), priority: 0 })
            .collect();
        out.extend(self.roots.clone());
        let total = out.len();
        let trunc = self.roots_truncated || total > max_roots;
        out.truncate(max_roots);
        HuntDiscoveryResult {
            roots: out, total_discovered: total, truncated: trunc,
            unavailable_extra_roots: Vec::new(), skipped_scopes: Vec::new(), truncation_reasons: Vec::new(),
        }
    }
    fn enumerate_hunt_processes(&self, _: usize) -> Result<HuntProcessEnumResult, &'static str> {
        Ok(HuntProcessEnumResult { entries: self.procs.clone(), ..Default::default() })
    }
    fn collect_hunt_persistence(&self, _: Instant, _: usize) -> HuntPersistenceResult {
        HuntPersistenceResult {
            entries: self.persistence.clone(), scanned: self.persistence.len(),
            truncated: false, deadline_hit: false, skipped_scopes: Vec::new(), truncation_reasons: Vec::new(),
        }
    }
    fn open_hunt_file(&self, path: &Path) -> Result<File, &'static str> { vindex_ar_win32::open_hunt_file(path) }
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn run_signed_hunt(
    sk: &SigningKey,
    pinned: &PinnedKey,
    id: &LocalAgentIdentity,
    nonces: &mut MemoryNonceStore,
    host: &dyn EndpointHost,
    target: &str,
    nonce: &str,
) -> (i32, Value) {
    let (env, inc_ref) = signed_execd(sk, pinned, id, "hunt_ioc", target, nonce);
    let out = execute_stdin_line(
        &env.to_string(),
        std::slice::from_ref(pinned),
        Ok(id),
        nonces,
        host,
        NOW_UNIX,
        false,
    );
    let key = id.derive_receipt_key(&inc_ref).unwrap();
    (out.exit_code, reassemble_parts(&out.receipt_lines, &key))
}

#[test]
fn hunt_ioc_deadline_truncation_never_clean_and_renamed_pe_elf_found_by_hash() {
    let base = std::env::temp_dir().join(format!("vindex-hunt1-f4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (ra, rb, rl, outside) = (
        base.join("root_a"),
        base.join("root_b"),
        base.join("root_last"),
        base.join("outside_secret"),
    );
    for d in [&ra, &rb, &rl, &outside] {
        fs::create_dir_all(d).unwrap();
    }

    // Renamed PE (unknown extension .cache) + renamed ELF + same-name decoy + symlink trap.
    let pe_bytes = b"MZ\x90\x00BENIGN_PE_FIXTURE_PAYLOAD_HUNT1_PE";
    let elf_bytes = b"\x7fELF\x02\x01\x01\x00BENIGN_ELF_FIXTURE_PAYLOAD_HUNT1";
    let decoy_bytes = b"not the same bytes for decoy";
    let pe_sha = sha256_hex(pe_bytes);
    let elf_sha = sha256_hex(elf_bytes);
    fs::write(ra.join("benign_a.txt"), b"hello a").unwrap();
    fs::write(rb.join("benign_b.txt"), b"hello b").unwrap();
    fs::write(rl.join("ledger_cache.blob"), pe_bytes).unwrap();
    fs::write(rl.join("libdata.cache"), elf_bytes).unwrap();
    fs::write(rl.join("original_tool.exe"), decoy_bytes).unwrap();
    fs::write(outside.join("original_tool_outside.exe"), pe_bytes).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, ra.join("escape_link")).unwrap();

    let sk = SigningKey::from_bytes(&[71u8; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let mut nonces = MemoryNonceStore::default();
    let specs = vec![
        HuntRootSpec { path: ra.clone(), priority: 1 },
        HuntRootSpec { path: rb.clone(), priority: 2 },
        HuntRootSpec { path: rl.clone(), priority: 3 },
    ];

    // 1. F4 tiny deadline: target sits in last root -> MUST report partial, NEVER clean=true.
    let tiny_limits = HuntLimits { deadline: Duration::ZERO, ..Default::default() };
    let host_tiny = FakeHuntHost {
        os_name: "linux", roots: specs.clone(), roots_truncated: false,
        procs: vec![], persistence: vec![], limits: tiny_limits,
    };
    let (rc, r_tiny) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_tiny,
        &format!("sha256={pe_sha},name=-,persist=-,parent=-"),
        "a1000000000000000000000000000001",
    );
    assert_eq!((rc, &r_tiny["status"], &r_tiny["clean"]), (0, &json!("partial"), &json!(false)));
    assert_eq!((&r_tiny["scan_truncated"], &r_tiny["deadline_reached"]), (&json!(true), &json!(true)));
    assert_eq!((&r_tiny["hit_count"], &r_tiny["roots_discovered"], &r_tiny["roots_completed"]), (&json!(0), &json!(3), &json!(0)));
    assert_eq!((&r_tiny["root_coverage"][2]["completed"], &r_tiny["ocsf_class_uids"]), (&json!(false), &json!([6007])));

    // 1b. F4 mid-walk total-file cap: root_last cut off -> partial, NEVER clean=true.
    let cap_limits = HuntLimits { max_total_files: 1, ..Default::default() };
    let host_cap = FakeHuntHost {
        os_name: "linux", roots: specs.clone(), roots_truncated: false,
        procs: vec![], persistence: vec![], limits: cap_limits,
    };
    let (rc, r_cap) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_cap,
        &format!("sha256={pe_sha},name=-,persist=-,parent=-"),
        "a1000000000000000000000000000007",
    );
    assert_eq!((rc, &r_cap["status"], &r_cap["clean"], &r_cap["scan_truncated"]), (0, &json!("partial"), &json!(false), &json!(true)));
    assert_eq!((&r_cap["roots_discovered"], &r_cap["root_coverage"][2]["completed"]), (&json!(3), &json!(false)));

    // 2. Normal deadline: finds renamed PE via MZ probe; symlink skip marks reparse_skipped -> partial (R-HUNT-1 F1).
    let host_full = FakeHuntHost {
        os_name: "linux", roots: specs, roots_truncated: false,
        procs: vec![], persistence: vec![], limits: HuntLimits::default(),
    };
    let (rc, r_pe) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_full,
        &format!("sha256={pe_sha},name=-,persist=-,parent=-"),
        "a1000000000000000000000000000002",
    );
    assert_eq!((rc, &r_pe["clean"], &r_pe["hit_count"], &r_pe["hits"][0]["kind"], &r_pe["hits"][0]["sha256"]), (0, &json!(false), &json!(1), &json!("file_hash"), &json!(pe_sha)));
    assert!(r_pe["hits"][0]["location"].as_str().unwrap().ends_with("ledger_cache.blob"));
    #[cfg(unix)]
    assert_eq!((&r_pe["status"], &r_pe["scan_truncated"]), (&json!("partial"), &json!(true)));

    // 3. Renamed ELF found by exact SHA-256 via \x7fELF magic probe.
    let (rc, r_elf) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_full,
        &format!("sha256={elf_sha},name=-,persist=-,parent=-"),
        "a1000000000000000000000000000003",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_elf["hit_count"], 1);
    assert!(r_elf["hits"][0]["location"].as_str().unwrap().ends_with("libdata.cache"));

    // 4. Name hunt does NOT find renamed PE, matches only same-name decoy, skips symlink outside.
    let (rc, r_name) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_full,
        "sha256=-,name=original_tool,persist=-,parent=-",
        "a1000000000000000000000000000004",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_name["hit_count"], 1);
    assert_eq!(r_name["hits"][0]["kind"], "file_name");
    assert!(r_name["hits"][0]["location"].as_str().unwrap().ends_with("original_tool.exe"));

    // 5. Complete clean scan (after removing symlink trap) reports clean=true, scan_truncated=false, status=ok.
    #[cfg(unix)]
    let _ = fs::remove_file(ra.join("escape_link"));
    let (rc, r_clean) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_full,
        &format!("sha256={},name=-,persist=-,parent=-", "f".repeat(64)),
        "a1000000000000000000000000000005",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_clean["status"], "ok");
    assert_eq!(r_clean["clean"], true);
    assert_eq!(r_clean["scan_truncated"], false);
    assert_eq!(r_clean["skipped_count"], 0);
    assert_eq!(r_clean["roots_completed"], 3);
    assert_eq!(r_clean["hit_count"], 0);

    // 6. Cross-agent refusal (002 envelope sent to 007 -> incarnation_mismatch, HMAC valid).
    let id_002 = LocalAgentIdentity::parse_client_keys(
        "002 VIKT0R any fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n",
    )
    .unwrap();
    let (env_002, _) = signed_execd(
        &sk, &pinned, &id_002, "hunt_ioc", "sha256=-,name=probe,persist=-,parent=-",
        "a1000000000000000000000000000006",
    );
    let out_x = execute_stdin_line(
        &env_002.to_string(),
        std::slice::from_ref(&pinned),
        Ok(&id),
        &mut nonces,
        &host_full,
        NOW_UNIX,
        false,
    );
    assert_eq!(out_x.exit_code, 2);
    assert_eq!(out_x.error, Some("incarnation_mismatch"));
    let key_007 = id.derive_receipt_key(&id.compute_incarnation_ref(TENANT_UUID, MANAGER_ID).unwrap()).unwrap();
    let rec_x = verify_part_hmac(&out_x.receipt_lines[0], &key_007);
    assert_eq!(rec_x["status"], "refused");
    assert_eq!(rec_x["error"], "incarnation_mismatch");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn hunt_ioc_variant_dense_script_webshell_extra_roots_and_os_excludes() {
    let base = std::env::temp_dir().join(format!("vindex-hunt1-vac-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dense = base.join("dense_dir");
    let fake_root = base.join("fake_linux_root");
    let web_app = fake_root.join("var/www/app_portal");
    fs::create_dir_all(&dense).unwrap();
    for rel in ["tmp", "var/www/app_portal", "srv", "opt", "home/alice", "custom_drop", "etc", "usr"] {
        fs::create_dir_all(fake_root.join(rel)).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(fake_root.join("etc"), fake_root.join("sym_drop")).unwrap();

    // VAC-H1-1: 650 old decoy files (mtime = now - 30d) + 1 newest .aspx + 1 newest .ps1 (no MZ/ELF).
    let old_time = SystemTime::now() - Duration::from_secs(30 * 86_400);
    for i in 0..650usize {
        let fp = dense.join(format!("old_{i:04}.txt"));
        let mut f = File::create(&fp).unwrap();
        f.write_all(b"old decoy").unwrap();
        let _ = f.set_modified(old_time);
    }
    let aspx_bytes = b"<%@ Page Language=\"C#\" %><!-- harmless hunt1 webshell probe -->";
    let ps1_bytes = b"# harmless hunt1 powershell script probe\nWrite-Output 'ok'\n";
    let aspx_sha = sha256_hex(aspx_bytes);
    let ps1_sha = sha256_hex(ps1_bytes);
    fs::write(dense.join("handler_probe.aspx"), aspx_bytes).unwrap();
    fs::write(dense.join("loader_probe.ps1"), ps1_bytes).unwrap();
    let web_mod_bytes = b"\x7fELF\x02\x01\x01\x00WEB_PORTAL_SO_PROBE";
    let web_mod_sha = sha256_hex(web_mod_bytes);
    fs::write(web_app.join("mod_probe.so"), web_mod_bytes).unwrap();

    let sk = SigningKey::from_bytes(&[73u8; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let mut nonces = MemoryNonceStore::default();
    let host = FakeHuntHost {
        os_name: "linux",
        roots: vec![HuntRootSpec { path: dense.clone(), priority: 1 }],
        roots_truncated: false,
        procs: vec![],
        persistence: vec![],
        limits: HuntLimits::default(),
    };

    // Newest-mtime ordering surfaces .aspx and .ps1 inside >600-file dir AND flags partial truncation.
    let (rc, r_aspx) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host,
        &format!("sha256={aspx_sha},name=-,persist=-,parent=-"),
        "b2000000000000000000000000000001",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_aspx["hit_count"], 1);
    assert_eq!(r_aspx["hits"][0]["kind"], "file_hash");
    assert!(r_aspx["hits"][0]["location"].as_str().unwrap().ends_with("handler_probe.aspx"));
    assert_eq!(r_aspx["scan_truncated"], true);
    assert_eq!(r_aspx["clean"], false);
    assert_eq!(r_aspx["status"], "partial");
    assert_eq!(r_aspx["root_coverage"][0]["files_discovered"], 652);
    assert_eq!(r_aspx["root_coverage"][0]["files_scanned"], 600);

    let (rc, r_ps1) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host,
        &format!("sha256={ps1_sha},name=-,persist=-,parent=-"),
        "b2000000000000000000000000000002",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_ps1["hit_count"], 1);
    assert!(r_ps1["hits"][0]["location"].as_str().unwrap().ends_with("loader_probe.ps1"));

    // VAC-H1-2: scoped extra_roots finds web-root artefact; Windows OS exclude list closes HUNT-SCOPE-BREADTH.
    let host_extra = FakeHuntHost {
        os_name: "linux",
        roots: vec![],
        roots_truncated: false,
        procs: vec![],
        persistence: vec![],
        limits: HuntLimits::default(),
    };
    let web_app_str = web_app.to_string_lossy().into_owned();
    let (rc, r_web) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host_extra,
        &format!("sha256={web_mod_sha},name=-,persist=-,parent=-,roots={web_app_str}"),
        "b2000000000000000000000000000003",
    );
    assert_eq!(rc, 0);
    assert_eq!(r_web["hit_count"], 1);
    assert_eq!(r_web["scan_truncated"], false);
    assert_eq!(r_web["root_coverage"][0]["priority"], 0);

    for excluded in ["Windows", "Program Files", "Program Files (x86)", "Program Files (Arm)", "XboxGames", "WindowsApps", "inetpub", "$Recycle.Bin"] {
        assert!(is_excluded_windows_top_dir(excluded), "{excluded} must be excluded");
    }
    assert!(!is_excluded_windows_top_dir("CustomDrop"));
    let ordered = order_hunt_roots(
        vec![PathBuf::from(r"C:\Program Files\VendorApp")],
        vec![PathBuf::from(r"C:\Users\Public"), PathBuf::from(r"C:\inetpub\wwwroot")],
        vec![PathBuf::from(r"C:\Users\alice\Downloads")],
        vec![(PathBuf::from(r"C:\OldDir"), 100), (PathBuf::from(r"C:\NewDrop"), 900)],
        48,
        true,
    );
    assert_eq!(ordered.roots[0].priority, 0);
    assert_eq!(ordered.roots[1].priority, 1);
    assert_eq!(ordered.roots[3].priority, 2);
    assert_eq!(ordered.roots[4].path, PathBuf::from(r"C:\NewDrop"));
    assert_eq!(ordered.roots[5].path, PathBuf::from(r"C:\OldDir"));

    let linux_disc = discover_linux_hunt_roots_in(&fake_root, &[], 48);
    let linux_strs: Vec<String> = linux_disc.roots.iter().map(|r| r.path.to_string_lossy().into_owned()).collect();
    assert!(linux_strs.iter().any(|s| s.ends_with("/var/www")));
    assert!(linux_strs.iter().any(|s| s.ends_with("/home/alice")));
    assert!(linux_strs.iter().any(|s| s.ends_with("/custom_drop")));
    assert!(!linux_strs.iter().any(|s| s.ends_with("/etc") || s.ends_with("/usr") || s.ends_with("/sym_drop")));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn hunt_ioc_variant_wider_persistence_target_negatives_and_chunked_receipt() {
    let base = std::env::temp_dir().join(format!("vindex-hunt1-pers-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for rel in ["etc/cron.d", "home/alice/.ssh", "home/alice/.config/systemd/user"] {
        fs::create_dir_all(base.join(rel)).unwrap();
    }
    // VAC-H1-3 Linux persistence fixtures (zero Run keys).
    let marker = "vindex-persist-marker-99";
    fs::write(base.join("etc/ld.so.preload"), format!("/opt/lib/{marker}.so\n")).unwrap();
    fs::write(base.join("home/alice/.ssh/authorized_keys"), format!("ssh-ed25519 AAAA {marker}\n")).unwrap();
    fs::write(base.join("home/alice/.config/systemd/user/sync.service"), format!("ExecStart=/usr/bin/{marker}\n")).unwrap();
    fs::write(base.join("etc/cron.d/nightly"), format!("* * * * * root /opt/{marker}\n")).unwrap();

    let linux_res = collect_linux_persistence_in(&base, Instant::now() + Duration::from_secs(5), 128);
    assert!(!linux_res.truncated && !linux_res.deadline_hit && linux_res.scanned >= 4);
    let linux_entries = linux_res.entries;

    // Windows IIS config redaction (zero machineKey/connectionStrings leaked) + Task XML UTF-16.
    let iis_xml = r#"<configuration><connectionStrings><add name="db" connectionString="Password=TOPSECRET_DB"/></connectionStrings>
<system.web><machineKey decryptionKey="TOPSECRET_MKEY"/></system.web>
<globalModules><add name="CustomRewrite" image="C:\App\vindex-persist-marker-99.dll"/></globalModules></configuration>"#;
    let iis_entries = extract_iis_module_entries(iis_xml, r"C:\Windows\System32\inetsrv\config\applicationHost.config");
    assert_eq!(iis_entries.len(), 1);
    assert!(!iis_entries[0].detail.contains("TOPSECRET"));
    let mut task_utf16: Vec<u8> = vec![0xFF, 0xFE];
    for u in "<Task><Actions><ComHandler><ClassId>{11112222-3333-4444-8555-666677778888}</ClassId><Data>vindex-persist-marker-99</Data></ComHandler></Actions></Task>".encode_utf16() {
        task_utf16.extend_from_slice(&u.to_le_bytes());
    }
    let (t_cmd, t_args) = extract_task_xml_action(&decode_xml_bytes(&task_utf16)).unwrap();
    assert!(t_cmd.starts_with("com:{11112222"));
    assert_eq!(t_args, marker);

    // Combine Linux + COM hijack + process parent chain into signed hunt_ioc runs.
    let mut all_pers = linux_entries;
    all_pers.push(HuntPersistenceEntry {
        subtype: "com_hijack",
        location: r"HKU\S-1-5-21-1001\Software\Classes\CLSID\{11112222-3333-4444-8555-666677778888}\InprocServer32".to_string(),
        detail: format!(r"C:\App\{marker}.dll"),
    });
    all_pers.extend(iis_entries);

    let host = FakeHuntHost {
        os_name: "linux",
        roots: vec![],
        roots_truncated: false,
        procs: vec![
            HuntProcessEntry { pid: 500, ppid: 1, exe_name: "svc_launcher".into(), image_path: "/opt/svc_launcher".into(), cmd_line: "".into() },
            HuntProcessEntry { pid: 501, ppid: 500, exe_name: "worker".into(), image_path: "/opt/worker".into(), cmd_line: "/opt/worker --password SuperSecret999".into() },
        ],
        persistence: all_pers,
        limits: HuntLimits::default(),
    };
    let sk = SigningKey::from_bytes(&[79u8; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let mut nonces = MemoryNonceStore::default();

    let (rc, r_pers) = run_signed_hunt(
        &sk, &pinned, &id, &mut nonces, &host,
        &format!("sha256=-,name=-,persist={marker},parent=svc_launcher"),
        "c3000000000000000000000000000001",
    );
    assert_eq!(rc, 0);
    let hits = r_pers["hits"].as_array().unwrap();
    let subtypes: Vec<&str> = hits.iter().map(|h| h["subtype"].as_str().unwrap()).collect();
    for want in ["ld_preload", "ssh_authorized_keys", "systemd_user_unit", "cron", "com_hijack", "iis_module", "process_parent"] {
        assert!(subtypes.contains(&want), "missing subtype {want} in {subtypes:?}");
    }
    assert!(!r_pers.to_string().contains("SuperSecret999"));

    // Target validator negative refusals (fail closed).
    for (bad, err) in [
        ("sha256=-,name=-,persist=-,parent=-", "empty_hunt_query"),
        (&format!("sha256={},name=-,persist=-,parent=-", "A".repeat(64)), "invalid_target"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=C:\\Windows\\System32\\config", "sensitive_path_denied"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=C:\\Windows\\WinSxS", "sensitive_path_denied"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=C:\\Program Files", "hunt_root_denied"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=\\\\srv\\share", "invalid_hunt_root"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=/etc", "sensitive_path_denied"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=/tmp/../etc", "invalid_hunt_root"),
        ("sha256=-,name=ok,persist=-,parent=-,roots=/a;/b;/c;/d;/e", "too_many_hunt_roots"),
    ] {
        assert_eq!(validate_hunt_ioc_target(bad).unwrap_err(), err, "target={bad}");
    }
    assert!(validate_hunt_ioc_target(r"sha256=-,name=ok,persist=-,parent=-,roots=C:\Program Files\VendorApp;C:\inetpub\wwwroot").is_ok());

    // Dense hunt report chunks cleanly across 2..4 HMAC-authenticated parts <= 16 KiB each.
    let key = [0x5Au8; 32];
    let mut big = ArReceiptBody::base("hunt_ioc", true, "partial", test_meta("hunt-big"));
    big.ocsf_class_uids = vec![6007];
    big.os = Some("windows".into());
    big.clean = Some(false);
    big.scan_truncated = Some(true);
    big.deadline_reached = Some(false);
    big.hits = Some((0..48).map(|i| HuntHitReceipt {
        kind: "file_hash".into(),
        subtype: "exact_sha256".into(),
        location: format!(r"C:\CustomStagingDir\SubFolder_{i:02}\renamed_payload_artifact_{i:02}.bin"),
        detail: "size=368128".into(),
        sha256: Some(format!("{i:064x}")),
    }).collect());
    big.hit_count = Some(48);
    big.root_coverage = Some((0..30).map(|i| HuntRootCoverageReceipt {
        root: format!(r"C:\CustomRoot_{i:02}\Staging"),
        priority: 3,
        files_discovered: 120,
        files_scanned: 120,
        files_hashed: 40,
        files_skipped: 0,
        hits: 1,
        truncated: false,
        deadline_reached: false,
        completed: true,
    }).collect());
    let parts = serialize_receipt_parts(big, Some(&key));
    assert!((2..=MAX_RECEIPT_PARTS).contains(&parts.len()), "parts={}", parts.len());
    let assembled = reassemble_parts(&parts, &key);
    assert_eq!(assembled["hit_count"], 48);
    assert_eq!(assembled["clean"], false);
    assert_eq!(assembled["scan_truncated"], true);

    let _ = fs::remove_dir_all(&base);
}
