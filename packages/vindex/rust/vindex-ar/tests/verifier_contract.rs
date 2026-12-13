#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use vindex_ar::client_keys::LocalAgentIdentity;
use vindex_ar::envelope::{canonical_intent_bytes, RawArIntent};
use vindex_ar::nonce::{FileNonceStore, MemoryNonceStore};
use vindex_ar::pinned_keys::PinnedKey;
use vindex_ar::receipt::{parse_zone_identifier, redact_zone_url, sanitize_field};
use vindex_ar::target::{
    validate_hash_file_target, validate_investigate_ip_target, REGISTERED_HASH_IMAGE_ROOTS,
};
use vindex_ar::{execute_stdin_line, EndpointHost};
use vindex_ar_win32::{
    walk_verified_path, AuthenticodeInfo, ComponentFs, HandleMetadata, TcpOwner,
};

const TENANT_UUID: &str = "00000000-0000-4000-8000-000000000001";
const MANAGER_ID: &str = "wazuh-primary";
const EXEC_ID: &str = "11111111-2222-4333-8444-555555555555";
const NOW_UNIX: i64 = 1_765_600_000;
const CLIENT_KEYS_007: &str =
    "007 DEMO-WIN any 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
const CLIENT_KEYS_005: &str =
    "005 OTHER-WIN any fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n";

struct FakeHost {
    temp_file: Option<PathBuf>,
    reported_final_path: Option<String>,
    open_err: Option<&'static str>,
    zone_ads: Option<String>,
    auth_info: AuthenticodeInfo,
    tcp_owner: Result<Option<TcpOwner>, &'static str>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            temp_file: None,
            reported_final_path: None,
            open_err: None,
            zone_ads: None,
            auth_info: AuthenticodeInfo {
                status: "Valid",
                signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                issuer: "CN=Microsoft Windows Production PCA 2011".to_string(),
                catalog: true,
            },
            tcp_owner: Ok(Some(TcpOwner {
                pid: 4242,
                image_path: r"C:\Users\Public\Downloads\beacon.exe".to_string(),
            })),
        }
    }
}

impl EndpointHost for FakeHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        if let Some(err) = self.open_err {
            return Err(err);
        }
        let path = self.temp_file.as_ref().ok_or("path_missing")?;
        let file = File::open(path).map_err(|_| "open_failed")?;
        let final_p = self
            .reported_final_path
            .clone()
            .unwrap_or_else(|| canonical_target.to_string());
        Ok((file, final_p))
    }

    fn read_zone_identifier(&self, _open_file: &File) -> Option<String> {
        self.zone_ads.clone()
    }

    fn verify_authenticode(&self, _path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        self.auth_info.clone()
    }

    fn lookup_tcp_owner(&self, _target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        self.tcp_owner.clone()
    }

    fn enumerate_process_modules(
        &self,
        _pid: u32,
        _create_time_100ns: u64,
    ) -> Result<vindex_ar_win32::ProcessModulesSnapshot, &'static str> {
        Err("windows_only_action")
    }

    fn snapshot_process_tree(
        &self,
        _pid: u32,
        _max_depth: u8,
        _max_procs: usize,
    ) -> Result<vindex_ar_win32::ProcessTreeSnapshot, &'static str> {
        Err("windows_only_action")
    }

    fn list_sockets_for_pids(
        &self,
        _pids: &[u32],
        _max_sockets: usize,
    ) -> Result<(Vec<vindex_ar_win32::ProcessSocket>, bool), &'static str> {
        Err("windows_only_action")
    }
}

fn test_keypair(seed_byte: u8) -> (SigningKey, PinnedKey) {
    let sk = SigningKey::from_bytes(&[seed_byte; 32]);
    let pinned = PinnedKey::from_raw(sk.verifying_key().to_bytes());
    (sk, pinned)
}

fn build_signed_execd_line(
    sk: &SigningKey,
    pinned: &PinnedKey,
    identity: &LocalAgentIdentity,
    action: &str,
    target: &str,
    nonce: &str,
    window: (i64, i64),
) -> (Value, String) {
    let (issued_at, expires_at) = window;
    let enrollment_ref = identity
        .compute_incarnation_ref(TENANT_UUID, MANAGER_ID)
        .expect("incarnation_ref");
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
        issued_at,
        expires_at,
        ttl_seconds: 0,
        key_id: pinned.key_id.clone(),
        sig: String::new(),
    };
    let msg = canonical_intent_bytes(&raw);
    let sig = sk.sign(&msg);
    raw.sig = BASE64.encode(sig.to_bytes());

    let intent_json = json!({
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
        "sig": raw.sig,
    });
    let envelope = json!({
        "version": 1,
        "origin": { "name": "wazuh-manager", "module": "wazuh-execd" },
        "command": "add",
        "parameters": {
            "alert": {
                "id": "1765600000.42",
                "agent": { "id": identity.agent_id },
                "data": {
                    "execution_id": EXEC_ID,
                    "origin_alert_id": "1765600000.42",
                    "ar_intent": intent_json
                }
            }
        }
    });
    (envelope, enrollment_ref)
}

#[test]
fn positive_hash_file_streams_sha256_authenticode_zone_and_receipt_hmac() {
    let (sk, pinned) = test_keypair(0x11);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let target = r"C:\Users\Public\Downloads\sample.exe";
    let (env, inc_ref) = build_signed_execd_line(
        &sk,
        &pinned,
        &id,
        "hash_file",
        target,
        "0123456789abcdef0123456789abcdef",
        (NOW_UNIX - 10, NOW_UNIX + 110),
    );

    let tmp_path = std::env::temp_dir().join(format!("vindex-ar-sample-{}.bin", std::process::id()));
    {
        let mut f = File::create(&tmp_path).unwrap();
        f.write_all(b"vindex-test-payload").unwrap();
    }
    let host = FakeHost {
        temp_file: Some(tmp_path.clone()),
        zone_ads: Some(
            "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://user:secret@cdn.example.invalid/drop.exe?sig=secret_sas\r\nReferrerUrl=https://mail.example.invalid/msg?tok=abc\r\n".to_string(),
        ),
        ..FakeHost::default()
    };
    let mut nonces = MemoryNonceStore::default();
    let out = execute_stdin_line(
        &env.to_string(),
        &[pinned],
        Ok(&id),
        &mut nonces,
        &host,
        NOW_UNIX,
        false,
    );
    let _ = fs::remove_file(&tmp_path);

    assert_eq!(out.exit_code, 0, "receipt: {}", out.receipt_json);
    assert!(out.ok);
    let receipt: Value = serde_json::from_str(&out.receipt_json).unwrap();
    assert_eq!(receipt["soc_ar"], "hash_file");
    assert_eq!(receipt["status"], "ok");
    assert_eq!(receipt["path"], target);
    assert_eq!(
        receipt["sha256"],
        "6808f5789972e9a9fda0f1ef8f78326ebdc0f4e11c220187a5c207a23dd189d7"
    );
    assert_eq!(receipt["authenticode"]["status"], "Valid");
    assert_eq!(receipt["authenticode"]["catalog"], true);
    assert_eq!(receipt["zone_identifier"]["zone_id"], 3);
    // Secret userinfo and SAS query string must be redacted before emission.
    assert_eq!(
        receipt["zone_identifier"]["host_url"],
        "https://cdn.example.invalid/drop.exe"
    );
    assert_eq!(
        receipt["zone_identifier"]["referrer_url"],
        "https://mail.example.invalid/msg"
    );
    assert!(!out.receipt_json.contains("secret_sas"));
    assert!(!out.receipt_json.contains("user:secret"));

    // Verify receipt_hmac independently.
    let key = id.derive_receipt_key(&inc_ref).unwrap();
    let hmac_hex = receipt["receipt_hmac"].as_str().unwrap();
    assert_eq!(hmac_hex.len(), 64);
    let mut body_only = receipt.clone();
    body_only.as_object_mut().unwrap().remove("receipt_hmac");
    let mut mac = Hmac::<Sha256>::new_from_slice(&*key).unwrap();
    mac.update(serde_json::to_string(&body_only).unwrap().as_bytes());
    let expected: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hmac_hex, expected);
}

#[test]
fn positive_investigate_ip_v4_and_v6() {
    let (sk, pinned) = test_keypair(0x22);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    for (idx, ip) in ["198.51.100.42", "2001:db8::42"].iter().enumerate() {
        let nonce = format!("{idx:032x}");
        let (env, _) = build_signed_execd_line(
            &sk,
            &pinned,
            &id,
            "investigate_ip",
            ip,
            &nonce,
            (NOW_UNIX - 5, NOW_UNIX + 115),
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
        assert_eq!(out.exit_code, 0, "ip={ip} receipt={}", out.receipt_json);
        let r: Value = serde_json::from_str(&out.receipt_json).unwrap();
        assert_eq!(r["soc_ar"], "investigate_ip");
        assert_eq!(r["dest_ip"], *ip);
        assert_eq!(r["pid"], 4242);
        assert_eq!(r["signature_status"], "Valid");
    }
}

#[test]
fn negative_bad_signature_wrong_key_and_tampering() {
    let (sk1, pinned1) = test_keypair(0x31);
    let (sk2, pinned2) = test_keypair(0x32);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    // 1. Tampered target after signing -> bad_signature
    let (mut env, _) = build_signed_execd_line(
        &sk1,
        &pinned1,
        &id,
        "investigate_ip",
        "198.51.100.42",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    env["parameters"]["alert"]["data"]["ar_intent"]["target"] = json!("198.51.100.99");
    let out = execute_stdin_line(&env.to_string(), std::slice::from_ref(&pinned1), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("bad_signature"));

    // 2. Signed by unpinned key -> unknown_key_id
    let (env_wrong_key, _) = build_signed_execd_line(
        &sk2,
        &pinned2,
        &id,
        "investigate_ip",
        "198.51.100.42",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_wrong_key.to_string(), std::slice::from_ref(&pinned1), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("unknown_key_id"));

    // 3. Empty pinned key set -> no_pinned_keys (fail closed)
    let (env_ok, _) = build_signed_execd_line(
        &sk1,
        &pinned1,
        &id,
        "investigate_ip",
        "198.51.100.42",
        "cccccccccccccccccccccccccccccccc",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_ok.to_string(), &[], Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("no_pinned_keys"));

    // 4. Unsigned / missing ar_intent -> unsigned_intent
    let mut env_no_sig = env_ok.clone();
    env_no_sig["parameters"]["alert"]["data"]["ar_intent"]["sig"] = json!("");
    let out = execute_stdin_line(&env_no_sig.to_string(), std::slice::from_ref(&pinned1), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("unsigned_intent"));
}

#[test]
fn negative_replay_nonce_memory_and_persistent_file_store() {
    let (sk, pinned) = test_keypair(0x41);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let host = FakeHost::default();
    let nonce = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let (env1, _) = build_signed_execd_line(&sk, &pinned, &id, "investigate_ip", "198.51.100.10", nonce, (NOW_UNIX, NOW_UNIX + 120));
    // Re-signed at a different timestamp with the same deterministic idempotency nonce.
    let (env2, _) = build_signed_execd_line(&sk, &pinned, &id, "investigate_ip", "198.51.100.10", nonce, (NOW_UNIX + 5, NOW_UNIX + 125));

    let store_path = std::env::temp_dir().join(format!("vindex-ar-nonces-{}.v1", std::process::id()));
    let _ = fs::remove_file(&store_path);
    let _ = fs::remove_file(format!("{}.lock", store_path.display()));
    let mut store = FileNonceStore::new(store_path.clone());

    let r1 = execute_stdin_line(&env1.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut store, &host, NOW_UNIX, false);
    assert_eq!(r1.exit_code, 0);

    // Exact replay refused
    let r2 = execute_stdin_line(&env1.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut store, &host, NOW_UNIX, false);
    assert_eq!(r2.exit_code, 2);
    assert_eq!(r2.error, Some("replayed_nonce"));

    // Re-signed with same deterministic nonce also refused
    let r3 = execute_stdin_line(&env2.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut store, &host, NOW_UNIX + 5, false);
    assert_eq!(r3.exit_code, 2);
    assert_eq!(r3.error, Some("replayed_nonce"));

    // Corrupt nonce store fails closed
    fs::write(&store_path, b"CORRUPT").unwrap();
    let (env3, _) = build_signed_execd_line(&sk, &pinned, &id, "investigate_ip", "198.51.100.10", "11112222333344445555666677778888", (NOW_UNIX, NOW_UNIX + 120));
    let r4 = execute_stdin_line(&env3.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut store, &host, NOW_UNIX, false);
    assert_eq!(r4.exit_code, 2);
    assert_eq!(r4.error, Some("nonce_store_corrupt"));

    let _ = fs::remove_file(&store_path);
    let _ = fs::remove_file(format!("{}.lock", store_path.display()));
}

#[test]
fn negative_wrong_incarnation_cross_agent_and_rotated_key() {
    let (sk, pinned) = test_keypair(0x51);
    let id_005 = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_005).unwrap();
    let id_007 = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let id_007_rotated = LocalAgentIdentity::parse_client_keys(
        "007 DEMO-WIN any 9999999999999999999999999999999999999999999999999999999999999999\n",
    )
    .unwrap();
    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    // Valid intent signed for Agent 005 replayed onto Agent 007
    let (env_for_005, _) = build_signed_execd_line(
        &sk,
        &pinned,
        &id_005,
        "investigate_ip",
        "198.51.100.42",
        "55555555555555555555555555555555",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_for_005.to_string(), std::slice::from_ref(&pinned), Ok(&id_007), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("incarnation_mismatch"));

    // Valid intent signed for Agent 007's OLD key replayed after re-enrollment
    let (env_for_007_old, _) = build_signed_execd_line(
        &sk,
        &pinned,
        &id_007,
        "investigate_ip",
        "198.51.100.42",
        "66666666666666666666666666666666",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_for_007_old.to_string(), std::slice::from_ref(&pinned), Ok(&id_007_rotated), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("incarnation_mismatch"));
}

#[test]
fn negative_oversized_path_traversal_unc_ads_sensitive_and_reparse_targets() {
    let (sk, pinned) = test_keypair(0x61);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    let oversized = format!(r"C:\Users\Public\Downloads\{}.exe", "a".repeat(520));
    let bad_paths: Vec<(&str, &str)> = vec![
        (&oversized, "target_oversized"),
        (r"C:\Users\Public\Downloads\..\..\Windows\System32\cmd.exe", "path_traversal_denied"),
        (r"C:\Users\Public\.\sample.exe", "path_traversal_denied"),
        (r"\\127.0.0.1\c$\test.exe", "unc_or_relative_path_denied"),
        (r"\\?\C:\Users\Public\Downloads\a.exe", "unc_or_relative_path_denied"),
        (r"\\.\PhysicalDrive0", "unc_or_relative_path_denied"),
        (r"C:Users\Public\a.exe", "unc_or_relative_path_denied"),
        (r"C:\Users\Public\a.exe:Zone.Identifier", "ads_colon_denied"),
        (r"C:\Users\Public\a.exe::$DATA", "ads_colon_denied"),
        (r"C:\Windows\System32\config\SAM", "sensitive_path_denied"),
        (r"C:\Windows\NTDS\ntds.dit", "sensitive_path_denied"),
        (r"C:\Users\Public\Downloads\CON.exe", "reserved_device_denied"),
        (r"C:/Users/Public/Downloads/a.exe", "non_canonical_target"),
        (r"C:\Users\Public\Downloads\a.exe.", "non_canonical_target"),
        (r"D:\Secret\payroll.xlsx", "path_denied"),
        (r"D:\Windows\System32\cmd.exe", "path_denied"),
    ];

    for (idx, (bad_path, expected_err)) in bad_paths.iter().enumerate() {
        let nonce = format!("aa{idx:030x}");
        let (env, _) = build_signed_execd_line(
            &sk,
            &pinned,
            &id,
            "hash_file",
            bad_path,
            &nonce,
            (NOW_UNIX, NOW_UNIX + 120),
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
        assert_eq!(out.exit_code, 2, "path={bad_path}");
        assert_eq!(out.error, Some(*expected_err), "path={bad_path}");
    }

    // Reparse junction targeting SAM refused even when signed target looks clean
    let tmp_path = std::env::temp_dir().join(format!("vindex-ar-link-{}.bin", std::process::id()));
    fs::write(&tmp_path, b"x").unwrap();
    let host_reparse = FakeHost {
        temp_file: Some(tmp_path.clone()),
        reported_final_path: Some(r"C:\Windows\System32\config\SAM".to_string()),
        ..FakeHost::default()
    };
    let (env_clean, _) = build_signed_execd_line(
        &sk,
        &pinned,
        &id,
        "hash_file",
        r"C:\Users\Public\Downloads\link.exe",
        "77777777777777777777777777777777",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_clean.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host_reparse, NOW_UNIX, false);
    let _ = fs::remove_file(&tmp_path);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("reparse_target_mismatch"));

    // Oversized stdin refused at the door
    let huge = " ".repeat(70_000);
    let out = execute_stdin_line(&huge, std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("stdin_too_large"));
}

#[test]
fn negative_malformed_and_reserved_ips_and_closed_enum() {
    let (sk, pinned) = test_keypair(0x71);
    let id = LocalAgentIdentity::parse_client_keys(CLIENT_KEYS_007).unwrap();
    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    let bad_ips = [
        ("198.51.100.1/24", "malformed_ip"),
        ("198.51.100.1; calc", "malformed_ip"),
        ("010.0.0.1", "malformed_ip"),
        ("198.51.100", "malformed_ip"),
        ("fe80::1%eth0", "malformed_ip"),
        ("2001:0db8::1", "non_canonical_target"),
        ("::ffff:198.51.100.1", "non_canonical_target"),
        ("127.0.0.1", "reserved_ip_denied"),
        ("0.0.0.0", "reserved_ip_denied"),
        ("169.254.169.254", "reserved_ip_denied"),
        ("224.0.0.1", "reserved_ip_denied"),
        ("255.255.255.255", "reserved_ip_denied"),
        ("::1", "reserved_ip_denied"),
        ("::", "reserved_ip_denied"),
        ("fe80::1", "reserved_ip_denied"),
        ("ff02::1", "reserved_ip_denied"),
    ];
    for (idx, (bad_ip, expected_err)) in bad_ips.iter().enumerate() {
        let nonce = format!("bb{idx:030x}");
        let (env, _) = build_signed_execd_line(
            &sk,
            &pinned,
            &id,
            "investigate_ip",
            bad_ip,
            &nonce,
            (NOW_UNIX, NOW_UNIX + 120),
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
        assert_eq!(out.exit_code, 2, "ip={bad_ip}");
        assert_eq!(out.error, Some(*expected_err), "ip={bad_ip}");
    }

    // Closed compiled enum refuses unknown/deferred actions (e.g. block_ip, arbitrary vql)
    for bad_action in ["block_ip", "exec_powershell", "run_vql"] {
        let (env, _) = build_signed_execd_line(
            &sk,
            &pinned,
            &id,
            bad_action,
            "198.51.100.10",
            "88888888888888888888888888888888",
            (NOW_UNIX, NOW_UNIX + 120),
        );
        let out = execute_stdin_line(&env.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
        assert_eq!(out.exit_code, 2);
        assert_eq!(out.error, Some("unsupported_action"));
    }

    // Unknown extra field in ar_intent rejected by serde(deny_unknown_fields)
    let (mut env_extra, _) = build_signed_execd_line(
        &sk,
        &pinned,
        &id,
        "investigate_ip",
        "198.51.100.10",
        "99999999999999999999999999999999",
        (NOW_UNIX, NOW_UNIX + 120),
    );
    env_extra["parameters"]["alert"]["data"]["ar_intent"]["vql"] = json!("SELECT * FROM info()");
    let out = execute_stdin_line(&env_extra.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("invalid_intent"));
}

#[test]
fn negative_expiry_skew_outer_echo_delete_drive_and_client_keys() {
    let (sk, pinned) = test_keypair(0x81);
    let id = LocalAgentIdentity::parse_client_keys(
        "# comment\n005 !OLD-HOST any deadbeef\n007 DEMO-WIN any 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
    )
    .unwrap();
    assert_eq!(id.agent_id, "007");

    // Client keys fail-closed checks
    assert_eq!(LocalAgentIdentity::parse_client_keys("").unwrap_err(), "client_keys_empty");
    assert_eq!(
        LocalAgentIdentity::parse_client_keys("007 DEMO-WIN any key1\n008 SECOND any key2\n").unwrap_err(),
        "client_keys_ambiguous"
    );
    assert_eq!(
        LocalAgentIdentity::parse_client_keys("000 MANAGER any key1\n").unwrap_err(),
        "client_keys_invalid"
    );

    let host = FakeHost::default();
    let mut nonces = MemoryNonceStore::default();

    // Expired intent
    let (env_exp, _) = build_signed_execd_line(
        &sk, &pinned, &id, "investigate_ip", "198.51.100.10",
        "12121212121212121212121212121212", (NOW_UNIX - 300, NOW_UNIX - 1),
    );
    let out = execute_stdin_line(&env_exp.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("intent_expired"));

    // Future issued_at beyond 60s skew
    let (env_future, _) = build_signed_execd_line(
        &sk, &pinned, &id, "investigate_ip", "198.51.100.10",
        "13131313131313131313131313131313", (NOW_UNIX + 61, NOW_UNIX + 180),
    );
    let out = execute_stdin_line(&env_future.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("intent_not_yet_valid"));

    // Outer echo tampering rejected
    let (mut env_echo, _) = build_signed_execd_line(
        &sk, &pinned, &id, "investigate_ip", "198.51.100.10",
        "14141414141414141414141414141414", (NOW_UNIX, NOW_UNIX + 120),
    );
    env_echo["parameters"]["alert"]["data"]["dest_ip"] = json!("198.51.100.99");
    let out = execute_stdin_line(&env_echo.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("outer_field_mismatch"));

    // Delete command refused for read-only v0
    let (mut env_del, _) = build_signed_execd_line(
        &sk, &pinned, &id, "investigate_ip", "198.51.100.10",
        "15151515151515151515151515151515", (NOW_UNIX, NOW_UNIX + 120),
    );
    env_del["command"] = json!("delete");
    let out = execute_stdin_line(&env_del.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("unsupported_command"));

    // Non-fixed drive refused
    let host_remote = FakeHost { open_err: Some("drive_not_fixed"), ..FakeHost::default() };
    let (env_drive, _) = build_signed_execd_line(
        &sk, &pinned, &id, "hash_file", r"C:\Windows\System32\cmd.exe",
        "16161616161616161616161616161616", (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_drive.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host_remote, NOW_UNIX, false);
    assert_eq!(out.exit_code, 2);
    assert_eq!(out.error, Some("drive_not_fixed"));

    // No live connection returns ok=false, error=no_live_conn
    let host_no_conn = FakeHost { tcp_owner: Ok(None), ..FakeHost::default() };
    let (env_nc, _) = build_signed_execd_line(
        &sk, &pinned, &id, "investigate_ip", "198.51.100.10",
        "17171717171717171717171717171717", (NOW_UNIX, NOW_UNIX + 120),
    );
    let out = execute_stdin_line(&env_nc.to_string(), std::slice::from_ref(&pinned), Ok(&id), &mut nonces, &host_no_conn, NOW_UNIX, false);
    assert_eq!(out.exit_code, 1);
    assert_eq!(out.error, Some("no_live_conn"));
}

#[derive(Default)]
struct MockComponentFs {
    fixed_drive_ok: bool,
    nodes: BTreeMap<String, HandleMetadata>,
    opened_log: RefCell<Vec<(String, String, bool)>>,
}

impl MockComponentFs {
    fn dir(path: &str, vol: u32) -> HandleMetadata {
        HandleMetadata {
            is_disk: true,
            is_directory: true,
            is_reparse_point: false,
            volume_serial: vol,
            final_dos_path: format!(r"\\?\{path}"),
        }
    }

    fn file(path: &str, vol: u32) -> HandleMetadata {
        HandleMetadata {
            is_disk: true,
            is_directory: false,
            is_reparse_point: false,
            volume_serial: vol,
            final_dos_path: format!(r"\\?\{path}"),
        }
    }
}

impl ComponentFs for MockComponentFs {
    type Handle = String;

    fn check_fixed_drive(&self, _drive_root: &str) -> Result<(), &'static str> {
        if self.fixed_drive_ok {
            Ok(())
        } else {
            Err("drive_not_fixed")
        }
    }

    fn open_root_no_reparse(&self, drive_root: &str) -> Result<Self::Handle, &'static str> {
        let key = drive_root.to_ascii_lowercase();
        self.opened_log
            .borrow_mut()
            .push(("<root>".to_string(), drive_root.to_string(), false));
        if self.nodes.contains_key(&key) {
            Ok(key)
        } else {
            Err("open_failed")
        }
    }

    fn open_child_relative_no_reparse(
        &self,
        parent: &Self::Handle,
        component: &str,
        is_leaf: bool,
    ) -> Result<Self::Handle, &'static str> {
        self.opened_log
            .borrow_mut()
            .push((parent.clone(), component.to_string(), is_leaf));
        let sep = if parent.ends_with('\\') { "" } else { "\\" };
        let key = format!("{parent}{sep}{}", component.to_ascii_lowercase());
        if self.nodes.contains_key(&key) {
            Ok(key)
        } else {
            Err("path_missing")
        }
    }

    fn inspect_handle(&self, handle: &Self::Handle) -> Result<HandleMetadata, &'static str> {
        self.nodes.get(handle).cloned().ok_or("final_path_unavailable")
    }
}

#[test]
fn f1_walk_verified_path_blocks_junctions_root_redirects_volume_hops_and_short_names() {
    // 1. Clean multi-component local fixed-drive path succeeds step-by-step.
    let mut fs = MockComponentFs {
        fixed_drive_ok: true,
        ..MockComponentFs::default()
    };
    fs.nodes.insert(r"c:\".into(), MockComponentFs::dir(r"C:\", 0x1111));
    fs.nodes.insert(r"c:\users".into(), MockComponentFs::dir(r"C:\Users", 0x1111));
    fs.nodes.insert(r"c:\users\alice".into(), MockComponentFs::dir(r"C:\Users\alice", 0x1111));
    fs.nodes.insert(r"c:\users\alice\downloads".into(), MockComponentFs::dir(r"C:\Users\alice\Downloads", 0x1111));
    fs.nodes.insert(r"c:\users\alice\downloads\sample.exe".into(), MockComponentFs::file(r"C:\Users\alice\Downloads\sample.exe", 0x1111));

    let (hdl, norm) = walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap();
    assert_eq!(hdl, r"c:\users\alice\downloads\sample.exe");
    assert_eq!(norm, r"C:\Users\alice\Downloads\sample.exe");

    // 2. Intermediate junction to \\attacker\share stops at Downloads BEFORE leaf is ever opened.
    fs.opened_log.borrow_mut().clear();
    fs.nodes.insert(
        r"c:\users\alice\downloads".into(),
        HandleMetadata {
            is_disk: true,
            is_directory: true,
            is_reparse_point: true,
            volume_serial: 0,
            final_dos_path: String::new(),
        },
    );
    let err = walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err();
    assert_eq!(err, "reparse_target_mismatch");
    let opened = fs.opened_log.borrow();
    assert!(
        !opened.iter().any(|(_, comp, _)| comp.eq_ignore_ascii_case("sample.exe")),
        "leaf was opened past a reparse junction: {opened:?}"
    );
    drop(opened);

    // 3. Root SUBST / UNC redirect stops immediately at root with zero child opens.
    fs.opened_log.borrow_mut().clear();
    fs.nodes.insert(
        r"c:\".into(),
        HandleMetadata {
            is_disk: true,
            is_directory: true,
            is_reparse_point: false,
            volume_serial: 0x1111,
            final_dos_path: r"\\?\UNC\attacker\share\".to_string(),
        },
    );
    assert_eq!(
        walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err(),
        "reparse_target_mismatch"
    );
    assert_eq!(fs.opened_log.borrow().len(), 1);

    // 4. Volume mount point hop (volume serial changes mid-path) stops before leaf.
    fs.nodes.insert(r"c:\".into(), MockComponentFs::dir(r"C:\", 0x1111));
    fs.nodes.insert(
        r"c:\users\alice\downloads".into(),
        MockComponentFs::dir(r"C:\Users\alice\Downloads", 0x9999),
    );
    fs.opened_log.borrow_mut().clear();
    assert_eq!(
        walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err(),
        "reparse_target_mismatch"
    );
    assert!(!fs.opened_log.borrow().iter().any(|(_, c, _)| c == "sample.exe"));

    // 5. 8.3 short-name directory alias (CONFIG~1 -> config) refused BEFORE opening SAM.
    fs.nodes.insert(r"c:\windows".into(), MockComponentFs::dir(r"C:\Windows", 0x1111));
    fs.nodes.insert(r"c:\windows\system32".into(), MockComponentFs::dir(r"C:\Windows\System32", 0x1111));
    fs.nodes.insert(
        r"c:\windows\system32\config~1".into(),
        MockComponentFs::dir(r"C:\Windows\System32\config", 0x1111),
    );
    fs.nodes.insert(
        r"c:\windows\system32\config~1\sam".into(),
        MockComponentFs::file(r"C:\Windows\System32\config\SAM", 0x1111),
    );
    fs.opened_log.borrow_mut().clear();
    assert_eq!(
        walk_verified_path(&fs, r"C:\Windows\System32\CONFIG~1\SAM").unwrap_err(),
        "reparse_target_mismatch"
    );
    assert!(!fs.opened_log.borrow().iter().any(|(_, c, _)| c.eq_ignore_ascii_case("SAM")));

    // 6. Leaf symlink refused; leaf directory refused; non-fixed drive refused with 0 opens.
    fs.nodes.insert(r"c:\users\alice\downloads".into(), MockComponentFs::dir(r"C:\Users\alice\Downloads", 0x1111));
    fs.nodes.insert(
        r"c:\users\alice\downloads\sample.exe".into(),
        HandleMetadata {
            is_disk: true,
            is_directory: false,
            is_reparse_point: true,
            volume_serial: 0,
            final_dos_path: String::new(),
        },
    );
    assert_eq!(
        walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err(),
        "reparse_target_mismatch"
    );
    fs.nodes.insert(
        r"c:\users\alice\downloads\sample.exe".into(),
        MockComponentFs::dir(r"C:\Users\alice\Downloads\sample.exe", 0x1111),
    );
    assert_eq!(
        walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err(),
        "not_a_file"
    );
    fs.fixed_drive_ok = false;
    fs.opened_log.borrow_mut().clear();
    assert_eq!(
        walk_verified_path(&fs, r"C:\Users\alice\Downloads\sample.exe").unwrap_err(),
        "drive_not_fixed"
    );
    assert!(fs.opened_log.borrow().is_empty());
}

#[cfg(unix)]
#[test]
fn f1_ads_read_bound_to_open_handle_ignores_swapped_parent_symlink() {
    use std::os::unix::fs::symlink;
    use vindex_ar::NativeEndpointHost;

    let dir = std::env::temp_dir().join(format!("vindex-ar-f1-ads-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let allowed = dir.join("allowed");
    let elsewhere = dir.join("elsewhere");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&elsewhere).unwrap();
    let sample = allowed.join("sample.exe");
    fs::write(&sample, b"payload").unwrap();
    let open_file = File::open(&sample).unwrap();

    // Swap parent directory to symlink pointing to attacker directory holding a fake ADS file.
    fs::remove_dir_all(&allowed).unwrap();
    symlink(&elsewhere, &allowed).unwrap();
    fs::write(
        elsewhere.join("sample.exe:Zone.Identifier"),
        b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://evil.invalid/x\r\n",
    )
    .unwrap();

    // Handle-bound read never re-resolves the path string.
    let got = NativeEndpointHost.read_zone_identifier(&open_file);
    let _ = fs::remove_dir_all(&dir);
    assert!(got.is_none(), "must not follow swapped parent symlink, got {got:?}");
}

#[test]
fn f3_target_policy_matches_shared_golden_vectors() {
    let raw = include_str!("fixtures/ar_target_policy_vectors.json");
    let doc: Value = serde_json::from_str(raw).expect("valid golden vector JSON");

    let fixture_roots: Vec<&str> = doc["registered_hash_image_roots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(fixture_roots.as_slice(), REGISTERED_HASH_IMAGE_ROOTS);

    for row in doc["hash_file_cases"].as_array().unwrap() {
        let input = row["input"].as_str().unwrap();
        let expect = row["expect"].as_str().unwrap();
        let res = validate_hash_file_target(input);
        if expect == "ok" {
            assert!(res.is_ok(), "hash_file expected ok for {input:?}, got {res:?}");
        } else {
            let want_err = row["rust_err"].as_str().unwrap();
            assert_eq!(res.unwrap_err(), want_err, "hash_file input={input:?}");
        }
    }

    for row in doc["investigate_ip_cases"].as_array().unwrap() {
        let input = row["input"].as_str().unwrap();
        let rust_raw = row["rust_raw"].as_str().unwrap();
        let res = validate_investigate_ip_target(input);
        if rust_raw == "ok" {
            assert!(res.is_ok(), "ip expected ok for {input:?}, got {res:?}");
        } else {
            let want_err = row["rust_err"].as_str().unwrap();
            assert_eq!(res.unwrap_err(), want_err, "ip input={input:?}");
        }
        if let Some(canon) = row["python_canonical"].as_str() {
            assert!(
                validate_investigate_ip_target(canon).is_ok(),
                "Rust must accept Python canonical form {canon:?} (from {input:?})"
            );
        }
    }
}

#[test]
fn f4_f6_f9_receipt_redaction_utf8_truncation_and_byte_bound() {
    // F4: scheme-less, protocol-relative, backslash, multi-@, and overlong >512B userinfo.
    assert_eq!(
        redact_zone_url("user:secret@host/path?token=abc").as_deref(),
        Some("host/path")
    );
    assert_eq!(redact_zone_url("user:secret@host").as_deref(), Some("host"));
    assert_eq!(
        redact_zone_url("//user:secret@host/path?token=abc").as_deref(),
        Some("//host/path")
    );
    assert_eq!(
        redact_zone_url(r"user:secret@host\dir\drop.exe?sas=1").as_deref(),
        Some(r"host\dir\drop.exe")
    );
    assert_eq!(
        redact_zone_url("https://a@b:secret@cdn.example.invalid:8443/drop.exe#frag").as_deref(),
        Some("https://cdn.example.invalid:8443/drop.exe")
    );
    assert_eq!(
        redact_zone_url("about:internet").as_deref(),
        Some("about:internet")
    );
    assert_eq!(
        redact_zone_url("file:///C:/Users/Public/a.exe").as_deref(),
        Some("file:///C:/Users/Public/a.exe")
    );
    assert_eq!(redact_zone_url("?token=secret"), None);
    assert_eq!(redact_zone_url("user:secret@"), None);
    assert_eq!(redact_zone_url("https://user:secret@"), None);
    let long_jwt = format!("https://{}@cdn.example.invalid/drop.exe?sas=1", "s".repeat(520));
    assert_eq!(
        redact_zone_url(&long_jwt).as_deref(),
        Some("https://cdn.example.invalid/drop.exe")
    );

    // F6: parse_zone_identifier never panics when byte 4096 splits a multi-byte UTF-8 char.
    let raw_mid_char = format!("a{}", "é".repeat(3000));
    assert!(parse_zone_identifier(&raw_mid_char).is_none());
    let raw_valid_prefix = format!(
        "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=user:secret@cdn.example.invalid/x.exe?tok=1\r\n# {}",
        "é".repeat(3000)
    );
    let parsed = parse_zone_identifier(&raw_valid_prefix).expect("valid prefix parsed");
    assert_eq!(parsed.zone_id, Some(3));
    assert_eq!(parsed.host_url.as_deref(), Some("cdn.example.invalid/x.exe"));

    // F9: sanitize_field enforces exact UTF-8 byte ceiling (<= max_len).
    for max_len in [0usize, 1, 2, 10, 11] {
        let raw = format!("{}é€🦀", "a".repeat(9));
        let out = sanitize_field(&raw, max_len);
        assert!(
            out.len() <= max_len,
            "sanitize_field exceeded max_len={max_len}: len={} ({out:?})",
            out.len()
        );
    }
}

#[test]
fn demowin_d3_normalize_final_dos_path_handles_multibyte_utf8_at_byte_8() {
    use vindex_ar_win32::normalize_final_dos_path;

    // `\\?\C:\` is 7 bytes; a multi-byte UTF-8 character starting at byte 7 spans byte 8.
    assert_eq!(
        normalize_final_dos_path(r"\\?\C:\é").as_deref(),
        Ok(r"C:\é")
    );
    assert_eq!(
        normalize_final_dos_path(r"\\?\C:\工\tool.exe").as_deref(),
        Ok(r"C:\工\tool.exe")
    );
    assert_eq!(
        normalize_final_dos_path(r"\\?\D:\🦀\app.exe").as_deref(),
        Ok(r"D:\🦀\app.exe")
    );
    assert_eq!(
        normalize_final_dos_path(r"\\?\UNC\server\share\a.exe"),
        Err("reparse_target_mismatch")
    );
    assert_eq!(
        normalize_final_dos_path(r"\\?\unc\server\share\a.exe"),
        Err("reparse_target_mismatch")
    );
}

#[cfg(windows)]
#[test]
fn demowin_d1_d2_windows_catalog_and_x500_rdn_authenticode() {
    for cat_bin in [
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    ] {
        let info = vindex_ar_win32::verify_authenticode(cat_bin, None);
        assert_eq!(
            info.status, "Valid",
            "catalog-signed OS binary {cat_bin} must verify Valid (got {info:?})"
        );
        assert!(
            info.catalog,
            "expected catalog=true for OS binary {cat_bin} (got {info:?})"
        );
        let rdns: Vec<String> = info
            .signer_subject
            .split(',')
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        assert!(
            rdns.iter().any(|r| r == "o=microsoft corporation"),
            "signer_subject for {cat_bin} must include X.500 RDN 'O=Microsoft Corporation' (got {:?})",
            info.signer_subject
        );
        assert!(
            info.issuer.contains("O=Microsoft Corporation"),
            "issuer for {cat_bin} must use X.500 RDN keys (got {:?})",
            info.issuer
        );
    }

    if std::path::Path::new(r"C:\Windows\Sysmon64.exe").exists() {
        let embedded = vindex_ar_win32::verify_authenticode(r"C:\Windows\Sysmon64.exe", None);
        assert_eq!(embedded.status, "Valid", "embedded signed Sysmon64: {embedded:?}");
        assert!(!embedded.catalog, "expected embedded signature (catalog=false): {embedded:?}");
        assert!(
            embedded.signer_subject.contains("O=Microsoft Corporation"),
            "embedded signer_subject must use X.500 RDN keys: {:?}",
            embedded.signer_subject
        );
    }
}

#[cfg(unix)]
#[test]
fn rr2_1_live_proc_argv_past_2kib_matched_and_past_32kib_never_clean() {
    use std::process::{Child, Command};
    use std::time::{Duration, Instant};
    use vindex_ar::envelope::{CompiledAction, VerifiedIntent};
    use vindex_ar::hunt::{run_hunt_ioc, HuntLimits};
    use vindex_ar::target::HuntQuery;
    use vindex_ar::EndpointHost;
    use vindex_ar_win32::{
        AuthenticodeInfo, HuntDiscoveryResult, HuntPersistenceResult, HuntProcessEnumResult,
        ProcessModulesSnapshot, ProcessSocket, ProcessTreeSnapshot, TcpOwner,
        MAX_PROC_CMDLINE_BYTES,
    };

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct ProcOnlyRealHost;
    impl EndpointHost for ProcOnlyRealHost {
        fn open_verified_file(&self, _: &str) -> Result<(std::fs::File, String), &'static str> { Err("unused") }
        fn read_zone_identifier(&self, _: &std::fs::File) -> Option<String> { None }
        fn verify_authenticode(&self, _: &str, _: Option<&std::fs::File>) -> AuthenticodeInfo { AuthenticodeInfo::default() }
        fn lookup_tcp_owner(&self, _: std::net::IpAddr) -> Result<Option<TcpOwner>, &'static str> { Err("unused") }
        fn enumerate_process_modules(&self, _: u32, _: u64) -> Result<ProcessModulesSnapshot, &'static str> { Err("unused") }
        fn snapshot_process_tree(&self, _: u32, _: u8, _: usize) -> Result<ProcessTreeSnapshot, &'static str> { Err("unused") }
        fn list_sockets_for_pids(&self, _: &[u32], _: usize) -> Result<(Vec<ProcessSocket>, bool), &'static str> { Err("unused") }
        fn hunt_limits(&self) -> HuntLimits { HuntLimits { max_processes: 4_096, ..Default::default() } }
        fn discover_hunt_roots(&self, _: &[String], _: usize) -> HuntDiscoveryResult { HuntDiscoveryResult::default() }
        fn enumerate_hunt_processes(&self, max_procs: usize) -> Result<HuntProcessEnumResult, &'static str> {
            vindex_ar_win32::enumerate_hunt_processes(max_procs)
        }
        fn collect_hunt_persistence(&self, _: Instant, _: usize) -> HuntPersistenceResult { HuntPersistenceResult::default() }
    }

    let run_name_hunt = |needle: &str| -> serde_json::Value {
        let q = HuntQuery {
            sha256: None, name: Some(needle.to_string()), persist: None, parent: None, extra_roots: vec![],
        };
        let intent = VerifiedIntent {
            action: CompiledAction::HuntIoc(q.clone()),
            target: format!("sha256=-,name={needle},persist=-,parent=-"),
            tenant_uuid: "00000000-0000-4000-8000-000000000001".into(),
            wazuh_instance_id: "wazuh-primary".into(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".into(),
            execution_id: "11111111-2222-4333-8444-555555555555".into(),
            nonce: "0".repeat(32),
            issued_at: 1_765_600_000,
            expires_at: 1_765_600_120,
            key_id: "ed25519:0123456789abcdef".into(),
            intent_sha256: "b".repeat(64),
        };
        serde_json::from_str(&run_hunt_ioc(&intent, "a-rr2", &q, &ProcOnlyRealHost, None).receipt_lines[0]).unwrap()
    };

    // 1) Fail-before reproducer: marker after 2.6 KiB of argv MUST now be found (never clean=true).
    let marker = format!("RR2_1_LIVE_MARKER_{}", std::process::id());
    let child1 = ChildGuard(Command::new("/bin/sh").args(["-c", "sleep 15", "rr2_probe", &"A".repeat(2_600), &marker]).spawn().expect("spawn 2.6k probe"));
    let pid1 = child1.0.id();
    std::thread::sleep(Duration::from_millis(80));
    let v1 = run_name_hunt(&marker);
    drop(child1);
    assert!(v1["hit_count"].as_u64().unwrap() >= 1 && v1["clean"] == false, "marker after 2.6 KiB argv must match: {v1}");
    assert!(v1["hits"].as_array().unwrap().iter().any(|h| h["location"] == format!("pid={pid1}")), "expected hit for pid={pid1}: {v1}");

    // 2) >32 KiB argv without marker MUST surface process_cmdline_cap -> status=partial, clean=false.
    let child2 = ChildGuard(Command::new("/bin/sh").args(["-c", "sleep 15", "rr2_cap", &"B".repeat(MAX_PROC_CMDLINE_BYTES as usize + 128)]).spawn().expect("spawn >32k probe"));
    let pid2 = child2.0.id();
    std::thread::sleep(Duration::from_millis(80));
    let v2 = run_name_hunt(&format!("RR2_1_ABSENT_{}", std::process::id()));
    drop(child2);
    assert_eq!((&v2["clean"], &v2["status"], &v2["scan_truncated"]), (&serde_json::json!(false), &serde_json::json!("partial"), &serde_json::json!(true)));
    assert!(v2["truncation_reasons"].as_array().unwrap().iter().any(|r| r == "process_cmdline_cap"), "expected process_cmdline_cap: {v2}");
    assert!(v2["skipped_scopes"].as_array().unwrap().iter().any(|s| s == &format!("process_cmdline_cap:pid={pid2}")), "expected pid={pid2} scope: {v2}");
}
