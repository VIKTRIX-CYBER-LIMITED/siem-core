#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use vindex_ar::client_keys::LocalAgentIdentity;
use vindex_ar::envelope::{canonical_intent_bytes, RawArIntent};
use vindex_ar::nonce::{FileNonceStore, MemoryNonceStore};
use vindex_ar::pinned_keys::PinnedKey;
use vindex_ar::{execute_stdin_line, EndpointHost};
use vindex_ar_win32::{AuthenticodeInfo, TcpOwner};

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

    fn read_zone_identifier(&self, _canonical_target: &str) -> Option<String> {
        self.zone_ads.clone()
    }

    fn verify_authenticode(&self, _path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        self.auth_info.clone()
    }

    fn lookup_tcp_owner(&self, _target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        self.tcp_owner.clone()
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
