#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vindex_ar::receipt::{
    redact_cmdline, serialize_receipt_parts, ArReceiptBody, ModuleReceipt, ReceiptMeta,
    MAX_CMDLINE_LEN, MAX_RECEIPT_PARTS, MAX_RECEIPT_PART_BYTES, MAX_RECEIPT_TOTAL_BYTES,
};

const EXEC_ID: &str = "11111111-2222-4333-8444-555555555555";
const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const INTENT_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn test_meta(alert_id: &str) -> ReceiptMeta {
    ReceiptMeta {
        execution_id: EXEC_ID.to_string(),
        agent_id: "007".to_string(),
        alert_id: alert_id.to_string(),
        nonce: NONCE.to_string(),
        intent_sha256: INTENT_SHA.to_string(),
    }
}

#[test]
fn chunked_receipt_single_three_part_and_over_cap_fail_closed() {
    let key = [0x42u8; 32];

    // 1. Small receipt fits in a single part (part_index=0, part_count=1).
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

    // 2. ~30 KiB module payload splits cleanly into exactly 3 signed parts, each <= 16 KiB.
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

    let mut reassembled = Vec::new();
    let mut expected_sha = String::new();
    for (idx, line) in parts.iter().enumerate() {
        assert!(
            line.len() <= MAX_RECEIPT_PART_BYTES,
            "part {idx} exceeded 16 KiB: {}",
            line.len()
        );
        let obj = verify_part_hmac(line, &key);
        assert_eq!(obj["part_index"], idx as u64);
        assert_eq!(obj["part_count"], 3);
        assert_eq!(obj["execution_id"], EXEC_ID);
        assert_eq!(obj["agent_id"], "007");
        assert_eq!(obj["nonce"], NONCE);
        assert_eq!(obj["intent_sha256"], INTENT_SHA);
        let sha = obj["payload_sha256"].as_str().unwrap();
        if expected_sha.is_empty() {
            expected_sha = sha.to_string();
        } else {
            assert_eq!(sha, expected_sha);
        }
        let b64 = obj["payload_chunk_b64"].as_str().unwrap();
        let raw = BASE64.decode(b64.as_bytes()).expect("valid base64 chunk");
        reassembled.extend_from_slice(&raw);
    }
    let got_sha: String = Sha256::digest(&reassembled)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got_sha, expected_sha);
    let inner: Value = serde_json::from_slice(&reassembled).expect("reassembled JSON valid");
    assert_eq!(inner["execution_id"], EXEC_ID);
    assert_eq!(inner["soc_ar"], "inspect_process_modules");
    assert_eq!(inner["modules"].as_array().unwrap().len(), 72);

    // 3. Over-cap (> 4 parts) fails closed with a single signed receipt_oversized error.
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
    assert_eq!(err_obj["part_index"], 0);
    assert_eq!(err_obj["part_count"], 1);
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
