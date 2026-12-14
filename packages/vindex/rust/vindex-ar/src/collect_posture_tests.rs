use super::*;
use crate::envelope::{CompiledAction, VerifiedIntent};
use crate::target::validate_collect_posture_target;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use vindex_ar_win32::{
    AuthenticodeInfo, CollectPostureSnapshot, FileCacheKey, ProcessModulesSnapshot,
    ProcessSocket, ProcessTreeSnapshot, TcpOwner,
};

struct FakePostureHost {
    snap: CollectPostureSnapshot,
    files: BTreeMap<String, (PathBuf, FileCacheKey, AuthenticodeInfo)>,
    cache_path: Option<PathBuf>,
    open_calls: AtomicUsize,
    verify_calls: AtomicUsize,
}

impl EndpointHost for FakePostureHost {
    fn open_verified_file(&self, canonical_target: &str) -> Result<(File, String), &'static str> {
        self.open_calls.fetch_add(1, Ordering::Relaxed);
        let low = canonical_target.to_ascii_lowercase();
        let (p, _, _) = self.files.get(&low).ok_or("path_missing")?;
        let f = File::open(p).map_err(|_| "open_failed")?;
        Ok((f, canonical_target.to_string()))
    }
    fn read_zone_identifier(&self, _open_file: &File) -> Option<String> {
        None
    }
    fn verify_authenticode(&self, path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        self.verify_calls.fetch_add(1, Ordering::Relaxed);
        self.files
            .get(&path.to_ascii_lowercase())
            .map(|(_, _, a)| a.clone())
            .unwrap_or_default()
    }
    fn lookup_tcp_owner(&self, _target_ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        Err("unused")
    }
    fn enumerate_process_modules(
        &self,
        _pid: u32,
        _create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str> {
        Err("unused")
    }
    fn snapshot_process_tree(
        &self,
        _pid: u32,
        _max_depth: u8,
        _max_procs: usize,
    ) -> Result<ProcessTreeSnapshot, &'static str> {
        Err("unused")
    }
    fn list_sockets_for_pids(
        &self,
        _pids: &[u32],
        _max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        Err("unused")
    }
    fn collect_posture_inventory(
        &self,
        include_services: bool,
        include_listening_ports: bool,
        include_autoruns: bool,
        _deadline: Instant,
    ) -> Result<CollectPostureSnapshot, &'static str> {
        Ok(CollectPostureSnapshot {
            services: if include_services {
                self.snap.services.clone()
            } else {
                Vec::new()
            },
            listening_ports: if include_listening_ports {
                self.snap.listening_ports.clone()
            } else {
                Vec::new()
            },
            autoruns: if include_autoruns {
                self.snap.autoruns.clone()
            } else {
                Vec::new()
            },
            truncated: self.snap.truncated,
            skipped_scopes: self.snap.skipped_scopes.clone(),
        })
    }
    fn query_file_cache_key(&self, open_file: &File) -> Option<FileCacheKey> {
        let sz = open_file.metadata().ok()?.len();
        self.files
            .values()
            .find(|(_, fk, _)| fk.file_size == sz)
            .map(|(_, fk, _)| *fk)
    }
    fn pe_cache_path(&self) -> Option<PathBuf> {
        self.cache_path.clone()
    }
}

fn mk_verified(target: &CollectPostureTarget, raw_target: &str) -> VerifiedIntent {
    VerifiedIntent {
        action: CompiledAction::CollectPosture(target.clone()),
        target: raw_target.to_string(),
        tenant_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
        wazuh_instance_id: "dev-wz-01".to_string(),
        enrollment_ref: format!("sha256:{}", "a".repeat(64)),
        agent_id: "007".to_string(),
        execution_id: "22222222-2222-4222-8222-222222222222".to_string(),
        nonce: "0".repeat(32),
        issued_at: 1_760_000_000,
        expires_at: 1_760_000_300,
        key_id: "ed25519:0123456789abcdef".to_string(),
        intent_sha256: "f".repeat(64),
    }
}

fn reassemble_lines(lines: &[String]) -> serde_json::Value {
    if lines.len() == 1 {
        return serde_json::from_str(&lines[0]).unwrap();
    }
    let mut raw = Vec::new();
    for line in lines {
        assert!(
            line.len() <= MAX_COLLECT_POSTURE_PART_BYTES,
            "part {} > 12 KiB",
            line.len()
        );
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let chunk = BASE64
            .decode(v["payload_chunk_b64"].as_str().unwrap())
            .unwrap();
        raw.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&raw).unwrap()
}

#[test]
fn target_validator_enforces_canonical_sorted_kinds_and_hash_alignment() {
    let t = validate_collect_posture_target(
        "kinds=autoruns+listening_ports+services,s=-,p=-,a=-",
    )
    .unwrap();
    assert!(t.include_services && t.include_listening_ports && t.include_autoruns);
    assert!(t.known_services_sha256.is_none());

    let h = "a".repeat(64);
    let t2 = validate_collect_posture_target(&format!(
        "kinds=listening_ports+services,s={h},p={h},a=-"
    ))
    .unwrap();
    assert!(!t2.include_autoruns);
    assert_eq!(t2.known_services_sha256.as_deref(), Some(h.as_str()));

    // Reject unsorted kinds
    assert!(validate_collect_posture_target("kinds=services+autoruns,s=-,p=-,a=-").is_err());
    // Reject hash supplied for unrequested kind
    assert!(
        validate_collect_posture_target(&format!("kinds=services,s=-,p={h},a=-")).is_err()
    );
    // Reject uppercase hex
    let bad_h = "A".repeat(64);
    assert!(
        validate_collect_posture_target(&format!("kinds=services,s={bad_h},p=-,a=-")).is_err()
    );
    // Reject extra field / shell injection
    assert!(validate_collect_posture_target("kinds=services,s=-,p=-,a=-;whoami").is_err());
}

#[test]
fn hash_gate_unchanged_emits_under_500b_and_cache_skips_reverify() {
    let dir = std::env::temp_dir().join(format!("vindex-cp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let svchost_tmp = dir.join("svchost.bin");
    let mut f = File::create(&svchost_tmp).unwrap();
    f.write_all(b"MZ-fake-svchost-bytes-12345").unwrap();
    let svchost_len = f.metadata().unwrap().len();

    let listener_tmp = dir.join("listener.bin");
    let mut f2 = File::create(&listener_tmp).unwrap();
    f2.write_all(b"MZ-unsigned-listener").unwrap();
    let listener_len = f2.metadata().unwrap().len();

    let mut files = BTreeMap::new();
    files.insert(
        r"c:\windows\system32\svchost.exe".to_string(),
        (
            svchost_tmp,
            FileCacheKey {
                volume_serial: 1,
                file_index_hi: 0,
                file_index_lo: 10,
                file_size: svchost_len,
                change_time_100ns: 999,
            },
            AuthenticodeInfo {
                status: "Valid",
                signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                issuer: "CN=Microsoft PCA".to_string(),
                catalog: true,
            },
        ),
    );
    files.insert(
        r"c:\users\public\drop.exe".to_string(),
        (
            listener_tmp,
            FileCacheKey {
                volume_serial: 1,
                file_index_hi: 0,
                file_index_lo: 20,
                file_size: listener_len,
                change_time_100ns: 1000,
            },
            AuthenticodeInfo {
                status: "NotSigned",
                signer_subject: String::new(),
                issuer: String::new(),
                catalog: false,
            },
        ),
    );

    let snap = CollectPostureSnapshot {
        services: vec![
            PostureServiceRaw {
                name: "Dnscache".to_string(),
                display_name: "DNS Client".to_string(),
                status: "running".to_string(),
                start_type: "auto".to_string(),
                service_type: "share_process".to_string(),
                image_path: r"C:\Windows\System32\svchost.exe -k NetworkService --token secret123".to_string(),
                service_dll: String::new(),
                user_account: "NT AUTHORITY\\NetworkService".to_string(),
                pid: Some(768),
            },
            PostureServiceRaw {
                name: "UncSvc".to_string(),
                display_name: "UNC Svc".to_string(),
                status: "stopped".to_string(),
                start_type: "manual".to_string(),
                service_type: "own_process".to_string(),
                image_path: r"\\192.0.2.5\share\evil.exe".to_string(),
                service_dll: String::new(),
                user_account: "LocalSystem".to_string(),
                pid: None,
            },
        ],
        listening_ports: vec![
            PosturePortRaw {
                protocol: "tcp".to_string(),
                local_address: "0.0.0.0".to_string(),
                local_port: 18443,
                state: "listening".to_string(),
                pid: 4444,
                process_name: "drop.exe".to_string(),
                executable_path: r"C:\Users\Public\drop.exe".to_string(),
            },
            // Valid signed ephemeral UDP client port >= 49152 -> filtered out
            PosturePortRaw {
                protocol: "udp".to_string(),
                local_address: "0.0.0.0".to_string(),
                local_port: 55180,
                state: "bound".to_string(),
                pid: 768,
                process_name: "svchost.exe".to_string(),
                executable_path: r"C:\Windows\System32\svchost.exe".to_string(),
            },
            // Unsigned UDP listener on 55181 -> MUST BE KEPT!
            PosturePortRaw {
                protocol: "udp".to_string(),
                local_address: "0.0.0.0".to_string(),
                local_port: 55181,
                state: "bound".to_string(),
                pid: 4444,
                process_name: "drop.exe".to_string(),
                executable_path: r"C:\Users\Public\drop.exe".to_string(),
            },
        ],
        autoruns: vec![PostureAutorunRaw {
            category: "run".to_string(),
            location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_string(),
            name: "Demo".to_string(),
            value: r#"C:\Windows\System32\svchost.exe --password hunter2"#.to_string(),
        }],
        truncated: false,
        skipped_scopes: Vec::new(),
    };

    let cache_file = dir.join("pe_sig_cache.v1");
    let host = FakePostureHost {
        snap,
        files,
        cache_path: Some(cache_file),
        open_calls: AtomicUsize::new(0),
        verify_calls: AtomicUsize::new(0),
    };
    let key = [0x42u8; 32];
    let now = 1_760_000_050i64;

    // Pass 1 (cold): collects all 3 kinds, redacts secrets, skips UNC open, populates cache
    let t1_str = "kinds=autoruns+listening_ports+services,s=-,p=-,a=-";
    let t1 = validate_collect_posture_target(t1_str).unwrap();
    let out1 = run_collect_posture(&mk_verified(&t1, t1_str), "", &t1, &host, now, Some(&key));
    assert!(out1.ok);
    let body1 = reassemble_lines(&out1.receipt_lines);
    assert_eq!(body1["status"], "ok");
    assert!(!out1.receipt_json.contains("secret123"));
    assert!(!out1.receipt_json.contains("hunter2"));
    let ps1 = &body1["posture_snapshot"];
    // Ephemeral signed UDP 55180 dropped, unsigned UDP 55181 kept -> 2 ports
    assert_eq!(ps1["counts"]["listening_ports"], 2);
    // Only 2 real disk opens (svchost + drop.exe; UNC never opened)
    assert_eq!(host.open_calls.load(Ordering::Relaxed), 2);
    assert_eq!(host.verify_calls.load(Ordering::Relaxed), 2);

    let hs = ps1["hashes"]["services"].as_str().unwrap();
    let hp = ps1["hashes"]["listening_ports"].as_str().unwrap();
    let ha = ps1["hashes"]["autoruns"].as_str().unwrap();

    // Pass 2 (warm, identical hashes): <500 B unchanged heartbeat; svchost cache hit (only drop.exe re-verified!)
    let t2_str = format!("kinds=autoruns+listening_ports+services,s={hs},p={hp},a={ha}");
    let t2 = validate_collect_posture_target(&t2_str).unwrap();
    let out2 = run_collect_posture(&mk_verified(&t2, &t2_str), "", &t2, &host, now + 30, Some(&key));
    assert!(out2.ok);
    assert_eq!(out2.receipt_lines.len(), 1);
    assert!(
        out2.receipt_lines[0].len() < 500,
        "unchanged heartbeat must be <500 B, got {}",
        out2.receipt_lines[0].len()
    );
    let body2: serde_json::Value = serde_json::from_str(&out2.receipt_lines[0]).unwrap();
    assert_eq!(body2["status"], "unchanged");
    assert!(body2.get("posture_snapshot").is_none());
    // verify_calls incremented by ONLY 1 (mutable-root drop.exe re-verified; svchost hit pe_sig_cache!)
    assert_eq!(host.verify_calls.load(Ordering::Relaxed), 3);

    // Pass 3 (mixed: services+autoruns unchanged, listening_ports changed): only ports serialized!
    let bad_hp = "0".repeat(64);
    let t3_str = format!("kinds=autoruns+listening_ports+services,s={hs},p={bad_hp},a={ha}");
    let t3 = validate_collect_posture_target(&t3_str).unwrap();
    let out3 = run_collect_posture(&mk_verified(&t3, &t3_str), "", &t3, &host, now + 60, Some(&key));
    assert!(out3.ok);
    let body3 = reassemble_lines(&out3.receipt_lines);
    assert_eq!(body3["status"], "ok");
    assert!(body3["posture_snapshot"].get("services").is_none());
    assert!(body3["posture_snapshot"].get("autoruns").is_none());
    assert_eq!(
        body3["posture_snapshot"]["listening_ports"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn large_snapshot_chunks_strictly_under_12_kib_per_line() {
    let mut services = Vec::new();
    for i in 0..260usize {
        services.push(PostureServiceRaw {
            name: format!("ServiceName{i:03}"),
            display_name: format!("Display Name For Service {i:03}"),
            status: if i % 3 == 0 { "running" } else { "stopped" }.to_string(),
            start_type: "auto".to_string(),
            service_type: "share_process".to_string(),
            image_path: format!(r"C:\Windows\System32\svchost.exe -k group{i}"),
            service_dll: format!(r"C:\Windows\System32\svc_{i:03}.dll"),
            user_account: "LocalSystem".to_string(),
            pid: if i % 3 == 0 { Some(1000 + i as u32) } else { None },
        });
    }
    let host = FakePostureHost {
        snap: CollectPostureSnapshot {
            services,
            listening_ports: Vec::new(),
            autoruns: Vec::new(),
            truncated: false,
            skipped_scopes: Vec::new(),
        },
        files: BTreeMap::new(),
        cache_path: None,
        open_calls: AtomicUsize::new(0),
        verify_calls: AtomicUsize::new(0),
    };
    let t_str = "kinds=services,s=-,p=-,a=-";
    let t = validate_collect_posture_target(t_str).unwrap();
    let key = [0x99u8; 32];
    let out = run_collect_posture(&mk_verified(&t, t_str), "", &t, &host, 1_760_000_000, Some(&key));
    assert!(out.ok);
    assert!(out.receipt_lines.len() >= 2 && out.receipt_lines.len() <= MAX_COLLECT_POSTURE_PARTS);
    for (idx, line) in out.receipt_lines.iter().enumerate() {
        assert!(
            line.len() <= MAX_COLLECT_POSTURE_PART_BYTES,
            "part {idx} exceeded 12 KiB: {} bytes",
            line.len()
        );
    }
    let body = reassemble_lines(&out.receipt_lines);
    assert_eq!(body["soc_ar"], "collect_posture");
    assert_eq!(body["posture_snapshot"]["services"].as_array().unwrap().len(), 260);
}
