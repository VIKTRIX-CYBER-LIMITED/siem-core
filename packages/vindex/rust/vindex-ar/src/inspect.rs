use crate::envelope::VerifiedIntent;
use crate::receipt::{
    max_chunked_payload_bytes, redact_cmdline, sanitize_field, ArReceiptBody, ModuleReceipt,
    ProcessNodeReceipt, SocketReceipt, MAX_RECEIPT_PART_BYTES,
};
use crate::{finish_outcome, stream_sha256_bounded, verified_body, EndpointHost, ExecutionOutcome};
use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom};
use std::time::{Duration, Instant};
use vindex_ar_win32::{AuthenticodeInfo, LoadedModule, ProcessSocket};

pub const MAX_MODULES_RETURNED: usize = 64;
pub const MAX_MODULES_SCANNED: usize = 256;
pub const MAX_MODULE_HASH_BYTES: u64 = 64 * 1024 * 1024;
pub const INSPECT_MODULES_DEADLINE_SECS: u64 = 10;
pub const MAX_TREE_PROCS: usize = 64;
pub const MAX_TREE_SOCKETS: usize = 128;
const MAX_SOCKET_SCAN: usize = 512;

/// OCSF 1.8.0 `digital_signature.state_id` matching `adapters/decoders/transforms.py`.
pub fn authenticode_state_id(status: &str) -> u8 {
    match status {
        "Valid" => 1,
        "Expired" => 2,
        "Revoked" => 3,
        "Suspended" => 4,
        "Pending" => 5,
        "Untrusted" => 6,
        "Distrusted" => 7,
        "WrongUsage" => 8,
        "HashMismatch" | "Bad" => 9,
        "Broken" => 10,
        "NotSigned" => 99,
        _ => 0,
    }
}

/// True iff Authenticode is `Valid` and the leaf certificate's X.500 RDN list includes
/// `O=Microsoft Corporation` (matching `core/provenance_claims.py:_MICROSOFT_ORG`).
pub fn is_microsoft_valid(auth: &AuthenticodeInfo) -> bool {
    if auth.status != "Valid" {
        return false;
    }
    auth.signer_subject
        .split(',')
        .any(|rdn| rdn.trim().eq_ignore_ascii_case("o=microsoft corporation"))
}

fn is_os_system_dll_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with(r"c:\windows\system32\")
        || lower.starts_with(r"c:\windows\syswow64\")
        || lower.starts_with(r"c:\windows\winsxs\")
}

fn is_mutable_root_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(r"\users\")
        || lower.contains(r"\appdata\")
        || lower.contains(r"\temp\")
        || lower.contains(r"\tmp\")
        || lower.contains(r"\downloads\")
        || lower.contains(r"\programdata\")
        || lower.contains(r"\inetpub\")
}

fn basename_of(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    sanitize_field(base, 256)
}

fn pre_scan_bucket(path: &str) -> u8 {
    if is_mutable_root_path(path) {
        0
    } else if !is_os_system_dll_path(path) {
        1
    } else {
        2
    }
}

fn module_rank(m: &ModuleReceipt) -> (u8, String) {
    let is_valid = m.signature_state_id == 1;
    let is_ms = is_valid
        && m.signer_subject
            .split(',')
            .any(|rdn| rdn.trim().eq_ignore_ascii_case("o=microsoft corporation"));
    let mutable = is_mutable_root_path(&m.path);
    let os_sys = is_os_system_dll_path(&m.path);
    let tier = if !is_valid && mutable {
        0
    } else if !is_valid {
        1
    } else if !is_ms && mutable {
        2
    } else if !is_ms {
        3
    } else if !os_sys {
        4
    } else {
        5
    };
    (tier, m.path.to_ascii_lowercase())
}

fn inspect_one_module(
    loaded: &LoadedModule,
    host: &dyn EndpointHost,
    deadline: Instant,
) -> (ModuleReceipt, bool) {
    let clean_path = sanitize_field(&loaded.path, 512);
    let name = basename_of(&clean_path);
    let base_address = format!("0x{:x}", loaded.base_address);

    let mut incomplete = false;
    let (auth, sha256) = match host.open_verified_file(&clean_path) {
        Ok((mut file, final_path)) if final_path.eq_ignore_ascii_case(&clean_path) => {
            let auth = host.verify_authenticode(&clean_path, Some(&file));
            let sha = if is_microsoft_valid(&auth) {
                None
            } else {
                match file
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| "hash_failed")
                    .and_then(|_| stream_sha256_bounded(&mut file, MAX_MODULE_HASH_BYTES, deadline))
                {
                    Ok(h) => Some(h),
                    Err(_) => {
                        incomplete = true;
                        None
                    }
                }
            };
            (auth, sha)
        }
        _ => {
            incomplete = true;
            (AuthenticodeInfo::default(), None)
        }
    };

    let state_id = authenticode_state_id(auth.status);
    (
        ModuleReceipt {
            path: clean_path,
            name,
            base_address,
            sha256,
            signature_status: auth.status.to_string(),
            signature_state_id: state_id,
            signer_subject: sanitize_field(&auth.signer_subject, 256),
            issuer: sanitize_field(&auth.issuer, 256),
            catalog: auth.catalog,
        },
        incomplete,
    )
}

fn canonical_body_len(body: &ArReceiptBody) -> usize {
    serde_json::to_value(body)
        .ok()
        .and_then(|v| serde_json::to_string(&v).ok())
        .map(|s| s.len())
        .unwrap_or(usize::MAX)
}

fn trim_modules_to_chunk_budget(body: &mut ArReceiptBody, has_hmac: bool) {
    let budget = max_chunked_payload_bytes(body, has_hmac, MAX_RECEIPT_PART_BYTES);
    if budget == 0 {
        body.modules_truncated = Some(true);
        return;
    }
    while canonical_body_len(body) > budget {
        let popped = body
            .modules
            .as_mut()
            .and_then(|list| if list.len() > 1 { list.pop() } else { None });
        body.modules_truncated = Some(true);
        if popped.is_none() {
            break;
        }
    }
}

fn trim_tree_to_chunk_budget(body: &mut ArReceiptBody, has_hmac: bool) {
    let budget = max_chunked_payload_bytes(body, has_hmac, MAX_RECEIPT_PART_BYTES);
    if budget == 0 {
        body.processes_truncated = Some(true);
        body.sockets_truncated = Some(true);
        return;
    }
    while canonical_body_len(body) > budget {
        if let Some(socks) = body.sockets.as_mut() {
            if !socks.is_empty() {
                socks.pop();
                body.sockets_truncated = Some(true);
                continue;
            }
        }
        if let Some(procs) = body.processes.as_mut() {
            if procs.len() > 1 {
                procs.pop();
                body.processes_truncated = Some(true);
                continue;
            }
        }
        body.processes_truncated = Some(true);
        break;
    }
}

pub fn run_inspect_process_modules(
    verified: &VerifiedIntent,
    alert_id: &str,
    pid: u32,
    create_time_100ns: u64,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let snap = match host.enumerate_process_modules(pid, create_time_100ns) {
        Ok(s) => s,
        Err(err_code) => {
            let is_refusal = err_code == "protected_target";
            let mut body = verified_body(
                verified,
                alert_id,
                "inspect_process_modules",
                false,
                if is_refusal { "refused" } else { "error" },
            );
            body.ocsf_class_uids = vec![5011];
            body.pid = Some(pid);
            body.create_time_100ns = Some(create_time_100ns);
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

    let deadline = Instant::now() + Duration::from_secs(INSPECT_MODULES_DEADLINE_SECS);
    let mut raw_modules = snap.modules;
    raw_modules.sort_by(|a, b| {
        pre_scan_bucket(&a.path)
            .cmp(&pre_scan_bucket(&b.path))
            .then_with(|| a.path.to_ascii_lowercase().cmp(&b.path.to_ascii_lowercase()))
    });

    let mut truncated = snap.truncated
        || (snap.total_observed as usize) > MAX_MODULES_RETURNED
        || raw_modules.len() > MAX_MODULES_RETURNED;
    let mut scanned = Vec::with_capacity(raw_modules.len().min(MAX_MODULES_SCANNED));
    for m in raw_modules.iter().take(MAX_MODULES_SCANNED) {
        if Instant::now() > deadline {
            truncated = true;
            break;
        }
        let (receipt, incomplete) = inspect_one_module(m, host, deadline);
        if incomplete {
            truncated = true;
        }
        scanned.push(receipt);
    }
    if raw_modules.len() > MAX_MODULES_SCANNED {
        truncated = true;
    }

    scanned.sort_by_key(module_rank);
    if scanned.len() > MAX_MODULES_RETURNED {
        scanned.truncate(MAX_MODULES_RETURNED);
        truncated = true;
    }

    let mut body = verified_body(verified, alert_id, "inspect_process_modules", true, "ok");
    body.ocsf_class_uids = vec![5011];
    body.pid = Some(snap.pid);
    body.create_time_100ns = Some(snap.create_time_100ns);
    body.image = Some(sanitize_field(&snap.image_path, 512));
    body.total_modules = Some(snap.total_observed);
    body.modules = Some(scanned);
    body.modules_truncated = Some(truncated);
    trim_modules_to_chunk_budget(&mut body, hmac_key.is_some());
    finish_outcome(0, true, None, body, hmac_key)
}

fn socket_priority(sock: &ProcessSocket, primary_pids: &BTreeSet<u32>) -> (u8, u8, u8, u32, u16) {
    let is_ancestor = u8::from(!primary_pids.contains(&sock.pid));
    let is_udp = u8::from(sock.protocol != "tcp");
    let state_rank = match sock.state_id {
        1 => 0,  // ESTABLISHED
        2 => 1,  // SYN_SENT
        10 => 2, // LISTEN
        _ => 3,
    };
    (is_ancestor, is_udp, state_rank, sock.pid, sock.local_port)
}

pub fn run_inspect_process_tree_sockets(
    verified: &VerifiedIntent,
    alert_id: &str,
    pid: u32,
    max_depth: u8,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let tree = match host.snapshot_process_tree(pid, max_depth, MAX_TREE_PROCS) {
        Ok(res) => res,
        Err(err_code) => {
            let mut body = verified_body(
                verified,
                alert_id,
                "inspect_process_tree_sockets",
                false,
                "error",
            );
            body.ocsf_class_uids = vec![5015, 5012];
            body.pid = Some(pid);
            body.max_depth = Some(max_depth);
            body.error = Some(err_code.to_string());
            return finish_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };
    let procs_truncated = tree.truncated;
    let nodes = tree.nodes;

    let mut all_pids: Vec<u32> = Vec::with_capacity(nodes.len());
    let mut primary_pids: BTreeSet<u32> = BTreeSet::new();
    let mut proc_receipts: Vec<ProcessNodeReceipt> = Vec::with_capacity(nodes.len());

    for node in nodes {
        let entry = node.entry;
        let depth = node.depth;
        let relation = node.relation;
        all_pids.push(entry.pid);
        if depth >= 0 {
            primary_pids.insert(entry.pid);
        }
        let name = if !entry.exe_name.is_empty() {
            sanitize_field(&entry.exe_name, 256)
        } else {
            basename_of(&entry.image_path)
        };
        proc_receipts.push(ProcessNodeReceipt {
            pid: entry.pid,
            ppid: entry.ppid,
            depth,
            relation: relation.to_string(),
            name,
            path: sanitize_field(&entry.image_path, 512),
            create_time_100ns: entry.create_time_100ns,
            cmd_line: redact_cmdline(&entry.cmd_line),
            user_sid: sanitize_field(&entry.user_sid, 128),
            integrity: sanitize_field(&entry.integrity, 32),
            integrity_id: entry.integrity_id,
        });
    }

    let (mut raw_sockets, mut socks_truncated) = match host.list_sockets_for_pids(
        &all_pids,
        MAX_SOCKET_SCAN,
    ) {
        Ok(res) => res,
        Err(err_code) => {
            let mut body = verified_body(
                verified,
                alert_id,
                "inspect_process_tree_sockets",
                false,
                "error",
            );
            body.ocsf_class_uids = vec![5015, 5012];
            body.pid = Some(pid);
            body.max_depth = Some(max_depth);
            body.error = Some(err_code.to_string());
            return finish_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };

    raw_sockets.sort_by_key(|s| socket_priority(s, &primary_pids));
    if raw_sockets.len() > MAX_TREE_SOCKETS {
        raw_sockets.truncate(MAX_TREE_SOCKETS);
        socks_truncated = true;
    }

    let socket_receipts: Vec<SocketReceipt> = raw_sockets
        .into_iter()
        .map(|s| SocketReceipt {
            pid: s.pid,
            protocol: s.protocol.to_string(),
            ip_version: s.ip_version,
            local_ip: sanitize_field(&s.local_ip, 64),
            local_port: s.local_port,
            remote_ip: s.remote_ip.map(|ip| sanitize_field(&ip, 64)),
            remote_port: s.remote_port,
            state: s.state.to_string(),
            state_id: s.state_id,
            direction_id: s.direction_id,
        })
        .collect();

    let mut body = verified_body(verified, alert_id, "inspect_process_tree_sockets", true, "ok");
    body.ocsf_class_uids = vec![5015, 5012];
    body.pid = Some(pid);
    body.max_depth = Some(max_depth);
    body.processes = Some(proc_receipts);
    body.processes_truncated = Some(procs_truncated);
    body.sockets = Some(socket_receipts);
    body.sockets_truncated = Some(socks_truncated);
    trim_tree_to_chunk_budget(&mut body, hmac_key.is_some());
    finish_outcome(0, true, None, body, hmac_key)
}
