#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use vindex_ar::client_keys::LocalAgentIdentity;
use vindex_ar::nonce::FileNonceStore;
use vindex_ar::pinned_keys::{compiled_pinned_keys, PinnedKey};
use vindex_ar::{execute_stdin_line, EndpointHost, NativeEndpointHost, MAX_STDIN_BYTES};

struct MainEndpointHost {
    pe_cache_path: PathBuf,
    meta_cache: std::cell::RefCell<vindex_ar_win32::VerifiedMetadataCache>,
}

impl EndpointHost for MainEndpointHost {
    fn open_verified_file(
        &self,
        canonical_target: &str,
    ) -> Result<(std::fs::File, String), &'static str> {
        NativeEndpointHost.open_verified_file(canonical_target)
    }

    fn read_zone_identifier(&self, open_file: &std::fs::File) -> Option<String> {
        NativeEndpointHost.read_zone_identifier(open_file)
    }

    fn verify_authenticode(
        &self,
        path: &str,
        open_handle: Option<&std::fs::File>,
    ) -> vindex_ar_win32::AuthenticodeInfo {
        NativeEndpointHost.verify_authenticode(path, open_handle)
    }

    fn lookup_tcp_owner(
        &self,
        target_ip: std::net::IpAddr,
    ) -> Result<Option<vindex_ar_win32::TcpOwner>, &'static str> {
        NativeEndpointHost.lookup_tcp_owner(target_ip)
    }

    fn enumerate_process_modules(
        &self,
        pid: u32,
        create_time_100ns: u64,
    ) -> Result<vindex_ar_win32::ProcessModulesSnapshot, &'static str> {
        NativeEndpointHost.enumerate_process_modules(pid, create_time_100ns)
    }

    fn snapshot_process_tree(
        &self,
        pid: u32,
        max_depth: u8,
        max_procs: usize,
    ) -> Result<vindex_ar_win32::ProcessTreeSnapshot, &'static str> {
        NativeEndpointHost.snapshot_process_tree(pid, max_depth, max_procs)
    }

    fn list_sockets_for_pids(
        &self,
        pids: &[u32],
        max_sockets: usize,
    ) -> Result<(Vec<vindex_ar_win32::ProcessSocket>, bool), &'static str> {
        NativeEndpointHost.list_sockets_for_pids(pids, max_sockets)
    }

    fn pe_cache_path(&self) -> Option<PathBuf> {
        Some(self.pe_cache_path.clone())
    }

    fn query_verified_file_cache_key(
        &self,
        canonical_target: &str,
    ) -> Result<(vindex_ar_win32::FileCacheKey, String), &'static str> {
        self.meta_cache
            .borrow_mut()
            .query_cache_key(canonical_target)
    }
}

// Must remain strictly greater than every action's soft deadline
// (`PERSISTENCE_DEADLINE_SECS = 30`, `HUNT_DEADLINE_SECS = 20`) and below Wazuh execd's 60s timeout.
const HARD_WATCHDOG_SECS: u64 = 45;

fn arm_watchdog() {
    let _ = thread::Builder::new()
        .name("ar-watchdog".to_string())
        .spawn(|| {
            thread::sleep(Duration::from_secs(HARD_WATCHDOG_SECS));
            process::abort();
        });
}

fn read_bounded_stdin_line() -> Result<String, &'static str> {
    let stdin = io::stdin();
    let mut handle = stdin.lock().take((MAX_STDIN_BYTES + 1) as u64);
    let mut line = String::new();
    handle
        .read_line(&mut line)
        .map_err(|_| "stdin_read_failed")?;
    if line.len() > MAX_STDIN_BYTES {
        return Err("stdin_too_large");
    }
    Ok(line)
}

fn default_agent_paths() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    // Installed layout: <ossec-agent>\active-response\bin\vindex-ar.exe
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let bin_dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let ar_dir = bin_dir.parent().unwrap_or(bin_dir);
    let agent_root = ar_dir.parent().unwrap_or(ar_dir);
    (
        agent_root.join("client.keys"),
        ar_dir.join("state").join("nonces.v1"),
        ar_dir.join("state").join("pe_sig_cache.v1"),
        ar_dir.join("active-responses.log"),
    )
}

fn write_receipt_lines(path: &Path, lines: &[String]) {
    if path == Path::new("-") {
        let mut out = io::stdout().lock();
        for line in lines {
            let _ = writeln!(out, "{line}");
        }
        let _ = out.flush();
        return;
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        for line in lines {
            let _ = writeln!(file, "{line}");
        }
        let _ = file.flush();
    }
}

struct RuntimeConfig {
    pinned_keys: Vec<PinnedKey>,
    client_keys_path: PathBuf,
    nonce_store_path: PathBuf,
    pe_cache_path: PathBuf,
    receipt_out_path: PathBuf,
    now_unix: i64,
    verify_only: bool,
}

#[cfg(not(feature = "lab-cli"))]
fn load_runtime_config() -> Result<RuntimeConfig, String> {
    let (client_keys_path, nonce_store_path, pe_cache_path, receipt_out_path) =
        default_agent_paths();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(RuntimeConfig {
        pinned_keys: compiled_pinned_keys(),
        client_keys_path,
        nonce_store_path,
        pe_cache_path,
        receipt_out_path,
        now_unix,
        verify_only: false,
    })
}

#[cfg(feature = "lab-cli")]
fn load_runtime_config() -> Result<RuntimeConfig, String> {
    let (mut client_keys_path, mut nonce_store_path, mut pe_cache_path, mut receipt_out_path) =
        default_agent_paths();
    let mut pinned_keys = compiled_pinned_keys();
    let mut now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut verify_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--keys-file" => {
                let path = args.next().ok_or("missing --keys-file value")?;
                let content = std::fs::read_to_string(&path)
                    .map_err(|e| format!("failed reading --keys-file: {e}"))?;
                let map: std::collections::BTreeMap<String, String> =
                    serde_json::from_str(&content)
                        .map_err(|e| format!("invalid --keys-file json: {e}"))?;
                let mut parsed = Vec::with_capacity(map.len());
                for (kid, b64) in map {
                    let key = PinnedKey::from_pair(&kid, &b64)
                        .map_err(|e| format!("invalid pinned key {kid}: {e}"))?;
                    parsed.push(key);
                }
                pinned_keys = parsed;
            }
            "--client-keys" => {
                client_keys_path = PathBuf::from(args.next().ok_or("missing --client-keys value")?);
            }
            "--nonce-store" => {
                nonce_store_path = PathBuf::from(args.next().ok_or("missing --nonce-store value")?);
            }
            "--pe-cache" => {
                pe_cache_path = PathBuf::from(args.next().ok_or("missing --pe-cache value")?);
            }
            "--receipt-out" => {
                receipt_out_path = PathBuf::from(args.next().ok_or("missing --receipt-out value")?);
            }
            "--now-unix" => {
                let raw = args.next().ok_or("missing --now-unix value")?;
                now_unix = raw.parse::<i64>().map_err(|_| "invalid --now-unix")?;
            }
            "--verify-only" => {
                verify_only = true;
            }
            other => return Err(format!("unknown lab-cli flag: {other}")),
        }
    }

    Ok(RuntimeConfig {
        pinned_keys,
        client_keys_path,
        nonce_store_path,
        pe_cache_path,
        receipt_out_path,
        now_unix,
        verify_only,
    })
}

fn main() {
    vindex_ar_win32::harden_process();
    arm_watchdog();

    let cfg = match load_runtime_config() {
        Ok(c) => c,
        Err(_) => process::exit(2),
    };

    let raw_line = match read_bounded_stdin_line() {
        Ok(line) => line,
        Err(reason) => {
            let line = format!(
                r#"{{"error":"{reason}","ok":false,"part_count":1,"part_index":0,"soc_ar":"unknown","status":"refused","vindex_ar_v":1}}"#
            );
            write_receipt_lines(&cfg.receipt_out_path, &[line]);
            process::exit(2);
        }
    };

    let identity = LocalAgentIdentity::from_file(&cfg.client_keys_path);
    let mut nonce_store = FileNonceStore::new(cfg.nonce_store_path);
    let host = MainEndpointHost {
        pe_cache_path: cfg.pe_cache_path,
        meta_cache: std::cell::RefCell::new(vindex_ar_win32::VerifiedMetadataCache::new()),
    };

    let outcome = execute_stdin_line(
        &raw_line,
        &cfg.pinned_keys,
        identity.as_ref().map_err(|e| *e),
        &mut nonce_store,
        &host,
        cfg.now_unix,
        cfg.verify_only,
    );

    write_receipt_lines(&cfg.receipt_out_path, &outcome.receipt_lines);
    process::exit(outcome.exit_code);
}
