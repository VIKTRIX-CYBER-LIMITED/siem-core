use crate::envelope::VerifiedIntent;
use crate::receipt::{
    max_chunked_payload_bytes, redact_cmdline, sanitize_field, ArReceiptBody, HuntHitReceipt,
    HuntRootCoverageReceipt, MAX_RECEIPT_PART_BYTES,
};
use crate::target::HuntQuery;
use crate::{finish_outcome, stream_sha256_bounded, verified_body, EndpointHost, ExecutionOutcome};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};
use vindex_ar_win32::{is_reparse_metadata, HuntRootSpec};

pub const HUNT_DEFAULT_DEADLINE_SECS: u64 = 15;
pub const HUNT_PROCESS_HASH_BUDGET_SECS: u64 = 3;
pub const HUNT_AUTO_ROOT_TIME_MS: u64 = 2_500;
pub const MAX_HUNT_ROOTS: usize = 48;
pub const MAX_HUNT_TOTAL_FILES: usize = 4_000;
pub const MAX_HUNT_FILES_PER_ROOT: usize = 600;
pub const MAX_HUNT_METADATA_PER_ROOT: usize = 4_000;
pub const MAX_HUNT_DEPTH: usize = 4;
pub const MAX_HUNT_HITS: usize = 48;
pub const MAX_HUNT_HASH_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_HUNT_CONFIG_HASH_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_HUNT_RAW_BLOB_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_HUNT_PROCESSES: usize = 1_024;
pub const MAX_HUNT_PERSISTENCE: usize = 2_048;

/// Executable, library, script, webshell, shortcut, and container extensions hashed directly
/// without requiring a PE (`MZ`) or ELF (`\x7fELF`) magic header (`VAC-H1-1`).
const DIRECT_HASH_EXTS: &[&str] = &[
    // Executables & native libraries
    "exe", "dll", "sys", "scr", "ocx", "cpl", "drv", "msi", "msp", "com", "pif", "so", "ko",
    "dylib", "elf", "out", // Scripts & loaders
    "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh",
    "bash", "zsh", "py", "pl", "rb", "lua", "awk", // Webshells & app-server payloads
    "aspx", "asp", "ashx", "asmx", "ascx", "cshtml", "vbhtml", "php", "phtml", "php5", "jsp",
    "jspx", "cfm", "cgi", "war", "jar", "class",
    // Shortcuts, disk containers, archives & installers
    "lnk", "iso", "img", "vhd", "vhdx", "chm", "sct", "inf", "reg", "zip", "7z", "rar", "tar",
    "gz", "tgz",
];

const RAW_BLOB_EXTS: &[&str] = &["bin", "dat", "raw", "dmp", "sc", "shellcode"];

#[derive(Debug, Clone)]
pub struct HuntLimits {
    pub deadline: Duration,
    pub process_hash_budget: Duration,
    pub auto_root_time_budget: Duration,
    pub max_roots: usize,
    pub max_total_files: usize,
    pub max_files_per_root: usize,
    pub max_metadata_per_root: usize,
    pub max_depth: usize,
    pub max_hits: usize,
    pub max_hash_bytes: u64,
    pub max_raw_blob_bytes: u64,
    pub max_processes: usize,
    pub max_persistence: usize,
}

impl Default for HuntLimits {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(HUNT_DEFAULT_DEADLINE_SECS),
            process_hash_budget: Duration::from_secs(HUNT_PROCESS_HASH_BUDGET_SECS),
            auto_root_time_budget: Duration::from_millis(HUNT_AUTO_ROOT_TIME_MS),
            max_roots: MAX_HUNT_ROOTS,
            max_total_files: MAX_HUNT_TOTAL_FILES,
            max_files_per_root: MAX_HUNT_FILES_PER_ROOT,
            max_metadata_per_root: MAX_HUNT_METADATA_PER_ROOT,
            max_depth: MAX_HUNT_DEPTH,
            max_hits: MAX_HUNT_HITS,
            max_hash_bytes: MAX_HUNT_HASH_BYTES,
            max_raw_blob_bytes: MAX_HUNT_RAW_BLOB_BYTES,
            max_processes: MAX_HUNT_PROCESSES,
            max_persistence: MAX_HUNT_PERSISTENCE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashCandidateMode {
    Direct,
    MagicProbe,
    Skip,
}

pub fn classify_hash_candidate(
    path: &Path,
    size: u64,
    name_hit: bool,
    limits: &HuntLimits,
) -> HashCandidateMode {
    if size > limits.max_hash_bytes {
        return HashCandidateMode::Skip;
    }
    if name_hit {
        return HashCandidateMode::Direct;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    if let Some(ext_s) = ext.as_deref() {
        if DIRECT_HASH_EXTS.contains(&ext_s) {
            return HashCandidateMode::Direct;
        }
        if ext_s == "config" && size <= MAX_HUNT_CONFIG_HASH_BYTES {
            return HashCandidateMode::Direct;
        }
        if RAW_BLOB_EXTS.contains(&ext_s) && size <= limits.max_raw_blob_bytes {
            return HashCandidateMode::Direct;
        }
    }
    if size >= 2 {
        HashCandidateMode::MagicProbe
    } else {
        HashCandidateMode::Skip
    }
}

/// True when the leading bytes match an executable, script shebang, Windows LNK,
/// or bytecode magic header (catches renamed PEs/ELFs regardless of filename/extension
/// without triggering on OOXML `.docx`/`.xlsx` ZIP headers; `.zip`/`.jar`/`.war` are
/// handled directly by extension in `DIRECT_HASH_EXTS`).
pub fn is_interesting_file_magic(buf: &[u8]) -> bool {
    if buf.len() >= 2 && (&buf[..2] == b"MZ" || &buf[..2] == b"#!") {
        return true;
    }
    if buf.len() >= 4 {
        let head = &buf[..4];
        if head == b"\x7fELF"
            || head == [0x4C, 0x00, 0x00, 0x00]
            || head == [0xCA, 0xFE, 0xBA, 0xBE]
        {
            return true;
        }
    }
    false
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn hash_file_with_mode(
    file: &mut File,
    mode: HashCandidateMode,
    max_bytes: u64,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    match mode {
        HashCandidateMode::Skip => Ok(None),
        HashCandidateMode::Direct => stream_sha256_bounded(file, max_bytes, deadline).map(Some),
        HashCandidateMode::MagicProbe => {
            let mut magic = [0u8; 4];
            let n = file.read(&mut magic).map_err(|_| "hash_failed")?;
            if !is_interesting_file_magic(&magic[..n]) {
                return Ok(None);
            }
            file.seek(SeekFrom::Start(0)).map_err(|_| "hash_failed")?;
            stream_sha256_bounded(file, max_bytes, deadline).map(Some)
        }
    }
}

struct RootWalkMeta {
    entries: Vec<(PathBuf, u64, i64)>,
    metadata_truncated: bool,
    depth_truncated: bool,
    deadline_hit: bool,
}

#[allow(clippy::too_many_arguments)]
fn collect_dir_entries_bounded(
    dir: &Path,
    depth: usize,
    limits: &HuntLimits,
    deadline: Instant,
    out: &mut RootWalkMeta,
) {
    if Instant::now() >= deadline {
        out.deadline_hit = true;
        return;
    }
    if depth > limits.max_depth {
        out.depth_truncated = true;
        return;
    }
    if out.entries.len() >= limits.max_metadata_per_root {
        out.metadata_truncated = true;
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if Instant::now() >= deadline {
            out.deadline_hit = true;
            return;
        }
        if out.entries.len() >= limits.max_metadata_per_root {
            out.metadata_truncated = true;
            return;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_metadata(&meta) {
            continue;
        }
        if meta.is_dir() {
            if depth >= limits.max_depth {
                out.depth_truncated = true;
            } else {
                collect_dir_entries_bounded(&path, depth + 1, limits, deadline, out);
            }
        } else if meta.is_file() {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.entries.push((path, meta.len(), mtime));
        }
    }
}

struct HuntAccum {
    hits: Vec<HuntHitReceipt>,
    seen_hits: HashSet<(String, String)>,
    checked_scopes: Vec<String>,
    root_coverage: Vec<HuntRootCoverageReceipt>,
    reasons: BTreeSet<&'static str>,
    scan_truncated: bool,
    deadline_reached: bool,
    scanned_processes: usize,
    scanned_persistence: usize,
    scanned_files: usize,
    hashed_files: usize,
    roots_discovered: usize,
    roots_completed: usize,
}

impl HuntAccum {
    fn new() -> Self {
        Self {
            hits: Vec::new(),
            seen_hits: HashSet::new(),
            checked_scopes: Vec::new(),
            root_coverage: Vec::new(),
            reasons: BTreeSet::new(),
            scan_truncated: false,
            deadline_reached: false,
            scanned_processes: 0,
            scanned_persistence: 0,
            scanned_files: 0,
            hashed_files: 0,
            roots_discovered: 0,
            roots_completed: 0,
        }
    }

    fn push_hit_unique(&mut self, hit: HuntHitReceipt, max_hits: usize) -> bool {
        let key = (hit.kind.clone(), hit.location.to_ascii_lowercase());
        if !self.seen_hits.insert(key) {
            return false;
        }
        if self.hits.len() >= max_hits {
            self.mark_truncated("hit_cap");
            return false;
        }
        self.hits.push(hit);
        true
    }

    fn mark_truncated(&mut self, reason: &'static str) {
        self.scan_truncated = true;
        self.reasons.insert(reason);
    }

    fn mark_deadline(&mut self) {
        self.deadline_reached = true;
        self.scan_truncated = true;
        self.reasons.insert("deadline_reached");
    }
}

fn is_standard_os_process_image(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.starts_with(r"c:\windows\")
        || low.starts_with(r"c:\program files\")
        || low.starts_with(r"c:\program files (x86)\")
        || low.starts_with("/usr/")
        || low.starts_with("/bin/")
        || low.starts_with("/sbin/")
        || low.starts_with("/lib/")
        || low.starts_with("/lib64/")
        || low.starts_with("/snap/")
}

fn is_under_extra_roots(path: &str, extra_roots: &[String]) -> bool {
    let low = path.to_ascii_lowercase();
    extra_roots.iter().any(|r| low.starts_with(&r.to_ascii_lowercase()))
}

fn scan_processes_phase(
    query: &HuntQuery,
    host: &dyn EndpointHost,
    limits: &HuntLimits,
    deadline: Instant,
    acc: &mut HuntAccum,
) {
    if query.name.is_none() && query.parent.is_none() && query.sha256.is_none() {
        return;
    }
    acc.checked_scopes.push("processes".to_string());
    if Instant::now() >= deadline {
        acc.mark_deadline();
        return;
    }
    let (procs, proc_trunc) = match host.enumerate_hunt_processes(limits.max_processes) {
        Ok(res) => res,
        Err(_) => {
            acc.mark_truncated("process_enum_failed");
            return;
        }
    };
    if proc_trunc {
        acc.mark_truncated("process_cap");
    }
    acc.scanned_processes = procs.len();

    let by_pid: HashMap<u32, String> = procs
        .iter()
        .map(|p| {
            let label = if !p.image_path.is_empty() {
                p.image_path.clone()
            } else {
                p.exe_name.clone()
            };
            (p.pid, label)
        })
        .collect();
    let proc_hash_deadline = deadline.min(Instant::now() + limits.process_hash_budget);
    let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut hash_budget_hit = false;

    for p in &procs {
        if Instant::now() >= deadline {
            acc.mark_deadline();
            break;
        }
        let img = if !p.image_path.is_empty() {
            &p.image_path
        } else {
            &p.exe_name
        };
        let parent_name = by_pid.get(&p.ppid).map(String::as_str).unwrap_or("");
        let name_hit = query
            .name
            .as_deref()
            .is_some_and(|n| contains_ci(img, n) || contains_ci(&p.cmd_line, n));
        let parent_hit = query
            .parent
            .as_deref()
            .is_some_and(|par| contains_ci(parent_name, par));

        let mut sha_out = None;
        let mut sha_hit = false;
        if let Some(want_sha) = query.sha256.as_deref() {
            let should_hash_proc = !p.image_path.is_empty()
                && (name_hit
                    || !is_standard_os_process_image(&p.image_path)
                    || is_under_extra_roots(&p.image_path, &query.extra_roots));
            if should_hash_proc && !hash_budget_hit {
                if Instant::now() >= proc_hash_deadline {
                    hash_budget_hit = true;
                    acc.mark_truncated("process_hash_budget");
                } else {
                    let cache_key = p.image_path.to_ascii_lowercase();
                    let cached = if let Some(found) = hash_cache.get(&cache_key) {
                        found.clone()
                    } else {
                        let computed = match host.open_hunt_file(Path::new(&p.image_path)) {
                            Ok(mut f) => match stream_sha256_bounded(
                                &mut f,
                                limits.max_hash_bytes,
                                proc_hash_deadline,
                            ) {
                                Ok(h) => {
                                    acc.hashed_files += 1;
                                    Some(h)
                                }
                                Err("hash_timeout") => {
                                    hash_budget_hit = true;
                                    if Instant::now() >= deadline {
                                        acc.mark_deadline();
                                    } else {
                                        acc.mark_truncated("process_hash_budget");
                                    }
                                    None
                                }
                                Err(_) => None,
                            },
                            Err(_) => None,
                        };
                        hash_cache.insert(cache_key, computed.clone());
                        computed
                    };
                    if let Some(h) = cached {
                        if h.eq_ignore_ascii_case(want_sha) {
                            sha_hit = true;
                        }
                        sha_out = Some(h);
                    }
                }
            }
        }

        if name_hit || parent_hit || sha_hit {
            let subtype = if sha_hit {
                "process_hash"
            } else if parent_hit {
                "process_parent"
            } else {
                "process_name"
            };
            let safe_cmd = redact_cmdline(&p.cmd_line);
            let detail = sanitize_field(
                &format!("img={img} parent={parent_name} cmd={safe_cmd}"),
                256,
            );
            acc.push_hit_unique(
                HuntHitReceipt {
                    kind: "process".to_string(),
                    subtype: subtype.to_string(),
                    location: format!("pid={}", p.pid),
                    detail,
                    sha256: sha_out,
                },
                limits.max_hits,
            );
        }
    }
}

fn scan_persistence_phase(
    query: &HuntQuery,
    host: &dyn EndpointHost,
    limits: &HuntLimits,
    deadline: Instant,
    acc: &mut HuntAccum,
) {
    let p_terms: Vec<&str> = query
        .persist
        .as_deref()
        .into_iter()
        .chain(query.name.as_deref())
        .collect();
    if p_terms.is_empty() {
        return;
    }
    acc.checked_scopes.push("persistence".to_string());
    if Instant::now() >= deadline {
        acc.mark_deadline();
        return;
    }
    let (entries, scanned, persist_trunc, persist_deadline) =
        host.collect_hunt_persistence(deadline, limits.max_persistence);
    acc.scanned_persistence = scanned;
    if persist_deadline {
        acc.mark_deadline();
    } else if persist_trunc {
        acc.mark_truncated("persistence_cap");
    }

    for entry in entries {
        if Instant::now() >= deadline {
            acc.mark_deadline();
            break;
        }
        let matched = p_terms
            .iter()
            .any(|t| contains_ci(&entry.location, t) || contains_ci(&entry.detail, t));
        if matched {
            acc.push_hit_unique(
                HuntHitReceipt {
                    kind: "persistence".to_string(),
                    subtype: entry.subtype.to_string(),
                    location: sanitize_field(&entry.location, 256),
                    detail: redact_cmdline(&entry.detail),
                    sha256: None,
                },
                limits.max_hits,
            );
        }
    }
}

fn scan_single_root(
    spec: &HuntRootSpec,
    query: &HuntQuery,
    host: &dyn EndpointHost,
    limits: &HuntLimits,
    deadline: Instant,
    acc: &mut HuntAccum,
) {
    let root_label = sanitize_field(&spec.path.to_string_lossy(), 200);
    if Instant::now() >= deadline {
        acc.mark_deadline();
        acc.root_coverage.push(HuntRootCoverageReceipt {
            root: root_label,
            priority: spec.priority,
            files_discovered: 0,
            files_scanned: 0,
            files_hashed: 0,
            hits: 0,
            truncated: true,
            deadline_reached: true,
            completed: false,
        });
        return;
    }
    if acc.scanned_files >= limits.max_total_files {
        acc.mark_truncated("total_file_cap");
        acc.root_coverage.push(HuntRootCoverageReceipt {
            root: root_label,
            priority: spec.priority,
            files_discovered: 0,
            files_scanned: 0,
            files_hashed: 0,
            hits: 0,
            truncated: true,
            deadline_reached: false,
            completed: false,
        });
        return;
    }
    if acc.hits.len() >= limits.max_hits {
        acc.mark_truncated("hit_cap");
        acc.root_coverage.push(HuntRootCoverageReceipt {
            root: root_label,
            priority: spec.priority,
            files_discovered: 0,
            files_scanned: 0,
            files_hashed: 0,
            hits: 0,
            truncated: true,
            deadline_reached: false,
            completed: false,
        });
        return;
    }

    acc.checked_scopes.push(format!("files:{root_label}"));
    // Fair per-root wall-clock cap for auto-discovered roots (priority >= 1) prevents one
    // slow directory (e.g. a user Downloads folder with large installers) from starving
    // remaining staging and top-level roots; caller-supplied extra_roots (priority 0) get
    // the full remaining hunt deadline.
    let root_deadline = if spec.priority == 0 {
        deadline
    } else {
        deadline.min(Instant::now() + limits.auto_root_time_budget)
    };
    let mut walk = RootWalkMeta {
        entries: Vec::new(),
        metadata_truncated: false,
        depth_truncated: false,
        deadline_hit: false,
    };
    collect_dir_entries_bounded(&spec.path, 0, limits, root_deadline, &mut walk);

    // Prioritize newest-modified files first so dense directories (>600 old files)
    // still surface recent drops immediately (`VAC-H1-1`).
    walk.entries.sort_by(|a, b| {
        b.2.cmp(&a.2).then_with(|| {
            a.0.to_string_lossy()
                .to_ascii_lowercase()
                .cmp(&b.0.to_string_lossy().to_ascii_lowercase())
        })
    });

    let files_discovered = walk.entries.len();
    let remaining_total = limits.max_total_files.saturating_sub(acc.scanned_files);
    let root_budget = limits.max_files_per_root.min(remaining_total);

    let mut root_truncated = walk.metadata_truncated || walk.depth_truncated || walk.deadline_hit;
    let mut root_deadline_hit = walk.deadline_hit && Instant::now() >= deadline;
    if walk.metadata_truncated {
        acc.mark_truncated("root_metadata_cap");
    }
    if walk.depth_truncated {
        acc.mark_truncated("depth_cap");
    }
    if walk.deadline_hit {
        if Instant::now() >= deadline {
            acc.mark_deadline();
        } else {
            acc.mark_truncated("root_time_cap");
        }
    }
    if files_discovered > root_budget {
        root_truncated = true;
        if remaining_total < limits.max_files_per_root {
            acc.mark_truncated("total_file_cap");
        } else {
            acc.mark_truncated("root_file_cap");
        }
    }

    let mut root_scanned = 0usize;
    let mut root_hashed = 0usize;
    let mut root_hits = 0usize;

    for (fp, size, _) in walk.entries.into_iter().take(root_budget) {
        let now = Instant::now();
        if now >= deadline {
            root_deadline_hit = true;
            root_truncated = true;
            acc.mark_deadline();
            break;
        }
        if now >= root_deadline {
            root_truncated = true;
            acc.mark_truncated("root_time_cap");
            break;
        }
        if acc.hits.len() >= limits.max_hits {
            root_truncated = true;
            acc.mark_truncated("hit_cap");
            break;
        }
        root_scanned += 1;
        acc.scanned_files += 1;

        let fp_str = fp.to_string_lossy().into_owned();
        let name_hit = query.name.as_deref().is_some_and(|n| contains_ci(&fp_str, n));
        let mut sha_out = None;
        let mut sha_hit = false;

        if let Some(want_sha) = query.sha256.as_deref() {
            let mode = classify_hash_candidate(&fp, size, name_hit, limits);
            if mode != HashCandidateMode::Skip {
                if let Ok(mut f) = host.open_hunt_file(&fp) {
                    match hash_file_with_mode(&mut f, mode, limits.max_hash_bytes, root_deadline) {
                        Ok(Some(h)) => {
                            root_hashed += 1;
                            acc.hashed_files += 1;
                            if h.eq_ignore_ascii_case(want_sha) {
                                sha_hit = true;
                            }
                            sha_out = Some(h);
                        }
                        Ok(None) => {}
                        Err("hash_timeout") => {
                            root_truncated = true;
                            if Instant::now() >= deadline {
                                root_deadline_hit = true;
                                acc.mark_deadline();
                            } else {
                                acc.mark_truncated("root_time_cap");
                            }
                            break;
                        }
                        Err(_) => {}
                    }
                }
            }
        }

        if (name_hit || sha_hit)
            && acc.push_hit_unique(
                HuntHitReceipt {
                    kind: if sha_hit { "file_hash" } else { "file_name" }.to_string(),
                    subtype: if sha_hit && name_hit {
                        "hash_and_name"
                    } else if sha_hit {
                        "exact_sha256"
                    } else {
                        "path_substring"
                    }
                    .to_string(),
                    location: sanitize_field(&fp_str, 256),
                    detail: format!("size={size}"),
                    sha256: sha_out,
                },
                limits.max_hits,
            )
        {
            root_hits += 1;
        }
    }

    let completed = !root_truncated && !root_deadline_hit;
    if completed {
        acc.roots_completed += 1;
    }
    acc.root_coverage.push(HuntRootCoverageReceipt {
        root: root_label,
        priority: spec.priority,
        files_discovered,
        files_scanned: root_scanned,
        files_hashed: root_hashed,
        hits: root_hits,
        truncated: root_truncated,
        deadline_reached: root_deadline_hit,
        completed,
    });
}

fn canonical_body_len(body: &ArReceiptBody) -> usize {
    serde_json::to_value(body)
        .ok()
        .and_then(|v| serde_json::to_string(&v).ok())
        .map(|s| s.len())
        .unwrap_or(usize::MAX)
}

fn mark_body_chunk_truncated(body: &mut ArReceiptBody) {
    body.scan_truncated = Some(true);
    body.clean = Some(false);
    body.status = "partial".to_string();
    let reasons = body.truncation_reasons.get_or_insert_with(Vec::new);
    if !reasons.iter().any(|r| r == "receipt_chunk_cap") {
        reasons.push("receipt_chunk_cap".to_string());
    }
}

fn trim_hunt_to_chunk_budget(body: &mut ArReceiptBody, has_hmac: bool) {
    let budget = max_chunked_payload_bytes(body, has_hmac, MAX_RECEIPT_PART_BYTES);
    if budget == 0 {
        return;
    }
    while canonical_body_len(body) > budget {
        if let Some(scopes) = body.checked_scopes.as_mut() {
            if !scopes.is_empty() {
                scopes.pop();
                continue;
            }
        }
        if let Some(cov) = body.root_coverage.as_mut() {
            if cov.len() > 1 {
                cov.pop();
                mark_body_chunk_truncated(body);
                continue;
            }
        }
        if let Some(hits) = body.hits.as_mut() {
            if hits.len() > 1 {
                hits.pop();
                body.hit_count = Some(hits.len());
                mark_body_chunk_truncated(body);
                continue;
            }
        }
        break;
    }
}

pub fn run_hunt_ioc(
    verified: &VerifiedIntent,
    alert_id: &str,
    query: &HuntQuery,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let limits = host.hunt_limits();
    let deadline = Instant::now() + limits.deadline;
    let mut acc = HuntAccum::new();

    // 1. Live processes + parent chain IOCs.
    scan_processes_phase(query, host, &limits, deadline, &mut acc);

    // 2. Persistence IOCs (registry, COM, tasks, services, IIS, cron, systemd, ld.so.preload, ssh).
    scan_persistence_phase(query, host, &limits, deadline, &mut acc);

    // 3. Generic bounded filesystem walk when sha256 or name IOC is requested.
    if query.sha256.is_some() || query.name.is_some() {
        let discovery = host.discover_hunt_roots(&query.extra_roots, limits.max_roots);
        acc.roots_discovered = discovery.total_discovered;
        if discovery.truncated {
            acc.mark_truncated("root_count_cap");
        }
        for spec in &discovery.roots {
            scan_single_root(spec, query, host, &limits, deadline, &mut acc);
        }
    }

    // F4 invariant: a truncated or deadline-interrupted walk can NEVER report clean=true.
    let truncated_any = acc.scan_truncated || acc.deadline_reached;
    let hit_count = acc.hits.len();
    let clean = hit_count == 0 && !truncated_any;
    let status = if truncated_any { "partial" } else { "ok" };

    let mut body = verified_body(verified, alert_id, "hunt_ioc", true, status);
    body.ocsf_class_uids = vec![6007];
    body.os = Some(host.hunt_os_name().to_string());
    body.hit_count = Some(hit_count);
    body.clean = Some(clean);
    body.scan_truncated = Some(truncated_any);
    body.deadline_reached = Some(acc.deadline_reached);
    body.truncation_reasons = Some(acc.reasons.into_iter().map(str::to_string).collect());
    body.roots_discovered = Some(acc.roots_discovered);
    body.roots_completed = Some(acc.roots_completed);
    body.root_coverage = Some(acc.root_coverage);
    body.checked_scopes = Some(acc.checked_scopes);
    body.scanned_processes = Some(acc.scanned_processes);
    body.scanned_persistence = Some(acc.scanned_persistence);
    body.scanned_files = Some(acc.scanned_files);
    body.hashed_files = Some(acc.hashed_files);
    body.hits = Some(acc.hits);

    trim_hunt_to_chunk_budget(&mut body, hmac_key.is_some());
    finish_outcome(0, true, None, body, hmac_key)
}
