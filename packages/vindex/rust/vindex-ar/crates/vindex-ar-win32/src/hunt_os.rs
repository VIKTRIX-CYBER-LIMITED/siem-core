use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

/// Complete Windows OS/program/store top-level directory exclude list (lowercase).
/// Prevents broad scans from walking OS binaries, ARM/x86 Program Files, or store apps
/// (`HUNT-SCOPE-BREADTH`). Specific subdirs (e.g. `C:\Program Files\VendorApp`) remain
/// reachable via caller-supplied `extra_roots`, and `inetpub\wwwroot` is added directly
/// as a dedicated web root without walking `inetpub\logs`.
pub const WINDOWS_OS_TOP_LEVEL_EXCLUDES: &[&str] = &[
    "windows",
    "windows.old",
    "windows.bt",
    "windowsapps",
    "program files",
    "program files (x86)",
    "program files (arm)",
    "program files (arm64)",
    "users",
    "programdata",
    "documents and settings",
    "system volume information",
    "$recycle.bin",
    "$windows.~bt",
    "$windows.~ws",
    "$sysreset",
    "$getcurrent",
    "$winreagent",
    "recovery",
    "msocache",
    "config.msi",
    "perflogs",
    "onedrivetemp",
    "xboxgames",
    "wudownloadcache",
    "esd",
    "boot",
    "efi",
    "inetpub",
];

/// Standard Linux OS/virtual/mount top-level directories excluded from generic `/` root
/// discovery (`/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`, `/srv`, `/opt`, `/home/*`, `/root`
/// are added explicitly in higher priority tiers).
pub const LINUX_OS_TOP_LEVEL_EXCLUDES: &[&str] = &[
    "bin",
    "boot",
    "cdrom",
    "cgroup",
    "dev",
    "etc",
    "home",
    "lib",
    "lib32",
    "lib64",
    "libx32",
    "lost+found",
    "media",
    "mnt",
    "nix",
    "opt",
    "proc",
    "root",
    "run",
    "sbin",
    "selinux",
    "snap",
    "srv",
    "sys",
    "tmp",
    "usr",
    "var",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub exe_name: String,
    pub image_path: String,
    pub cmd_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HuntProcessEnumResult {
    pub entries: Vec<HuntProcessEntry>,
    pub truncated: bool,
    pub skipped_scopes: Vec<String>,
    pub truncation_reasons: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntPersistenceEntry {
    pub subtype: &'static str,
    pub location: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntRootSpec {
    pub path: PathBuf,
    pub priority: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HuntDiscoveryResult {
    pub roots: Vec<HuntRootSpec>,
    pub total_discovered: usize,
    pub truncated: bool,
    pub unavailable_extra_roots: Vec<(String, &'static str)>,
    pub skipped_scopes: Vec<String>,
    pub truncation_reasons: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HuntPersistenceResult {
    pub entries: Vec<HuntPersistenceEntry>,
    pub scanned: usize,
    pub truncated: bool,
    pub deadline_hit: bool,
    pub skipped_scopes: Vec<String>,
    pub truncation_reasons: Vec<&'static str>,
}

pub fn is_excluded_windows_top_dir(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low == "." || low == ".." {
        return true;
    }
    WINDOWS_OS_TOP_LEVEL_EXCLUDES.contains(&low.as_str())
}

pub fn is_excluded_linux_top_dir(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return true;
    }
    LINUX_OS_TOP_LEVEL_EXCLUDES.contains(&trimmed)
}

/// Deterministic, staging-first priority ordering and deduplication of discovered roots:
/// - Priority 0: caller-supplied validated `extra_roots`
/// - Priority 1: shared staging & web roots (`Users\Public`, `Windows\Temp`, `inetpub\wwwroot`,
///   or `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`, `/srv`, `/opt`)
/// - Priority 2: per-user staging directories (`Downloads`, `Desktop`, `AppData\Local\Temp`,
///   or `/home/*`, `/root`)
/// - Priority 3: non-OS top-level directories sorted newest-`mtime` first (path tie-break)
pub fn order_hunt_roots(
    extra_roots: Vec<PathBuf>,
    tier1_staging: Vec<PathBuf>,
    tier2_user: Vec<PathBuf>,
    mut tier3_custom: Vec<(PathBuf, i64)>,
    max_roots: usize,
    case_insensitive: bool,
) -> HuntDiscoveryResult {
    tier3_custom.sort_by(|a, b| {
        b.1.cmp(&a.1).then_with(|| {
            a.0.to_string_lossy()
                .to_ascii_lowercase()
                .cmp(&b.0.to_string_lossy().to_ascii_lowercase())
        })
    });

    let mut seen: HashSet<String> = HashSet::new();
    let mut ordered: Vec<HuntRootSpec> = Vec::new();

    let mut push_dedup = |path: PathBuf, priority: u8| {
        let raw = path.to_string_lossy();
        let trimmed = if raw.len() > 3 {
            raw.trim_end_matches(['\\', '/'])
        } else {
            raw.as_ref()
        };
        let key = if case_insensitive {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };
        if !key.is_empty() && seen.insert(key) {
            ordered.push(HuntRootSpec { path, priority });
        }
    };

    for p in extra_roots {
        push_dedup(p, 0);
    }
    for p in tier1_staging {
        push_dedup(p, 1);
    }
    for p in tier2_user {
        push_dedup(p, 2);
    }
    for (p, _) in tier3_custom {
        push_dedup(p, 3);
    }

    let total_discovered = ordered.len();
    let cap = max_roots.max(1);
    let truncated = total_discovered > cap;
    let mut skipped_scopes = Vec::new();
    let mut truncation_reasons = Vec::new();
    if truncated {
        for dropped in ordered.iter().skip(cap).take(16) {
            skipped_scopes.push(format!("root_count_cap:{}", dropped.path.display()));
        }
        truncation_reasons.push("root_count_cap");
        ordered.truncate(cap);
    }
    HuntDiscoveryResult {
        roots: ordered,
        total_discovered,
        truncated,
        unavailable_extra_roots: Vec::new(),
        skipped_scopes,
        truncation_reasons,
    }
}

pub(crate) fn mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Decode UTF-16 LE BOM or UTF-8 task/config XML bytes safely without panicking.
pub fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let Some(s) = xml.find(&open) else {
        return String::new();
    };
    let rest = &xml[s + open.len()..];
    let Some(e) = rest.find(&close) else {
        return String::new();
    };
    rest[..e].trim().to_string()
}

/// Extract `<Command>`, `<Arguments>`, or `<ClassId>` (COM handler) from a Windows
/// Scheduled Task XML document.
pub fn extract_task_xml_action(xml: &str) -> Option<(String, String)> {
    let cmd = extract_xml_tag(xml, "Command");
    let args = extract_xml_tag(xml, "Arguments");
    if !cmd.is_empty() {
        return Some((cmd, args));
    }
    let clsid = extract_xml_tag(xml, "ClassId");
    if !clsid.is_empty() {
        let data = extract_xml_tag(xml, "Data");
        return Some((format!("com:{clsid}"), data));
    }
    None
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let pos = tag.find(&needle)?;
    let rest = &tag[pos + needle.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Extract ONLY `<globalModules>`, `<isapiFilters>`, and `<modules>` `<add .../>`
/// entries from IIS `applicationHost.config` (or `web.config`).
/// Hard security invariant: NEVER reads or emits `<machineKey>`, `<connectionStrings>`,
/// or `<appSettings>` sections.
pub fn extract_iis_module_entries_checked(
    xml: &str,
    config_path: &str,
) -> (Vec<HuntPersistenceEntry>, bool) {
    let mut out = Vec::new();
    for (section, attr_key) in [
        ("globalModules", "image"),
        ("isapiFilters", "path"),
        ("modules", "type"),
    ] {
        let open = format!("<{section}");
        let close = format!("</{section}>");
        let mut cursor = xml;
        while let Some(start) = cursor.find(&open) {
            let after = &cursor[start + open.len()..];
            let Some(end) = after.find(&close) else {
                break;
            };
            let body = &after[..end];
            let mut inner = body;
            while let Some(add_pos) = inner.find("<add ") {
                let tag_rest = &inner[add_pos..];
                let Some(tag_end) = tag_rest.find('>') else {
                    break;
                };
                let tag = &tag_rest[..=tag_end];
                let name = extract_xml_attr(tag, "name").unwrap_or("");
                let target = extract_xml_attr(tag, attr_key)
                    .or_else(|| extract_xml_attr(tag, "image"))
                    .unwrap_or("");
                if !name.is_empty() || !target.is_empty() {
                    if out.len() >= 128 {
                        return (out, true);
                    }
                    out.push(HuntPersistenceEntry {
                        subtype: "iis_module",
                        location: format!("{config_path}#{section}/{name}"),
                        detail: format!("name={name} {attr_key}={target}"),
                    });
                }
                inner = &tag_rest[tag_end + 1..];
            }
            cursor = &after[end + close.len()..];
        }
    }
    (out, false)
}

pub fn extract_iis_module_entries(xml: &str, config_path: &str) -> Vec<HuntPersistenceEntry> {
    extract_iis_module_entries_checked(xml, config_path).0
}

/// Discover Linux hunt roots relative to an arbitrary root directory (`/` in production,
/// or a temporary fixture tree in tests) without following symlinks.
pub fn discover_linux_hunt_roots_in(
    fs_root: &Path,
    extra_roots: &[String],
    max_roots: usize,
) -> HuntDiscoveryResult {
    let is_safe_dir = |p: &Path| -> bool {
        fs::symlink_metadata(p)
            .map(|m| m.is_dir() && !m.file_type().is_symlink())
            .unwrap_or(false)
    };

    let mut extra: Vec<PathBuf> = Vec::new();
    let mut unavailable_extra: Vec<(String, &'static str)> = Vec::new();
    for raw in extra_roots {
        let p = PathBuf::from(raw);
        match fs::symlink_metadata(&p) {
            Ok(meta) if meta.file_type().is_symlink() => {
                unavailable_extra.push((raw.clone(), "reparse_skipped"));
            }
            Ok(meta) if meta.is_dir() => {
                if fs::read_dir(&p).is_ok() {
                    extra.push(p);
                } else {
                    unavailable_extra.push((raw.clone(), "root_unreadable"));
                }
            }
            _ => {
                unavailable_extra.push((raw.clone(), "requested_root_unavailable"));
            }
        }
    }

    let mut skipped_scopes: Vec<String> = Vec::new();
    let mut truncation_reasons: Vec<&'static str> = Vec::new();
    let mut mark_reason = |r: &'static str| {
        if !truncation_reasons.contains(&r) {
            truncation_reasons.push(r);
        }
    };

    let mut tier1 = Vec::new();
    for rel in ["tmp", "var/tmp", "dev/shm", "var/www", "srv", "opt"] {
        let p = fs_root.join(rel);
        if is_safe_dir(&p) {
            tier1.push(p);
        }
    }

    let mut tier2_pairs: Vec<(PathBuf, i64)> = Vec::new();
    let home_dir = fs_root.join("home");
    if is_safe_dir(&home_dir) {
        match fs::read_dir(&home_dir) {
            Ok(entries) => {
                for entry_res in entries {
                    let Ok(e) = entry_res else {
                        mark_reason("root_unreadable");
                        continue;
                    };
                    let p = e.path();
                    match fs::symlink_metadata(&p) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            mark_reason("reparse_skipped");
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("reparse_skipped:{}", p.display()));
                            }
                        }
                        Ok(meta) if meta.is_dir() => tier2_pairs.push((p, mtime_secs(&meta))),
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            mark_reason("root_unreadable");
                            if skipped_scopes.len() < 32 {
                                skipped_scopes.push(format!("root_unreadable:{}", p.display()));
                            }
                        }
                    }
                }
            }
            Err(_) => {
                mark_reason("root_unreadable");
                if skipped_scopes.len() < 32 {
                    skipped_scopes.push(format!("root_unreadable:{}", home_dir.display()));
                }
            }
        }
    }
    tier2_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if tier2_pairs.len() > 16 {
        mark_reason("user_dir_cap");
        for (dropped, _) in tier2_pairs.iter().skip(16).take(16) {
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("user_dir_cap:{}", dropped.display()));
            }
        }
    }
    let mut tier2: Vec<PathBuf> = tier2_pairs.into_iter().take(16).map(|(p, _)| p).collect();
    let root_home = fs_root.join("root");
    if is_safe_dir(&root_home) {
        tier2.push(root_home);
    }

    let mut tier3: Vec<(PathBuf, i64)> = Vec::new();
    // F3: include common Linux staging directories under /var as low-priority tier-3 roots.
    for rel in ["var/lib", "var/cache", "var/spool"] {
        let p = fs_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                tier3.push((p, mtime_secs(&meta)));
            }
        }
    }
    match fs::read_dir(fs_root) {
        Ok(entries) => {
            for entry_res in entries {
                let Ok(e) = entry_res else {
                    mark_reason("root_unreadable");
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                if is_excluded_linux_top_dir(&name) {
                    continue;
                }
                let p = e.path();
                match fs::symlink_metadata(&p) {
                    Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                        tier3.push((p, mtime_secs(&meta)));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        mark_reason("root_unreadable");
                        if skipped_scopes.len() < 32 {
                            skipped_scopes.push(format!("root_unreadable:{}", p.display()));
                        }
                    }
                }
            }
        }
        Err(_) => {
            mark_reason("root_unreadable");
            if skipped_scopes.len() < 32 {
                skipped_scopes.push(format!("root_unreadable:{}", fs_root.display()));
            }
        }
    }

    let mut result = order_hunt_roots(extra, tier1, tier2, tier3, max_roots, false);
    if !unavailable_extra.is_empty() || !truncation_reasons.is_empty() {
        result.truncated = true;
    }
    result.unavailable_extra_roots = unavailable_extra;
    for r in truncation_reasons {
        if !result.truncation_reasons.contains(&r) {
            result.truncation_reasons.push(r);
        }
    }
    for s in skipped_scopes {
        if result.skipped_scopes.len() < 32 {
            result.skipped_scopes.push(s);
        }
    }
    result
}

/// Per-file read bound for persistence files (256 KiB; AR2-2 raises past 16 KiB while
/// keeping memory strictly bounded and marking `persist_file_cap` whenever exceeded).
pub const MAX_PERSIST_FILE_BYTES: u64 = 256 * 1024;
/// Total in-memory persistence payload cap across all entries (8 MiB; N7).
pub const MAX_PERSIST_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Per-process `/proc/<pid>/cmdline` read bound (32 KiB; RR2-1 raises past 2 KiB and
/// surfaces `process_cmdline_cap` whenever exceeded so `clean=true` is never false).
pub const MAX_PROC_CMDLINE_BYTES: u64 = 32 * 1024;
/// Per-process `/proc/<pid>/status` read bound (16 KiB; surfaces `process_status_cap`).
pub const MAX_PROC_STATUS_BYTES: u64 = 16 * 1024;

fn is_not_found_or_esrch(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || (cfg!(unix) && e.raw_os_error() == Some(3))
}

fn read_small_text_no_symlink(path: &Path, max_bytes: u64) -> Result<(String, bool), &'static str> {
    use std::io::Read;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if is_not_found_or_esrch(&e) => return Err("not_found"),
        Err(_) => return Err("persist_unreadable"),
    };
    if meta.file_type().is_symlink() {
        return Err("reparse_skipped");
    }
    if !meta.is_file() {
        return Err("not_a_file");
    }
    let file = fs::File::open(path).map_err(|e| {
        if is_not_found_or_esrch(&e) {
            "not_found"
        } else {
            "persist_unreadable"
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fmeta = file.metadata().map_err(|e| {
            if is_not_found_or_esrch(&e) {
                "not_found"
            } else {
                "persist_unreadable"
            }
        })?;
        if !fmeta.is_file() || fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err("reparse_skipped");
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            if is_not_found_or_esrch(&e) {
                "not_found"
            } else {
                "persist_unreadable"
            }
        })?;
    let truncated = (buf.len() as u64) > max_bytes;
    if truncated {
        buf.truncate(max_bytes as usize);
    }
    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

/// Summarize an `authorized_keys` file WITHOUT ever returning raw SSH key material (F4),
/// returning `(summary, truncated)` so > 16 keys is never silently dropped.
pub fn summarize_authorized_keys_checked(raw: &str) -> (String, bool) {
    let mut count = 0usize;
    let mut truncated = false;
    let mut summaries: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        count += 1;
        if summaries.len() >= 16 {
            truncated = true;
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let key_idx = tokens.iter().position(|t| {
            t.starts_with("ssh-")
                || t.starts_with("ecdsa-")
                || t.starts_with("sk-ssh-")
                || t.starts_with("sk-ecdsa-")
        });
        let summary = match key_idx {
            Some(idx) => {
                let ktype = tokens[idx];
                let comment = if idx + 2 < tokens.len() {
                    tokens[idx + 2..].join(" ")
                } else {
                    String::new()
                };
                if comment.is_empty() {
                    format!("type={ktype}")
                } else {
                    format!("type={ktype} comment={comment}")
                }
            }
            None => "entry=<redacted>".to_string(),
        };
        summaries.push(summary);
    }
    if count == 0 {
        return (String::new(), false);
    }
    (
        format!("authorized_keys_entries={count}; {}", summaries.join(" | ")),
        truncated,
    )
}

/// Summarize an `authorized_keys` file WITHOUT ever returning raw SSH key material (F4).
pub fn summarize_authorized_keys_no_body(raw: &str) -> String {
    summarize_authorized_keys_checked(raw).0
}

struct PersistCollector {
    deadline: Instant,
    max_items: usize,
    out: Vec<HuntPersistenceEntry>,
    total_bytes: usize,
    scanned: usize,
    truncated: bool,
    deadline_hit: bool,
    skipped_scopes: Vec<String>,
    truncation_reasons: Vec<&'static str>,
}

impl PersistCollector {
    fn new(deadline: Instant, max_items: usize) -> Self {
        Self {
            deadline,
            max_items,
            out: Vec::new(),
            total_bytes: 0,
            scanned: 0,
            truncated: false,
            deadline_hit: false,
            skipped_scopes: Vec::new(),
            truncation_reasons: Vec::new(),
        }
    }

    fn record_skip(&mut self, reason: &'static str, scope: &str) {
        self.truncated = true;
        if !self.truncation_reasons.contains(&reason) {
            self.truncation_reasons.push(reason);
        }
        if self.skipped_scopes.len() < 32 {
            self.skipped_scopes.push(format!("{reason}:{scope}"));
        }
    }

    fn push_file(&mut self, path: &Path, subtype: &'static str) {
        if Instant::now() >= self.deadline {
            self.deadline_hit = true;
            self.truncated = true;
            return;
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                self.record_skip("persist_unreadable", &path.to_string_lossy());
                return;
            }
        };
        if meta.file_type().is_symlink() {
            self.record_skip("reparse_skipped", &path.to_string_lossy());
            return;
        }
        if !meta.is_file() {
            return;
        }
        if self.out.len() >= self.max_items {
            self.record_skip("persistence_cap", &path.to_string_lossy());
            return;
        }
        self.scanned += 1;
        match read_small_text_no_symlink(path, MAX_PERSIST_FILE_BYTES) {
            Ok((txt, file_trunc)) => {
                if file_trunc {
                    self.record_skip("persist_file_cap", &path.to_string_lossy());
                }
                let (detail, summary_trunc) = if subtype == "ssh_authorized_keys" {
                    summarize_authorized_keys_checked(&txt)
                } else {
                    (txt, false)
                };
                if summary_trunc {
                    self.record_skip("persist_file_cap", &path.to_string_lossy());
                }
                if !detail.is_empty() {
                    if self.total_bytes.saturating_add(detail.len()) > MAX_PERSIST_TOTAL_BYTES {
                        self.record_skip("persist_byte_cap", &path.to_string_lossy());
                        return;
                    }
                    self.total_bytes = self.total_bytes.saturating_add(detail.len());
                    self.out.push(HuntPersistenceEntry {
                        subtype,
                        location: path.to_string_lossy().into_owned(),
                        detail,
                    });
                }
            }
            Err("not_found") | Err("not_a_file") => {}
            Err(reason) => {
                self.record_skip(reason, &path.to_string_lossy());
            }
        }
    }

    fn push_dir(&mut self, dir: &Path, subtype: &'static str) {
        let meta = match fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                self.record_skip("persist_unreadable", &dir.to_string_lossy());
                return;
            }
        };
        if meta.file_type().is_symlink() {
            self.record_skip("reparse_skipped", &dir.to_string_lossy());
            return;
        }
        if !meta.is_dir() {
            return;
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => {
                self.record_skip("persist_unreadable", &dir.to_string_lossy());
                return;
            }
        };
        let mut files: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            match entry_res {
                Ok(e) => files.push(e.path()),
                Err(_) => self.record_skip("persist_unreadable", &dir.to_string_lossy()),
            }
        }
        files.sort();
        if files.len() > 128 {
            self.record_skip("persist_dir_cap", &dir.to_string_lossy());
        }
        for fp in files.into_iter().take(128) {
            if Instant::now() >= self.deadline {
                self.deadline_hit = true;
                self.truncated = true;
                break;
            }
            self.push_file(&fp, subtype);
        }
    }
}

/// Collect Linux persistence artefacts relative to `fs_root` (`/` in production, fixture
/// root in tests): cron, systemd system & user units, `/etc/ld.so.preload`,
/// `~/.ssh/authorized_keys`, and shell/init profiles.
pub fn collect_linux_persistence_in(
    fs_root: &Path,
    deadline: Instant,
    max_items: usize,
) -> HuntPersistenceResult {
    let mut acc = PersistCollector::new(deadline, max_items);

    for (rel, subtype) in [
        ("etc/ld.so.preload", "ld_preload"),
        ("etc/crontab", "cron"),
        ("etc/rc.local", "shell_profile"),
        ("etc/profile", "shell_profile"),
        ("root/.ssh/authorized_keys", "ssh_authorized_keys"),
        ("root/.bashrc", "shell_profile"),
        ("root/.profile", "shell_profile"),
    ] {
        acc.push_file(&fs_root.join(rel), subtype);
    }

    for (rel, subtype) in [
        ("etc/cron.d", "cron"),
        ("etc/cron.daily", "cron"),
        ("etc/cron.hourly", "cron"),
        ("etc/cron.weekly", "cron"),
        ("etc/cron.monthly", "cron"),
        ("var/spool/cron/crontabs", "cron"),
        ("var/spool/cron", "cron"),
        ("etc/systemd/system", "systemd_unit"),
        ("etc/systemd/user", "systemd_user_unit"),
        ("run/systemd/system", "systemd_unit"),
        ("root/.config/systemd/user", "systemd_user_unit"),
        ("etc/profile.d", "shell_profile"),
    ] {
        acc.push_dir(&fs_root.join(rel), subtype);
    }

    let home_dir = fs_root.join("home");
    match fs::symlink_metadata(&home_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            acc.record_skip("reparse_skipped", &home_dir.to_string_lossy());
        }
        Ok(meta) if meta.is_dir() => match fs::read_dir(&home_dir) {
            Ok(entries) => {
                let mut users: Vec<PathBuf> = Vec::new();
                for entry_res in entries {
                    match entry_res {
                        Ok(e) => users.push(e.path()),
                        Err(_) => acc.record_skip("persist_unreadable", &home_dir.to_string_lossy()),
                    }
                }
                users.sort();
                if users.len() > 16 {
                    for dropped in users.iter().skip(16).take(8) {
                        acc.record_skip("user_dir_cap", &dropped.to_string_lossy());
                    }
                }
                for user_dir in users.into_iter().take(16) {
                    if Instant::now() >= acc.deadline {
                        acc.deadline_hit = true;
                        acc.truncated = true;
                        break;
                    }
                    let Ok(umeta) = fs::symlink_metadata(&user_dir) else {
                        acc.record_skip("persist_unreadable", &user_dir.to_string_lossy());
                        continue;
                    };
                    if umeta.file_type().is_symlink() {
                        acc.record_skip("reparse_skipped", &user_dir.to_string_lossy());
                        continue;
                    }
                    if !umeta.is_dir() {
                        continue;
                    }
                    acc.push_file(&user_dir.join(".ssh/authorized_keys"), "ssh_authorized_keys");
                    acc.push_dir(&user_dir.join(".config/systemd/user"), "systemd_user_unit");
                    for dot in [".bashrc", ".profile"] {
                        acc.push_file(&user_dir.join(dot), "shell_profile");
                    }
                }
            }
            Err(_) => {
                acc.record_skip("persist_unreadable", &home_dir.to_string_lossy());
            }
        },
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            acc.record_skip("persist_unreadable", &home_dir.to_string_lossy());
        }
    }

    HuntPersistenceResult {
        entries: acc.out,
        scanned: acc.scanned,
        truncated: acc.truncated,
        deadline_hit: acc.deadline_hit,
        skipped_scopes: acc.skipped_scopes,
        truncation_reasons: acc.truncation_reasons,
    }
}

/// Enumerate Linux processes under `proc_root` (`/proc` in production, fixture dir in tests).
/// Carries every cmdline/status truncation bit and read/readlink error into the result so
/// capped or unreadable processes NEVER allow a hunt to report `clean=true` (RR2-1).
pub fn enumerate_linux_processes_in(
    proc_root: &Path,
    max_procs: usize,
) -> Result<HuntProcessEnumResult, &'static str> {
    let entries = fs::read_dir(proc_root).map_err(|_| "proc_read_failed")?;
    let mut res = HuntProcessEnumResult::default();
    let mut record_issue = |reason: &'static str, scope: String| {
        res.truncated = true;
        if !res.truncation_reasons.contains(&reason) {
            res.truncation_reasons.push(reason);
        }
        let formatted = format!("{reason}:{scope}");
        if res.skipped_scopes.contains(&formatted) {
            return;
        }
        if res.skipped_scopes.len() < 32 {
            res.skipped_scopes.push(formatted);
        } else if !res.skipped_scopes.iter().any(|s| s.starts_with(reason)) {
            res.skipped_scopes.pop();
            res.skipped_scopes.push(formatted);
        }
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            record_issue("process_unreadable", proc_root.display().to_string());
            continue;
        };
        let fname = entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        if res.entries.len() >= max_procs {
            record_issue("process_cap", format!("pid={pid}"));
            break;
        }
        let pdir = entry.path();
        let cmd_res = read_small_text_no_symlink(&pdir.join("cmdline"), MAX_PROC_CMDLINE_BYTES);
        let status_res = read_small_text_no_symlink(&pdir.join("status"), MAX_PROC_STATUS_BYTES);
        if matches!(cmd_res, Err("not_found")) && matches!(status_res, Err("not_found")) {
            continue;
        }
        let mut cmd_failed = false;
        let mut cmd_truncated = false;
        let cmd = match cmd_res {
            Ok((s, trunc)) => {
                if trunc {
                    cmd_truncated = true;
                    record_issue("process_cmdline_cap", format!("pid={pid}"));
                }
                s.replace('\0', " ").trim().to_string()
            }
            Err(_) => {
                cmd_failed = true;
                record_issue("process_unreadable", format!("pid={pid}/cmdline"));
                String::new()
            }
        };
        let status = match status_res {
            Ok((s, trunc)) => {
                if trunc {
                    record_issue("process_status_cap", format!("pid={pid}"));
                }
                s
            }
            Err(_) => {
                record_issue("process_unreadable", format!("pid={pid}/status"));
                String::new()
            }
        };
        let mut comm = String::new();
        let mut ppid = 0u32;
        let mut has_vmsize = false;
        let mut is_kthread_flag = false;
        let mut is_zombie = false;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                comm = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("PPid:") {
                ppid = rest.trim().parse::<u32>().unwrap_or(0);
            } else if line.starts_with("VmSize:") {
                has_vmsize = true;
            } else if let Some(rest) = line.strip_prefix("Kthread:") {
                is_kthread_flag = rest.trim() == "1";
            } else if let Some(rest) = line.strip_prefix("State:") {
                is_zombie = rest.trim().starts_with('Z');
            }
        }
        let is_kernel_or_zombie = is_zombie
            || is_kthread_flag
            || (cmd.is_empty()
                && !cmd_truncated
                && !cmd_failed
                && !status.is_empty()
                && !has_vmsize);
        let exe = if is_kernel_or_zombie {
            String::new()
        } else {
            match fs::read_link(pdir.join("exe")) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) if is_not_found_or_esrch(&e) && !pdir.exists() => String::new(),
                Err(_) => {
                    record_issue("process_unreadable", format!("pid={pid}/exe"));
                    String::new()
                }
            }
        };
        res.entries.push(HuntProcessEntry {
            pid,
            ppid,
            exe_name: comm,
            image_path: exe,
            cmd_line: cmd,
        });
    }
    Ok(res)
}

#[cfg(not(windows))]
mod imp {
    use super::{
        collect_linux_persistence_in, discover_linux_hunt_roots_in, enumerate_linux_processes_in,
        HuntDiscoveryResult, HuntPersistenceResult, HuntProcessEnumResult,
    };
    use std::fs::{self, File};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::time::Instant;

    pub fn discover_hunt_roots(extra_roots: &[String], max_roots: usize) -> HuntDiscoveryResult {
        discover_linux_hunt_roots_in(Path::new("/"), extra_roots, max_roots)
    }

    pub fn enumerate_hunt_processes(
        max_procs: usize,
    ) -> Result<HuntProcessEnumResult, &'static str> {
        enumerate_linux_processes_in(Path::new("/proc"), max_procs)
    }

    pub fn collect_hunt_persistence(
        deadline: Instant,
        max_items: usize,
    ) -> HuntPersistenceResult {
        collect_linux_persistence_in(Path::new("/"), deadline, max_items)
    }

    pub fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    pub fn open_hunt_file(path: &Path) -> Result<File, &'static str> {
        let lmeta = fs::symlink_metadata(path).map_err(|_| "open_failed")?;
        if lmeta.file_type().is_symlink() {
            return Err("reparse_target_mismatch");
        }
        if !lmeta.is_file() {
            return Err("not_a_file");
        }
        let file = File::open(path).map_err(|_| "open_failed")?;
        let fmeta = file.metadata().map_err(|_| "open_failed")?;
        if !fmeta.is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err("reparse_target_mismatch");
        }
        Ok(file)
    }
}

#[cfg(not(windows))]
pub use imp::{
    collect_hunt_persistence, discover_hunt_roots, enumerate_hunt_processes, is_reparse_metadata,
    open_hunt_file,
};

#[cfg(test)]
mod r_hunt1_os_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn f1_f2_f3_f4_discovery_and_persistence_caps_and_redaction() {
        let base = std::env::temp_dir().join(format!("vindex-rhunt1-os-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        // F3: /var/lib, /var/spool, and top-level /.payload must be discovered as tier-3 roots.
        for rel in ["var/lib/app", "var/spool/cron", ".payload", "etc/cron.d"] {
            fs::create_dir_all(base.join(rel)).unwrap();
        }
        // F1: 20 /home users (>16 cap) -> truncated + user_dir_cap + skipped_scopes named.
        for i in 0..20 {
            fs::create_dir_all(base.join(format!("home/user_{i:02}/.ssh"))).unwrap();
            fs::write(
                base.join(format!("home/user_{i:02}/.ssh/authorized_keys")),
                format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecretBody{i:02} user{i:02}@lab\n"),
            )
            .unwrap();
        }
        // F1: 140 cron files (>128 cap) -> truncated + persist_dir_cap.
        for i in 0..140 {
            fs::write(base.join(format!("etc/cron.d/job_{i:03}")), "* * * * * root true\n").unwrap();
        }
        // F2: missing extra root + symlink extra root -> recorded in unavailable_extra_roots.
        let missing_extra = base.join("does_not_exist").to_string_lossy().into_owned();
        #[cfg(unix)]
        let sym_extra = {
            let s = base.join("extra_sym");
            std::os::unix::fs::symlink(base.join("var/lib"), &s).unwrap();
            s.to_string_lossy().into_owned()
        };
        #[cfg(not(unix))]
        let sym_extra = missing_extra.clone();

        let disc = discover_linux_hunt_roots_in(&base, &[missing_extra.clone(), sym_extra], 48);
        assert!(disc.truncated);
        assert!(disc.truncation_reasons.contains(&"user_dir_cap"));
        assert!(disc.skipped_scopes.iter().any(|s| s.starts_with("user_dir_cap:")));
        assert!(disc.unavailable_extra_roots.iter().any(|(p, r)| p == &missing_extra && *r == "requested_root_unavailable"));
        #[cfg(unix)]
        assert!(disc.unavailable_extra_roots.iter().any(|(_, r)| *r == "reparse_skipped"));

        let strs: Vec<String> = disc.roots.iter().map(|r| r.path.to_string_lossy().into_owned()).collect();
        assert!(strs.iter().any(|s| s.ends_with("/var/lib")));
        assert!(strs.iter().any(|s| s.ends_with("/var/spool")));
        assert!(strs.iter().any(|s| s.ends_with("/.payload")));

        // F3 Windows top-level excludes: explicit NTFS $ dirs excluded, attacker .payload/$staging/~drop NOT excluded.
        assert!(is_excluded_windows_top_dir("$Recycle.Bin"));
        assert!(is_excluded_windows_top_dir("$Windows.~BT"));
        assert!(!is_excluded_windows_top_dir(".payload"));
        assert!(!is_excluded_windows_top_dir("$staging"));
        assert!(!is_excluded_windows_top_dir("~drop"));

        // F1 + F4: persistence collector flags user_dir_cap + persist_dir_cap, and never emits authorized_keys bodies.
        let pres = collect_linux_persistence_in(&base, Instant::now() + Duration::from_secs(5), 512);
        assert!(pres.truncated);
        assert!(pres.truncation_reasons.contains(&"user_dir_cap"));
        assert!(pres.truncation_reasons.contains(&"persist_dir_cap"));
        assert!(pres.skipped_scopes.iter().any(|s| s.starts_with("persist_dir_cap:")));
        let ssh_entries: Vec<&HuntPersistenceEntry> = pres.entries.iter().filter(|e| e.subtype == "ssh_authorized_keys").collect();
        assert!(!ssh_entries.is_empty());
        assert!(ssh_entries.iter().all(|e| !e.detail.contains("AAAAC3NzaC1lZDI1NTE5")));
        assert!(ssh_entries.iter().any(|e| e.detail.contains("@lab")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rr2_1_linux_proc_cmdline_status_and_exe_caps_and_errors() {
        let base = std::env::temp_dir().join(format!("vindex-rr2-1-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // 1) Clean user proc (with 2.6 KiB argv + marker) + kernel thread (no exe link) -> NOT truncated!
        let p_clean = base.join("clean");
        fs::create_dir_all(p_clean.join("100")).unwrap();
        let mut cmd_2k6 = b"/bin/sh\0".to_vec();
        cmd_2k6.extend(std::iter::repeat_n(b'A', 2_600));
        cmd_2k6.extend_from_slice(b"\0RR2_1_MARKER\0");
        fs::write(p_clean.join("100/cmdline"), &cmd_2k6).unwrap();
        fs::write(p_clean.join("100/status"), "Name:\tsh\nPPid:\t1\nVmSize:\t4096 kB\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/sh", p_clean.join("100/exe")).unwrap();
        fs::create_dir_all(p_clean.join("2")).unwrap();
        fs::write(p_clean.join("2/cmdline"), b"").unwrap();
        fs::write(p_clean.join("2/status"), "Name:\tkthreadd\nPPid:\t0\nKthread:\t1\n").unwrap();

        let r_clean = enumerate_linux_processes_in(&p_clean, 64).unwrap();
        #[cfg(unix)]
        {
            assert!(!r_clean.truncated, "clean proc + kthread must not truncate: {r_clean:?}");
            assert!(r_clean.truncation_reasons.is_empty());
        }
        let e100 = r_clean.entries.iter().find(|e| e.pid == 100).unwrap();
        assert!(e100.cmd_line.contains("RR2_1_MARKER"), "2.6 KiB marker must survive");

        // 2) >32 KiB cmdline -> truncated + process_cmdline_cap.
        let p_cmdcap = base.join("cmdcap");
        fs::create_dir_all(p_cmdcap.join("200")).unwrap();
        let over_cmd = vec![b'B'; MAX_PROC_CMDLINE_BYTES as usize + 64];
        fs::write(p_cmdcap.join("200/cmdline"), &over_cmd).unwrap();
        fs::write(p_cmdcap.join("200/status"), "Name:\tbig\nPPid:\t1\nVmSize:\t4096 kB\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/bin/sh", p_cmdcap.join("200/exe")).unwrap();
        let r_cmdcap = enumerate_linux_processes_in(&p_cmdcap, 64).unwrap();
        assert!(r_cmdcap.truncated);
        assert!(r_cmdcap.truncation_reasons.contains(&"process_cmdline_cap"));
        assert!(r_cmdcap.skipped_scopes.iter().any(|s| s == "process_cmdline_cap:pid=200"));

        // 3) >16 KiB status -> truncated + process_status_cap; missing exe on live user proc -> process_unreadable.
        let p_stcap = base.join("stcap");
        fs::create_dir_all(p_stcap.join("300")).unwrap();
        fs::write(p_stcap.join("300/cmdline"), b"/bin/sh\0").unwrap();
        let mut over_st = String::from("Name:\tbigst\nPPid:\t1\nVmSize:\t4096 kB\n");
        over_st.push_str(&"X".repeat(MAX_PROC_STATUS_BYTES as usize + 64));
        fs::write(p_stcap.join("300/status"), &over_st).unwrap();
        let r_stcap = enumerate_linux_processes_in(&p_stcap, 64).unwrap();
        assert!(r_stcap.truncated);
        assert!(r_stcap.truncation_reasons.contains(&"process_status_cap"));
        assert!(r_stcap.truncation_reasons.contains(&"process_unreadable"));
        assert!(r_stcap.skipped_scopes.iter().any(|s| s == "process_unreadable:pid=300/exe"));

        // 4) Unreadable cmdline (chmod 000) -> truncated + process_unreadable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p_unr = base.join("unr");
            fs::create_dir_all(p_unr.join("400")).unwrap();
            let cpath = p_unr.join("400/cmdline");
            fs::write(&cpath, b"/bin/sh\0").unwrap();
            fs::write(p_unr.join("400/status"), "Name:\tlocked\nPPid:\t1\nVmSize:\t4096 kB\n").unwrap();
            std::os::unix::fs::symlink("/bin/sh", p_unr.join("400/exe")).unwrap();
            fs::set_permissions(&cpath, fs::Permissions::from_mode(0o000)).unwrap();
            let r_unr = enumerate_linux_processes_in(&p_unr, 64).unwrap();
            fs::set_permissions(&cpath, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(r_unr.truncated);
            assert!(r_unr.truncation_reasons.contains(&"process_unreadable"));
            assert!(r_unr.skipped_scopes.iter().any(|s| s == "process_unreadable:pid=400/cmdline"));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
