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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntDiscoveryResult {
    pub roots: Vec<HuntRootSpec>,
    pub total_discovered: usize,
    pub truncated: bool,
}

pub fn is_excluded_windows_top_dir(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.is_empty() || low.starts_with('$') || low.starts_with('.') || low.starts_with('~') {
        return true;
    }
    WINDOWS_OS_TOP_LEVEL_EXCLUDES.contains(&low.as_str())
}

pub fn is_excluded_linux_top_dir(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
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
    if truncated {
        ordered.truncate(cap);
    }
    HuntDiscoveryResult {
        roots: ordered,
        total_discovered,
        truncated,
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
pub fn extract_iis_module_entries(xml: &str, config_path: &str) -> Vec<HuntPersistenceEntry> {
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
                    out.push(HuntPersistenceEntry {
                        subtype: "iis_module",
                        location: format!("{config_path}#{section}/{name}"),
                        detail: format!("name={name} {attr_key}={target}"),
                    });
                    if out.len() >= 128 {
                        return out;
                    }
                }
                inner = &tag_rest[tag_end + 1..];
            }
            cursor = &after[end + close.len()..];
        }
    }
    out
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

    let extra: Vec<PathBuf> = extra_roots
        .iter()
        .map(PathBuf::from)
        .filter(|p| is_safe_dir(p))
        .collect();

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
        if let Ok(entries) = fs::read_dir(&home_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        tier2_pairs.push((p, mtime_secs(&meta)));
                    }
                }
            }
        }
    }
    tier2_pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut tier2: Vec<PathBuf> = tier2_pairs.into_iter().take(16).map(|(p, _)| p).collect();
    let root_home = fs_root.join("root");
    if is_safe_dir(&root_home) {
        tier2.push(root_home);
    }

    let mut tier3: Vec<(PathBuf, i64)> = Vec::new();
    if let Ok(entries) = fs::read_dir(fs_root) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if is_excluded_linux_top_dir(&name) {
                continue;
            }
            let p = e.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    tier3.push((p, mtime_secs(&meta)));
                }
            }
        }
    }

    order_hunt_roots(extra, tier1, tier2, tier3, max_roots, false)
}

fn read_small_text_no_symlink(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let f = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

struct PersistCollector {
    deadline: Instant,
    max_items: usize,
    out: Vec<HuntPersistenceEntry>,
    scanned: usize,
    truncated: bool,
    deadline_hit: bool,
}

impl PersistCollector {
    fn new(deadline: Instant, max_items: usize) -> Self {
        Self {
            deadline,
            max_items,
            out: Vec::new(),
            scanned: 0,
            truncated: false,
            deadline_hit: false,
        }
    }

    fn push_file(&mut self, path: &Path, subtype: &'static str) {
        if Instant::now() >= self.deadline {
            self.deadline_hit = true;
            self.truncated = true;
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            return;
        }
        if self.out.len() >= self.max_items {
            self.truncated = true;
            return;
        }
        self.scanned += 1;
        if let Some(txt) = read_small_text_no_symlink(path, 65_536) {
            self.out.push(HuntPersistenceEntry {
                subtype,
                location: path.to_string_lossy().into_owned(),
                detail: txt,
            });
        }
    }

    fn push_dir(&mut self, dir: &Path, subtype: &'static str) {
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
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
) -> (Vec<HuntPersistenceEntry>, usize, bool, bool) {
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
    if let Ok(meta) = fs::symlink_metadata(&home_dir) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(entries) = fs::read_dir(&home_dir) {
                let mut users: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                users.sort();
                for user_dir in users.into_iter().take(16) {
                    if Instant::now() >= acc.deadline {
                        acc.deadline_hit = true;
                        acc.truncated = true;
                        break;
                    }
                    let Ok(umeta) = fs::symlink_metadata(&user_dir) else {
                        continue;
                    };
                    if !umeta.is_dir() || umeta.file_type().is_symlink() {
                        continue;
                    }
                    acc.push_file(&user_dir.join(".ssh/authorized_keys"), "ssh_authorized_keys");
                    acc.push_dir(&user_dir.join(".config/systemd/user"), "systemd_user_unit");
                    for dot in [".bashrc", ".profile"] {
                        acc.push_file(&user_dir.join(dot), "shell_profile");
                    }
                }
            }
        }
    }

    (acc.out, acc.scanned, acc.truncated, acc.deadline_hit)
}

#[cfg(not(windows))]
mod imp {
    use super::{
        collect_linux_persistence_in, discover_linux_hunt_roots_in, read_small_text_no_symlink,
        HuntDiscoveryResult, HuntPersistenceEntry, HuntProcessEntry,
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
    ) -> Result<(Vec<HuntProcessEntry>, bool), &'static str> {
        let mut out = Vec::new();
        let mut truncated = false;
        let Ok(entries) = fs::read_dir("/proc") else {
            return Err("proc_read_failed");
        };
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = fname.parse::<u32>() else {
                continue;
            };
            if out.len() >= max_procs {
                truncated = true;
                break;
            }
            let pdir = entry.path();
            let exe = fs::read_link(pdir.join("exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cmd = read_small_text_no_symlink(&pdir.join("cmdline"), 2_048)
                .map(|s| s.replace('\0', " ").trim().to_string())
                .unwrap_or_default();
            let status = read_small_text_no_symlink(&pdir.join("status"), 2_048).unwrap_or_default();
            let mut comm = String::new();
            let mut ppid = 0u32;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Name:") {
                    comm = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("PPid:") {
                    ppid = rest.trim().parse::<u32>().unwrap_or(0);
                }
            }
            out.push(HuntProcessEntry {
                pid,
                ppid,
                exe_name: comm,
                image_path: exe,
                cmd_line: cmd,
            });
        }
        Ok((out, truncated))
    }

    pub fn collect_hunt_persistence(
        deadline: Instant,
        max_items: usize,
    ) -> (Vec<HuntPersistenceEntry>, usize, bool, bool) {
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
