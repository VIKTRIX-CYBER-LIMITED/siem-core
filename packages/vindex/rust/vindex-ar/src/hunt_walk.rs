use crate::hunt::{HuntLimits, MAX_HUNT_CONFIG_HASH_BYTES, MAX_SKIPPED_SCOPES};
use crate::receipt::sanitize_field;
use crate::stream_sha256_bounded;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};
use vindex_ar_win32::is_reparse_metadata;

/// Executable, library, script, webshell, shortcut, and container extensions hashed directly
/// without requiring a PE (`MZ`) or ELF (`\x7fELF`) magic header (`VAC-H1-1`).
const DIRECT_HASH_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "ocx", "cpl", "drv", "msi", "msp", "com", "pif", "so", "ko",
    "dylib", "elf", "out", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "sh", "bash", "zsh", "py", "pl", "rb", "lua", "awk", "aspx", "asp", "ashx",
    "asmx", "ascx", "cshtml", "vbhtml", "php", "phtml", "php5", "jsp", "jspx", "cfm", "cgi", "war",
    "jar", "class", "lnk", "iso", "img", "vhd", "vhdx", "chm", "sct", "inf", "reg", "zip", "7z",
    "rar", "tar", "gz", "tgz",
];

const RAW_BLOB_EXTS: &[&str] = &["bin", "dat", "raw", "dmp", "sc", "shellcode"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashCandidateMode {
    Direct,
    MagicProbe,
    SkipNonCandidate,
    SkipOversize,
}

pub fn classify_hash_candidate(
    path: &Path,
    size: u64,
    name_hit: bool,
    limits: &HuntLimits,
) -> HashCandidateMode {
    if size > limits.max_hash_bytes {
        return HashCandidateMode::SkipOversize;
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
        HashCandidateMode::SkipNonCandidate
    }
}

/// True when the leading bytes match an executable, script shebang, Windows LNK,
/// or bytecode magic header (catches renamed PEs/ELFs regardless of filename/extension).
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

pub(crate) fn hash_file_with_mode(
    file: &mut File,
    mode: HashCandidateMode,
    max_bytes: u64,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    match mode {
        HashCandidateMode::SkipNonCandidate | HashCandidateMode::SkipOversize => Ok(None),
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

pub(crate) struct RootWalkMeta {
    pub entries: Vec<(PathBuf, u64, i64)>,
    pub metadata_truncated: bool,
    pub depth_truncated: bool,
    pub deadline_hit: bool,
    pub unreadable_dirs: usize,
    pub unreadable_entries: usize,
    pub reparse_skipped: usize,
    pub excluded_dirs: usize,
    pub skipped_scopes: Vec<String>,
}

fn is_defender_programdata_subtree(path: &Path) -> bool {
    let low = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    low.ends_with(r"\programdata\microsoft\windows defender")
        || low.contains(r"\programdata\microsoft\windows defender\")
}

pub(crate) fn collect_dir_entries_bounded(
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
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            out.unreadable_dirs += 1;
            if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                out.skipped_scopes.push(sanitize_field(
                    &format!("root_unreadable:{}", dir.display()),
                    200,
                ));
            }
            return;
        }
    };
    for entry_res in rd {
        if Instant::now() >= deadline {
            out.deadline_hit = true;
            return;
        }
        if out.entries.len() >= limits.max_metadata_per_root {
            out.metadata_truncated = true;
            return;
        }
        let Ok(entry) = entry_res else {
            out.unreadable_entries += 1;
            if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                out.skipped_scopes.push(sanitize_field(
                    &format!("entry_unreadable:{}", dir.display()),
                    200,
                ));
            }
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            out.unreadable_entries += 1;
            if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                out.skipped_scopes.push(sanitize_field(
                    &format!("entry_unreadable:{}", path.display()),
                    200,
                ));
            }
            continue;
        };
        if is_reparse_metadata(&meta) {
            out.reparse_skipped += 1;
            if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                out.skipped_scopes.push(sanitize_field(
                    &format!("reparse_skipped:{}", path.display()),
                    200,
                ));
            }
            continue;
        }
        if meta.is_dir() {
            if is_defender_programdata_subtree(&path) {
                out.excluded_dirs += 1;
                if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                    out.skipped_scopes.push(sanitize_field(
                        &format!("defender_excluded:{}", path.display()),
                        200,
                    ));
                }
                continue;
            }
            if depth >= limits.max_depth {
                out.depth_truncated = true;
                if out.skipped_scopes.len() < MAX_SKIPPED_SCOPES {
                    out.skipped_scopes.push(sanitize_field(
                        &format!("depth_cap:{}", path.display()),
                        200,
                    ));
                }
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
