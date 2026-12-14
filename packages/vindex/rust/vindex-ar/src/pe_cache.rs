//! Persistent on-host PE Authenticode + SHA-256 cache (`active-response\state\pe_sig_cache.v1`).
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]` via crate root).
//! Security invariants (fail-closed):
//! - Caches ONLY validly signed (`Valid`, `signature_state_id == 1`) binaries located strictly
//!   under immutable OS/install roots (`C:\Windows\` excluding writable subdirs,
//!   `C:\Program Files\`, `C:\Program Files (x86)\`).
//! - Never caches mutable-root binaries (`\Users\`, `\ProgramData\`, `\Temp\`, etc.) or any
//!   unsigned / invalid / revoked / hash-mismatch / unknown binary.
//! - Cache hits require an exact match on all 5 NTFS handle invariants from a freshly opened
//!   verified handle: `(volume_serial, file_index_hi, file_index_lo, file_size, change_time_100ns)`.
//!   Because NTFS `ChangeTime` is kernel-maintained, user-mode `SetFileTime` timestomping
//!   cannot forge a cache hit.
//! - Staggered re-verification rotates entries aged `>= 4h` at `1/6` per pass and expires every
//!   entry unconditionally at `24h` (and on backward clock jumps).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use vindex_ar_win32::FileCacheKey;

pub const PE_CACHE_VERSION: u8 = 1;
pub const MAX_PE_CACHE_ENTRIES: usize = 2_048;
pub const MAX_PE_CACHE_BYTES: u64 = 512 * 1024;
pub const ROTATE_MIN_AGE_SECS: i64 = 4 * 3_600;
pub const MAX_CACHE_ENTRY_AGE_SECS: i64 = 24 * 3_600;

const DENIED_WINDOWS_WRITABLE_PREFIXES: &[&str] = &[
    r"c:\windows\temp\",
    r"c:\windows\tasks\",
    r"c:\windows\debug\",
    r"c:\windows\tracing\",
    r"c:\windows\registration\crmlog\",
    r"c:\windows\system32\spool\drivers\color\",
    r"c:\windows\system32\tasks\",
];

/// TrustedInstaller / PPL-locked Microsoft Defender platform roots under ProgramData.
/// General `C:\ProgramData\` remains strictly non-cacheable.
const DEFENDER_PLATFORM_IMMUTABLE_PREFIXES: &[&str] = &[
    r"c:\programdata\microsoft\windows defender\platform\",
    r"c:\programdata\microsoft\windows defender advanced threat protection\platform\",
    r"c:\programdata\microsoft\microsoft defender\defender update\platform\",
];

/// True strictly for immutable OS/install roots eligible for `pe_sig_cache.v1` caching.
/// Writable Windows subdirectories, user profiles, general `ProgramData`, and other drives
/// always return `false` and are re-hashed + re-verified from disk on every pass.
pub fn is_cacheable_os_install_path(canonical_path: &str) -> bool {
    let low = canonical_path.trim().to_ascii_lowercase();
    if low.is_empty() || low.contains("..") || low.contains('/') {
        return false;
    }
    if low.starts_with(r"c:\windows\") {
        if DENIED_WINDOWS_WRITABLE_PREFIXES
            .iter()
            .any(|denied| low.starts_with(denied))
        {
            return false;
        }
        return low.len() > r"c:\windows\".len();
    }
    if low.starts_with(r"c:\program files\") {
        return low.len() > r"c:\program files\".len();
    }
    if low.starts_with(r"c:\program files (x86)\") {
        return low.len() > r"c:\program files (x86)\".len();
    }
    if DEFENDER_PLATFORM_IMMUTABLE_PREFIXES
        .iter()
        .any(|prefix| low.starts_with(prefix) && low.len() > prefix.len())
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeCacheEntry {
    pub volume_serial: u32,
    pub file_index_hi: u32,
    pub file_index_lo: u32,
    pub file_size: u64,
    pub change_time_100ns: i64,
    pub sha256: String,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
    pub verified_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeCacheFile {
    v: u8,
    pass_seq: u64,
    entries: BTreeMap<String, PeCacheEntry>,
}

#[derive(Debug, Clone)]
pub struct PeSigCache {
    pass_seq: u64,
    entries: BTreeMap<String, PeCacheEntry>,
    dirty: bool,
    saw_aged_entry: bool,
}

impl Default for PeSigCache {
    fn default() -> Self {
        Self::new()
    }
}

fn path_rotation_bucket(path_lower: &str) -> u64 {
    let digest = Sha256::digest(path_lower.as_bytes());
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]) % 6
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PeSigCache {
    pub fn new() -> Self {
        Self {
            pass_seq: 0,
            entries: BTreeMap::new(),
            dirty: false,
            saw_aged_entry: false,
        }
    }

    pub fn load_or_empty(path: &Path) -> Self {
        let Ok(file) = File::open(path) else {
            return Self::new();
        };
        let Ok(meta) = file.metadata() else {
            return Self::new();
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PE_CACHE_BYTES {
            return Self::new();
        }
        let mut raw = Vec::with_capacity(meta.len() as usize);
        if file.take(MAX_PE_CACHE_BYTES + 1).read_to_end(&mut raw).is_err() {
            return Self::new();
        }
        let Ok(parsed) = serde_json::from_slice::<PeCacheFile>(&raw) else {
            return Self::new();
        };
        if parsed.v != PE_CACHE_VERSION || parsed.entries.len() > MAX_PE_CACHE_ENTRIES {
            return Self::new();
        }
        let mut clean = BTreeMap::new();
        for (k, v) in parsed.entries {
            if is_cacheable_os_install_path(&k)
                && is_valid_hex64(&v.sha256)
                && !v.signer_subject.is_empty()
                && v.verified_at_unix > 0
            {
                clean.insert(k.to_ascii_lowercase(), v);
            }
        }
        Self {
            pass_seq: parsed.pass_seq,
            entries: clean,
            dirty: false,
            saw_aged_entry: false,
        }
    }

    pub fn contains_path(&self, canonical_path: &str) -> bool {
        if !is_cacheable_os_install_path(canonical_path) {
            return false;
        }
        self.entries
            .contains_key(&canonical_path.to_ascii_lowercase())
    }

    /// Look up a freshly opened file's NTFS key in the cache.
    /// Returns `Some(&PeCacheEntry)` strictly when the path is cache-eligible, all 5 NTFS
    /// invariants match, and the entry is not due for staggered/24h re-verification.
    pub fn lookup(
        &mut self,
        canonical_path: &str,
        key: FileCacheKey,
        now_unix: i64,
    ) -> Option<&PeCacheEntry> {
        if !is_cacheable_os_install_path(canonical_path) {
            return None;
        }
        let low = canonical_path.to_ascii_lowercase();
        let entry = self.entries.get(&low)?;
        if entry.volume_serial != key.volume_serial
            || entry.file_index_hi != key.file_index_hi
            || entry.file_index_lo != key.file_index_lo
            || entry.file_size != key.file_size
            || entry.change_time_100ns != key.change_time_100ns
        {
            return None;
        }
        let age = now_unix.checked_sub(entry.verified_at_unix)?;
        if !(0..MAX_CACHE_ENTRY_AGE_SECS).contains(&age) {
            return None;
        }
        if age >= ROTATE_MIN_AGE_SECS {
            self.saw_aged_entry = true;
            if (path_rotation_bucket(&low) + self.pass_seq).is_multiple_of(6) {
                return None;
            }
        }
        Some(entry)
    }

    /// Insert or update a validly signed OS/install-root binary entry.
    pub fn insert_valid(&mut self, canonical_path: &str, entry: PeCacheEntry) {
        if !is_cacheable_os_install_path(canonical_path)
            || !is_valid_hex64(&entry.sha256)
            || entry.signer_subject.is_empty()
            || entry.verified_at_unix <= 0
        {
            return;
        }
        let low = canonical_path.to_ascii_lowercase();
        if !self.entries.contains_key(&low) && self.entries.len() >= MAX_PE_CACHE_ENTRIES {
            // Evict oldest entry to stay strictly bounded.
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.verified_at_unix)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(low, entry);
        self.dirty = true;
    }

    /// Evict a previously cached path if re-verification showed it is no longer Valid.
    pub fn evict(&mut self, canonical_path: &str) {
        let low = canonical_path.to_ascii_lowercase();
        if self.entries.remove(&low).is_some() {
            self.dirty = true;
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty || self.saw_aged_entry
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Persist atomically when mutated or when staggered-rotation sequence advanced.
    /// No-op (0 disk writes) on a clean warm pass with no aged entries.
    pub fn save_if_needed(&mut self, path: &Path, now_unix: i64) {
        if !self.is_dirty() {
            return;
        }
        self.entries.retain(|_, e| {
            now_unix
                .checked_sub(e.verified_at_unix)
                .is_some_and(|age| (0..MAX_CACHE_ENTRY_AGE_SECS).contains(&age))
        });
        let next_seq = self.pass_seq.wrapping_add(1);
        let payload = PeCacheFile {
            v: PE_CACHE_VERSION,
            pass_seq: next_seq,
            entries: self.entries.clone(),
        };
        let Ok(encoded) = serde_json::to_vec(&payload) else {
            return;
        };
        if (encoded.len() as u64) > MAX_PE_CACHE_BYTES {
            return;
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let Ok(lock_file) = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
        else {
            return;
        };
        if vindex_ar_win32::lock_file_exclusive(&lock_file).is_err() {
            return;
        }
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".{}.tmp", std::process::id()));
        let tmp_path = PathBuf::from(tmp_os);
        let write_ok = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .and_then(|mut f| {
                f.write_all(&encoded)?;
                f.sync_all()
            })
            .is_ok();
        if !write_ok {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        if vindex_ar_win32::atomic_replace_file(&tmp_path, path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        self.pass_seq = next_seq;
        self.dirty = false;
        self.saw_aged_entry = false;
        drop(lock_file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key(change_time: i64) -> FileCacheKey {
        FileCacheKey {
            volume_serial: 0xABCD_1234,
            file_index_hi: 1,
            file_index_lo: 42,
            file_size: 81_920,
            change_time_100ns: change_time,
        }
    }

    #[test]
    fn mutable_roots_and_writable_windows_subdirs_are_never_cached() {
        assert!(is_cacheable_os_install_path(r"C:\Windows\System32\svchost.exe"));
        assert!(is_cacheable_os_install_path(r"C:\Program Files\Vendor\app.exe"));
        assert!(is_cacheable_os_install_path(r"C:\Program Files (x86)\ossec-agent\vindex.exe"));

        assert!(!is_cacheable_os_install_path(r"C:\Windows\Temp\drop.exe"));
        assert!(!is_cacheable_os_install_path(r"C:\Windows\Tasks\drop.exe"));
        assert!(!is_cacheable_os_install_path(r"C:\Users\Public\Downloads\x.exe"));
        assert!(!is_cacheable_os_install_path(r"C:\ProgramData\evil\a.exe"));
        assert!(!is_cacheable_os_install_path(r"D:\Program Files\app.exe"));
        assert!(!is_cacheable_os_install_path(r"\\192.0.2.1\share\a.exe"));
    }

    #[test]
    fn cache_invalidates_on_change_time_size_clock_rollback_and_24h_expiry() {
        let mut cache = PeSigCache::new();
        let path = r"C:\Windows\System32\svchost.exe";
        let sha = "a".repeat(64);
        let now = 1_760_000_000i64;
        let key = sample_key(1000);
        cache.insert_valid(
            path,
            PeCacheEntry {
                volume_serial: key.volume_serial,
                file_index_hi: key.file_index_hi,
                file_index_lo: key.file_index_lo,
                file_size: key.file_size,
                change_time_100ns: key.change_time_100ns,
                sha256: sha,
                signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                issuer: "CN=Microsoft Windows Production PCA 2011".to_string(),
                catalog: true,
                verified_at_unix: now,
            },
        );
        // Exact match hits
        assert!(cache.lookup(path, sample_key(1000), now + 60).is_some());
        // ChangeTime tamper misses
        assert!(cache.lookup(path, sample_key(1001), now + 60).is_none());
        // File size change misses
        let mut bigger = sample_key(1000);
        bigger.file_size += 1;
        assert!(cache.lookup(path, bigger, now + 60).is_none());
        // Clock jump backward fails closed
        assert!(cache.lookup(path, sample_key(1000), now - 1).is_none());
        // >= 24h expires unconditionally
        assert!(cache
            .lookup(path, sample_key(1000), now + MAX_CACHE_ENTRY_AGE_SECS)
            .is_none());
        // Staggered rotation triggers within 6 passes after 4h
        let aged_now = now + ROTATE_MIN_AGE_SECS + 10;
        let mut rotated = false;
        for seq in 0..6u64 {
            cache.pass_seq = seq;
            if cache.lookup(path, sample_key(1000), aged_now).is_none() {
                rotated = true;
                break;
            }
        }
        assert!(rotated, "aged entry must rotate within 6 passes");
    }

    #[test]
    fn cache_round_trips_atomically_on_disk_and_skips_write_when_clean() {
        let dir = std::env::temp_dir().join(format!("vindex-pe-cache-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("pe_sig_cache.v1");

        let now = 1_760_000_000i64;
        let mut c1 = PeSigCache::load_or_empty(&path);
        assert!(c1.is_empty());
        let k = sample_key(500);
        c1.insert_valid(
            r"C:\Windows\System32\cmd.exe",
            PeCacheEntry {
                volume_serial: k.volume_serial,
                file_index_hi: k.file_index_hi,
                file_index_lo: k.file_index_lo,
                file_size: k.file_size,
                change_time_100ns: k.change_time_100ns,
                sha256: "b".repeat(64),
                signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                issuer: "CN=Microsoft PCA".to_string(),
                catalog: true,
                verified_at_unix: now,
            },
        );
        c1.save_if_needed(&path, now);
        assert!(path.exists());

        let mut c2 = PeSigCache::load_or_empty(&path);
        assert_eq!(c2.len(), 1);
        assert!(c2
            .lookup(r"C:\Windows\System32\CMD.EXE", sample_key(500), now + 120)
            .is_some());
        assert!(!c2.is_dirty(), "clean warm hit must not mark cache dirty");
        let _ = fs::remove_dir_all(&dir);
    }
}
