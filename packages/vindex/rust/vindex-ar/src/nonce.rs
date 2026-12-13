use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const MAGIC: &[u8; 8] = b"VIXNCE01";
const HEADER_LEN: usize = 12; // 8-byte magic + u32 LE count
const RECORD_LEN: usize = 40; // 32-byte digest + i64 LE keep_until
pub const MAX_NONCE_ENTRIES: usize = 4096;
const MAX_STORE_BYTES: u64 = (HEADER_LEN + MAX_NONCE_ENTRIES * RECORD_LEN) as u64;

pub fn replay_digest(action: &str, op: &str, key_id: &str, nonce: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vindex-ar-nonce-v1\n");
    for part in [action, op, key_id, nonce] {
        hasher.update(part.len().to_string().as_bytes());
        hasher.update(b":");
        hasher.update(part.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().into()
}

pub trait NonceStore {
    fn claim(
        &mut self,
        digest: [u8; 32],
        keep_until_unix: i64,
        now_unix: i64,
    ) -> Result<(), &'static str>;
}

#[derive(Debug, Default)]
pub struct MemoryNonceStore {
    entries: Vec<([u8; 32], i64)>,
}

impl NonceStore for MemoryNonceStore {
    fn claim(
        &mut self,
        digest: [u8; 32],
        keep_until_unix: i64,
        now_unix: i64,
    ) -> Result<(), &'static str> {
        self.entries.retain(|(_, exp)| *exp >= now_unix);
        if self.entries.iter().any(|(d, _)| bool::from(d.ct_eq(&digest))) {
            return Err("replayed_nonce");
        }
        if self.entries.len() >= MAX_NONCE_ENTRIES {
            return Err("nonce_store_full");
        }
        self.entries.push((digest, keep_until_unix));
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FileNonceStore {
    path: PathBuf,
}

impl FileNonceStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn lock_path(&self) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(".lock");
        PathBuf::from(s)
    }

    fn tmp_path(&self) -> PathBuf {
        let pid = std::process::id();
        let mut s = self.path.as_os_str().to_os_string();
        s.push(format!(".{pid}.tmp"));
        PathBuf::from(s)
    }

    fn decode_records(bytes: &[u8], now_unix: i64) -> Result<Vec<([u8; 32], i64)>, &'static str> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if bytes.len() < HEADER_LEN || &bytes[..8] != MAGIC {
            return Err("nonce_store_corrupt");
        }
        let count = u32::from_le_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| "nonce_store_corrupt")?,
        ) as usize;
        if count > MAX_NONCE_ENTRIES {
            return Err("nonce_store_corrupt");
        }
        let expected_len = HEADER_LEN + count * RECORD_LEN;
        if bytes.len() != expected_len {
            return Err("nonce_store_corrupt");
        }
        let mut out = Vec::with_capacity(count);
        let (chunks, rem) = bytes[HEADER_LEN..].as_chunks::<RECORD_LEN>();
        if !rem.is_empty() {
            return Err("nonce_store_corrupt");
        }
        for chunk in chunks {
            let mut d = [0u8; 32];
            d.copy_from_slice(&chunk[..32]);
            let exp = i64::from_le_bytes(
                chunk[32..40]
                    .try_into()
                    .map_err(|_| "nonce_store_corrupt")?,
            );
            if exp >= now_unix {
                out.push((d, exp));
            }
        }
        Ok(out)
    }

    fn encode_records(entries: &[([u8; 32], i64)]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_LEN + entries.len() * RECORD_LEN);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (d, exp) in entries {
            buf.extend_from_slice(d);
            buf.extend_from_slice(&exp.to_le_bytes());
        }
        buf
    }

    fn read_existing(path: &Path, now_unix: i64) -> Result<Vec<([u8; 32], i64)>, &'static str> {
        match File::open(path) {
            Ok(file) => {
                let meta = file.metadata().map_err(|_| "nonce_store_error")?;
                if !meta.is_file() || meta.len() > MAX_STORE_BYTES {
                    return Err("nonce_store_corrupt");
                }
                let mut raw = Vec::with_capacity(meta.len() as usize);
                file.take(MAX_STORE_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|_| "nonce_store_error")?;
                Self::decode_records(&raw, now_unix)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err("nonce_store_error"),
        }
    }
}

impl NonceStore for FileNonceStore {
    fn claim(
        &mut self,
        digest: [u8; 32],
        keep_until_unix: i64,
        now_unix: i64,
    ) -> Result<(), &'static str> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|_| "nonce_store_error")?;
            }
        }
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())
            .map_err(|_| "nonce_store_error")?;
        vindex_ar_win32::lock_file_exclusive(&lock_file).map_err(|_| "nonce_store_locked")?;

        let mut entries = Self::read_existing(&self.path, now_unix)?;
        if entries.iter().any(|(d, _)| bool::from(d.ct_eq(&digest))) {
            return Err("replayed_nonce");
        }
        if entries.len() >= MAX_NONCE_ENTRIES {
            return Err("nonce_store_full");
        }
        entries.push((digest, keep_until_unix));

        let encoded = Self::encode_records(&entries);
        let tmp_path = self.tmp_path();
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|_| "nonce_store_error")?;
            tmp.write_all(&encoded).map_err(|_| "nonce_store_error")?;
            tmp.sync_all().map_err(|_| "nonce_store_error")?;
        }
        if vindex_ar_win32::atomic_replace_file(&tmp_path, &self.path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err("nonce_store_error");
        }
        drop(lock_file);
        Ok(())
    }
}
