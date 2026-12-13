use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

include!(concat!(env!("OUT_DIR"), "/pinned_keys_gen.rs"));

#[derive(Debug, Clone)]
pub struct PinnedKey {
    pub key_id: String,
    pub raw_pubkey: [u8; 32],
}

impl PinnedKey {
    pub fn from_raw(raw_pubkey: [u8; 32]) -> Self {
        let key_id = compute_key_id(&raw_pubkey);
        Self { key_id, raw_pubkey }
    }

    pub fn from_b64(encoded: &str) -> Result<Self, &'static str> {
        let trimmed = encoded.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err("invalid_pubkey_length");
        }
        let decoded = BASE64.decode(trimmed.as_bytes()).map_err(|_| "malformed_crypto_b64")?;
        if decoded.len() != 32 {
            return Err("invalid_pubkey_length");
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&decoded);
        Ok(Self::from_raw(raw))
    }

    pub fn from_pair(declared_key_id: &str, encoded_pubkey: &str) -> Result<Self, &'static str> {
        let key = Self::from_b64(encoded_pubkey)?;
        if !ct_str_eq(&key.key_id, declared_key_id) {
            return Err("key_fingerprint_mismatch");
        }
        Ok(key)
    }
}

pub fn compiled_pinned_keys() -> Vec<PinnedKey> {
    COMPILED_PINNED_KEYS
        .iter()
        .map(|(_, raw)| PinnedKey::from_raw(*raw))
        .collect()
}

pub fn compute_key_id(raw_pubkey: &[u8; 32]) -> String {
    let digest = Sha256::digest(raw_pubkey);
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    format!("ed25519:{hex}")
}

pub fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn lookup_pinned_key<'a>(keys: &'a [PinnedKey], key_id: &str) -> Result<&'a PinnedKey, &'static str> {
    if keys.is_empty() {
        return Err("no_pinned_keys");
    }
    let mut found: Option<&'a PinnedKey> = None;
    for key in keys {
        if ct_str_eq(&key.key_id, key_id) {
            found = Some(key);
        }
    }
    let key = found.ok_or("unknown_key_id")?;
    let recomputed = compute_key_id(&key.raw_pubkey);
    if !ct_str_eq(&recomputed, key_id) {
        return Err("key_fingerprint_mismatch");
    }
    Ok(key)
}
