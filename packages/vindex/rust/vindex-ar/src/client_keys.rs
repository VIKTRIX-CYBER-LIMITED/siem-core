use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_CLIENT_KEYS_BYTES: u64 = 65_536;
const RECEIPT_HKDF_INFO: &[u8] = b"vindex-ar-receipt-v1";

#[derive(Debug)]
pub struct LocalAgentIdentity {
    pub agent_id: String,
    agent_name: String,
    register_ip: String,
    raw_key: Zeroizing<String>,
}

impl Drop for LocalAgentIdentity {
    fn drop(&mut self) {
        self.agent_name.zeroize();
        self.register_ip.zeroize();
    }
}

impl LocalAgentIdentity {
    /// Parse Wazuh endpoint `client.keys` content (fail-closed: requires exactly one active entry).
    ///
    /// Matches `src/os_crypto/shared/keys.c:OS_ReadKeys`:
    /// - ignores empty lines, lines starting with `#` or ` `, and removed lines where token 2 starts with `#` or `!`.
    /// - active format: `<agent_id> <name> <register_ip> <raw_key>` (exact 4 printable-ASCII fields).
    pub fn parse_client_keys(content: &str) -> Result<Self, &'static str> {
        if content.len() as u64 > MAX_CLIENT_KEYS_BYTES {
            return Err("client_keys_oversized");
        }
        let mut active: Option<Self> = None;
        for raw_line in content.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') || line.starts_with(' ') {
                continue;
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() >= 2 && (parts[1].starts_with('#') || parts[1].starts_with('!')) {
                continue;
            }
            if parts.len() != 4 {
                return Err("client_keys_invalid");
            }
            let (id, name, ip, key) = (parts[0], parts[1], parts[2], parts[3]);
            if id.is_empty()
                || id.len() > 6
                || !id.bytes().all(|b| b.is_ascii_digit())
                || id.parse::<u32>().unwrap_or(0) == 0
            {
                return Err("client_keys_invalid");
            }
            for tok in [name, ip, key] {
                if tok.is_empty()
                    || tok.len() > 256
                    || tok.bytes().any(|b| !(0x21..=0x7E).contains(&b))
                {
                    return Err("client_keys_invalid");
                }
            }
            if active.is_some() {
                return Err("client_keys_ambiguous");
            }
            active = Some(Self {
                agent_id: id.to_string(),
                agent_name: name.to_string(),
                register_ip: ip.to_string(),
                raw_key: Zeroizing::new(key.to_string()),
            });
        }
        active.ok_or("client_keys_empty")
    }

    pub fn from_file(path: &Path) -> Result<Self, &'static str> {
        let file = File::open(path).map_err(|_| "client_keys_unreadable")?;
        let meta = file.metadata().map_err(|_| "client_keys_unreadable")?;
        if !meta.is_file() {
            return Err("client_keys_invalid");
        }
        if meta.len() > MAX_CLIENT_KEYS_BYTES {
            return Err("client_keys_oversized");
        }
        let mut buf = Zeroizing::new(String::new());
        file.take(MAX_CLIENT_KEYS_BYTES + 1)
            .read_to_string(&mut buf)
            .map_err(|_| "client_keys_unreadable")?;
        Self::parse_client_keys(&buf)
    }

    /// Reconstruct Wazuh manager `GET /agents/{id}/key` value (`framework/wazuh/core/agent.py:588-589`):
    /// `base64("{id} {name} {registerIP} {internal_key}")`.
    pub fn api_agent_key_b64(&self) -> Zeroizing<String> {
        let joined = Zeroizing::new(format!(
            "{} {} {} {}",
            self.agent_id, self.agent_name, self.register_ip, *self.raw_key
        ));
        Zeroizing::new(BASE64.encode(joined.as_bytes()))
    }

    /// Exact match to `core/estate/enrollment_facts.py:122-134`:
    /// `"sha256:" + sha256(json.dumps([tenant_uuid, wazuh_instance_id, agent_id, agent_key], ensure_ascii=True, separators=(",", ":")))`.
    pub fn compute_incarnation_ref(
        &self,
        tenant_uuid: &str,
        wazuh_instance_id: &str,
    ) -> Result<String, &'static str> {
        let agent_key_b64 = self.api_agent_key_b64();
        let canonical = Zeroizing::new(
            serde_json::to_string(&[
                tenant_uuid,
                wazuh_instance_id,
                &self.agent_id,
                &agent_key_b64,
            ])
            .map_err(|_| "incarnation_compute_failed")?,
        );
        let digest = Sha256::digest(canonical.as_bytes());
        let mut out = String::with_capacity(7 + 64);
        out.push_str("sha256:");
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        Ok(out)
    }

    /// Derive per-incarnation HMAC-SHA256 receipt signing key via HKDF-SHA256.
    pub fn derive_receipt_key(&self, incarnation_ref: &str) -> Result<Zeroizing<[u8; 32]>, &'static str> {
        let hk = Hkdf::<Sha256>::new(Some(incarnation_ref.as_bytes()), self.raw_key.as_bytes());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(RECEIPT_HKDF_INFO, &mut *okm)
            .map_err(|_| "receipt_key_derive_failed")?;
        Ok(okm)
    }
}
