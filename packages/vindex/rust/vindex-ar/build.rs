use std::env;
use std::fs;
use std::path::PathBuf;

fn decode_b64_32(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let mut bytes = Vec::with_capacity(32);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut pad = 0usize;
    for ch in trimmed.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a' + 26) as u32,
            b'0'..=b'9' => (ch - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            _ => return Err(format!("invalid base64 byte: {ch}")),
        };
        if pad > 0 {
            return Err("non-trailing base64 padding".to_string());
        }
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte Ed25519 pubkey, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn format_array(bytes: &[u8; 32]) -> String {
    let parts: Vec<String> = bytes.iter().map(|b| format!("0x{b:02x}")).collect();
    format!("[{}]", parts.join(", "))
}

fn main() {
    println!("cargo:rerun-if-env-changed=VINDEX_AR_PUBKEY_ACTIVE_B64");
    println!("cargo:rerun-if-env-changed=VINDEX_AR_PUBKEY_BACKUP_B64");

    let mut entries: Vec<(&str, [u8; 32])> = Vec::new();
    for (label, var) in [
        ("active", "VINDEX_AR_PUBKEY_ACTIVE_B64"),
        ("backup", "VINDEX_AR_PUBKEY_BACKUP_B64"),
    ] {
        if let Ok(val) = env::var(var) {
            if !val.trim().is_empty() {
                let decoded = decode_b64_32(&val)
                    .unwrap_or_else(|e| panic!("invalid {var}: {e}"));
                entries.push((label, decoded));
            }
        }
    }

    let mut code = String::from("// Auto-generated pinned Ed25519 public keys in .rdata\n");
    code.push_str("pub const COMPILED_PINNED_KEYS: &[(&str, [u8; 32])] = &[\n");
    for (label, key) in &entries {
        code.push_str(&format!("    ({label:?}, {}),\n", format_array(key)));
    }
    code.push_str("];\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    fs::write(out_dir.join("pinned_keys_gen.rs"), code).expect("write pinned_keys_gen.rs");
}
