use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;
use vindex_ar_win32::AuthenticodeInfo;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_RECEIPT_BYTES: usize = 16_384;
pub const MAX_ZONE_ADS_BYTES: usize = 4_096;
const MAX_URL_LEN: usize = 512;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuthenticodeReceipt {
    pub status: String,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

impl From<AuthenticodeInfo> for AuthenticodeReceipt {
    fn from(info: AuthenticodeInfo) -> Self {
        Self {
            status: info.status.to_string(),
            signer_subject: sanitize_field(&info.signer_subject, 512),
            issuer: sanitize_field(&info.issuer, 512),
            catalog: info.catalog,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ZoneIdentifierReceipt {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArReceiptBody {
    pub vindex_ar_v: u8,
    pub soc_ar: String,
    pub ok: bool,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub execution_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub agent_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub alert_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub intent_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<AuthenticodeReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_identifier: Option<ZoneIdentifierReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignedArReceipt {
    #[serde(flatten)]
    pub body: ArReceiptBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_hmac: Option<String>,
}

pub fn sanitize_field(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        out.push(ch);
    }
    out
}

fn strip_authority_userinfo(rest: &str) -> (&str, &str) {
    let (authority, tail) = match rest.find(['/', '\\']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let host_only = authority.rsplit('@').next().unwrap_or(authority);
    (host_only, tail)
}

/// Strip URL userinfo (`user:pass@`) and query/fragment tokens from `Zone.Identifier` URLs
/// to avoid exfiltrating bearer tokens or signed download SAS secrets in telemetry.
pub fn redact_zone_url(raw: &str) -> Option<String> {
    // Strip control characters up to the ADS cap BEFORE redacting so an overlong
    // userinfo token (> MAX_URL_LEN) cannot push `@` past the truncation cutoff.
    let clean = sanitize_field(raw.trim(), MAX_ZONE_ADS_BYTES);
    if clean.is_empty() {
        return None;
    }
    let without_query = clean.split(['?', '#']).next().unwrap_or("");
    if without_query.is_empty() {
        return None;
    }
    let (prefix, rest) = if let Some(scheme_pos) = without_query.find("://") {
        (&without_query[..scheme_pos + 3], &without_query[scheme_pos + 3..])
    } else if let Some(after_slashes) = without_query.strip_prefix("//") {
        ("//", after_slashes)
    } else {
        ("", without_query)
    };
    let (host_only, tail) = strip_authority_userinfo(rest);
    if host_only.is_empty() && tail.is_empty() {
        return None;
    }
    let mut rebuilt = String::with_capacity(prefix.len() + host_only.len() + tail.len());
    rebuilt.push_str(prefix);
    rebuilt.push_str(host_only);
    rebuilt.push_str(tail);
    let bounded = sanitize_field(&rebuilt, MAX_URL_LEN);
    if bounded.is_empty() {
        None
    } else {
        Some(bounded)
    }
}

pub fn parse_zone_identifier(raw: &str) -> Option<ZoneIdentifierReceipt> {
    let bounded = if raw.len() > MAX_ZONE_ADS_BYTES {
        let mut end = MAX_ZONE_ADS_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let mut in_zone_transfer = false;
    let mut zone_id: Option<u8> = None;
    let mut host_url: Option<String> = None;
    let mut referrer_url: Option<String> = None;

    for line in bounded.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_zone_transfer = trimmed.eq_ignore_ascii_case("[ZoneTransfer]");
            continue;
        }
        if !in_zone_transfer {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("ZoneId") {
            if let Ok(z) = val.parse::<u8>() {
                if z <= 4 {
                    zone_id = Some(z);
                }
            }
        } else if key.eq_ignore_ascii_case("HostUrl") {
            host_url = redact_zone_url(val);
        } else if key.eq_ignore_ascii_case("ReferrerUrl") {
            referrer_url = redact_zone_url(val);
        }
    }

    if zone_id.is_none() && host_url.is_none() && referrer_url.is_none() {
        None
    } else {
        Some(ZoneIdentifierReceipt {
            zone_id,
            host_url,
            referrer_url,
        })
    }
}

pub fn serialize_receipt(body: ArReceiptBody, hmac_key: Option<&[u8; 32]>) -> String {
    // Canonical sorted-key compact JSON (matches Python:
    // json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True)).
    let canonical_val = match serde_json::to_value(&body) {
        Ok(v) => v,
        Err(_) => {
            return r#"{"error":"receipt_encode_failed","ok":false,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string();
        }
    };
    let canonical_body = serde_json::to_string(&canonical_val).unwrap_or_else(|_| {
        r#"{"error":"receipt_encode_failed","ok":false,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string()
    });
    let receipt_hmac = hmac_key.and_then(|key| {
        let mut mac = HmacSha256::new_from_slice(key).ok()?;
        mac.update(canonical_body.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(64);
        for b in tag {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    });
    let signed = SignedArReceipt { body, receipt_hmac };
    let encoded = serde_json::to_value(&signed)
        .and_then(|v| serde_json::to_string(&v))
        .unwrap_or(canonical_body);
    if encoded.len() > MAX_RECEIPT_BYTES {
        r#"{"error":"receipt_oversized","ok":false,"soc_ar":"unknown","status":"error","vindex_ar_v":1}"#.to_string()
    } else {
        encoded
    }
}
