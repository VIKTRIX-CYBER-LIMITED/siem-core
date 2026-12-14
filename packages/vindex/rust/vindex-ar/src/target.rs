use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_HASH_TARGET_LEN: usize = 512;
pub const MAX_IP_TARGET_LEN: usize = 39;
pub const MAX_MODULES_TARGET_LEN: usize = 64;
pub const MAX_TREE_TARGET_LEN: usize = 32;
pub const MAX_HUNT_TARGET_LEN: usize = 512;
pub const MAX_HUNT_TOKEN_LEN: usize = 64;
pub const MAX_HUNT_EXTRA_ROOTS: usize = 4;
pub const MAX_HUNT_ROOT_LEN: usize = 180;
pub const MAX_PERSISTENCE_TARGET_LEN: usize = 64;
pub const MAX_IIS_TARGET_LEN: usize = 64;
pub const MAX_COLLECT_POSTURE_TARGET_LEN: usize = 256;
pub const MIN_TREE_MAX_DEPTH: u8 = 1;
pub const MAX_TREE_MAX_DEPTH: u8 = 4;
pub const MIN_IIS_MAX_SITES: u8 = 1;
pub const MAX_IIS_MAX_SITES: u8 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryPersistenceTarget {
    pub scope: vindex_ar_win32::PersistenceScopeKind,
    pub include_microsoft_signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectIisTarget {
    pub include_signed_modules: bool,
    pub max_sites: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectPostureTarget {
    pub include_services: bool,
    pub include_listening_ports: bool,
    pub include_autoruns: bool,
    pub known_services_sha256: Option<String>,
    pub known_ports_sha256: Option<String>,
    pub known_autoruns_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntQuery {
    pub sha256: Option<String>,
    pub name: Option<String>,
    pub persist: Option<String>,
    pub parent: Option<String>,
    pub extra_roots: Vec<String>,
}

/// Exact 12 registered Windows image roots mirroring `core/provenance_claims.py`,
/// `core/catalogues/safety_s0.toml` (`ar_hash_identity_roots`, `security_tool_services`),
/// and `core/ar_signing.py`.
pub const REGISTERED_HASH_IMAGE_ROOTS: &[&str] = &[
    r"c:\program files (x86)\",
    r"c:\program files (x86)\ossec-agent\",
    r"c:\program files\",
    r"c:\program files\osquery\",
    r"c:\program files\windows defender\",
    r"c:\programdata\microsoft\windows defender\",
    r"c:\programdata\microsoft\windows defender\definition updates\",
    r"c:\programdata\microsoft\windows defender\platform\",
    r"c:\windows\",
    r"c:\windows\system32\",
    r"c:\windows\syswow64\",
    r"c:\windows\winsxs\",
];

const HASH_ALLOWED_USER_TOKENS: &[&str] = &[
    r"\users\",
    r"\appdata\",
    r"\temp\",
    r"\tmp\",
    r"\downloads\",
];

const HASH_DENIED_SENSITIVE_PREFIXES: &[&str] = &[
    r"\windows\system32\config\",
    r"\windows\syswow64\config\",
    r"\windows\ntds\",
    r"\windows\repair\",
    r"\windows\panther\",
];

const RESERVED_DOS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

pub fn validate_hash_file_target(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("missing_path");
    }
    if raw.len() > MAX_HASH_TARGET_LEN {
        return Err("target_oversized");
    }
    if raw != raw.trim() {
        return Err("non_canonical_target");
    }
    if raw.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return Err("invalid_target_chars");
    }
    if raw.contains('/') {
        return Err("non_canonical_target");
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("unc_or_relative_path_denied");
    }
    if raw.bytes().any(|b| matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*')) {
        return Err("invalid_target_chars");
    }
    if raw[2..].contains(':') {
        return Err("ads_colon_denied");
    }
    if raw.ends_with('\\') {
        return Err("not_a_file");
    }

    let tail = &raw[3..];
    for seg in tail.split('\\') {
        if seg.is_empty() {
            return Err("non_canonical_target");
        }
        if seg == "." || seg == ".." {
            return Err("path_traversal_denied");
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err("non_canonical_target");
        }
        let stem = seg.split('.').next().unwrap_or("").to_ascii_lowercase();
        if RESERVED_DOS_NAMES.contains(&stem.as_str()) {
            return Err("reserved_device_denied");
        }
    }

    let lowered = raw.to_ascii_lowercase();
    let without_drive = &lowered[2..];
    for prefix in HASH_DENIED_SENSITIVE_PREFIXES {
        let dir = prefix.trim_end_matches('\\');
        if without_drive.starts_with(prefix) || without_drive == dir {
            return Err("sensitive_path_denied");
        }
    }

    if REGISTERED_HASH_IMAGE_ROOTS
        .iter()
        .any(|root| lowered.starts_with(root) && lowered.len() > root.len())
    {
        return Ok(());
    }
    if without_drive.starts_with(r"\windows\system32\")
        || without_drive.starts_with(r"\windows\syswow64\")
        || without_drive == r"\windows\system32"
        || without_drive == r"\windows\syswow64"
    {
        return Err("path_denied");
    }
    if HASH_ALLOWED_USER_TOKENS.iter().any(|tok| lowered.contains(tok)) {
        return Ok(());
    }
    Err("path_denied")
}

fn is_strict_canonical_ipv4(raw: &str) -> Option<Ipv4Addr> {
    let mut parts = raw.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let seg = parts.next()?;
        if seg.is_empty() || seg.len() > 3 || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if seg.len() > 1 && seg.starts_with('0') {
            return None;
        }
        *slot = seg.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let addr = Ipv4Addr::from(octets);
    if addr.to_string() != raw {
        return None;
    }
    Some(addr)
}

fn is_reserved_v4(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 0
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] & 0xF0) == 224
        || addr == Ipv4Addr::BROADCAST
}

fn is_reserved_v6(addr: Ipv6Addr) -> bool {
    let s = addr.segments();
    addr.is_unspecified()
        || addr.is_loopback()
        || (s[0] & 0xFFC0) == 0xFE80
        || (s[0] & 0xFF00) == 0xFF00
}

pub fn validate_investigate_ip_target(raw: &str) -> Result<IpAddr, &'static str> {
    if raw.is_empty() {
        return Err("missing_dest_ip");
    }
    if raw.len() > MAX_IP_TARGET_LEN {
        return Err("target_oversized");
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err("malformed_ip");
    }
    if !raw.contains(':') {
        let addr = is_strict_canonical_ipv4(raw).ok_or("malformed_ip")?;
        if is_reserved_v4(addr) {
            return Err("reserved_ip_denied");
        }
        return Ok(IpAddr::V4(addr));
    }
    let addr = raw.parse::<Ipv6Addr>().map_err(|_| "malformed_ip")?;
    if addr.to_ipv4_mapped().is_some() {
        return Err("non_canonical_target");
    }
    if addr.to_string() != raw {
        return Err("non_canonical_target");
    }
    if is_reserved_v6(addr) {
        return Err("reserved_ip_denied");
    }
    Ok(IpAddr::V6(addr))
}

fn parse_strict_pos_u32(raw: &str) -> Option<u32> {
    if raw.is_empty()
        || raw.len() > 10
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let val = raw.parse::<u32>().ok()?;
    if val == 0 {
        None
    } else {
        Some(val)
    }
}

fn parse_strict_pos_u64(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || raw.len() > 20
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let val = raw.parse::<u64>().ok()?;
    if val == 0 {
        None
    } else {
        Some(val)
    }
}

/// Strictly validate canonical `inspect_process_modules` target:
/// `pid=<u32>,create_time_100ns=<u64>` (both positive, canonical decimal, no leading zeros).
pub fn validate_inspect_process_modules_target(raw: &str) -> Result<(u32, u64), &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_MODULES_TARGET_LEN {
        return Err("target_oversized");
    }
    let Some((left, right)) = raw.split_once(',') else {
        return Err("invalid_target");
    };
    if right.contains(',') {
        return Err("invalid_target");
    }
    let Some(pid_raw) = left.strip_prefix("pid=") else {
        return Err("invalid_target");
    };
    let Some(ct_raw) = right.strip_prefix("create_time_100ns=") else {
        return Err("invalid_target");
    };
    let pid = parse_strict_pos_u32(pid_raw).ok_or("invalid_pid")?;
    let create_time_100ns = parse_strict_pos_u64(ct_raw).ok_or("invalid_create_time")?;
    Ok((pid, create_time_100ns))
}

/// Strictly validate canonical `inspect_process_tree_sockets` target:
/// `pid=<u32>,max_depth=<1..=4>` (positive PID, depth strictly in 1..=4).
pub fn validate_inspect_process_tree_sockets_target(raw: &str) -> Result<(u32, u8), &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_TREE_TARGET_LEN {
        return Err("target_oversized");
    }
    let Some((left, right)) = raw.split_once(',') else {
        return Err("invalid_target");
    };
    if right.contains(',') {
        return Err("invalid_target");
    }
    let Some(pid_raw) = left.strip_prefix("pid=") else {
        return Err("invalid_target");
    };
    let Some(depth_raw) = right.strip_prefix("max_depth=") else {
        return Err("invalid_target");
    };
    let pid = parse_strict_pos_u32(pid_raw).ok_or("invalid_pid")?;
    if depth_raw.len() != 1 || !depth_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_max_depth");
    }
    let max_depth = depth_raw.parse::<u8>().map_err(|_| "invalid_max_depth")?;
    if !(MIN_TREE_MAX_DEPTH..=MAX_TREE_MAX_DEPTH).contains(&max_depth) {
        return Err("invalid_max_depth");
    }
    Ok((pid, max_depth))
}

const HUNT_DENIED_WIN_PREFIXES: &[&str] = &[
    r"\windows\system32\config",
    r"\windows\syswow64\config",
    r"\windows\ntds",
    r"\windows\repair",
    r"\windows\panther",
    r"\windows\winsxs",
];

const HUNT_DENIED_WIN_EXACT: &[&str] = &[
    r"\windows",
    r"\windows\system32",
    r"\windows\syswow64",
    r"\program files",
    r"\program files (x86)",
    r"\program files (arm)",
    r"\program files (arm64)",
    r"\users",
    r"\programdata",
];

const HUNT_DENIED_POSIX_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/boot", "/etc", "/usr", "/lib", "/lib32", "/lib64", "/bin", "/sbin",
    "/run",
];

fn validate_hunt_token(val: &str, max_len: usize) -> Result<Option<String>, &'static str> {
    if val == "-" {
        return Ok(None);
    }
    if val.is_empty() || val.len() > max_len {
        return Err("invalid_target");
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid_target");
    }
    Ok(Some(val.to_string()))
}

fn validate_hunt_extra_root(raw: &str) -> Result<String, &'static str> {
    if raw.len() < 2 || raw.len() > MAX_HUNT_ROOT_LEN || raw != raw.trim() {
        return Err("invalid_hunt_root");
    }
    if raw.bytes().any(|b| !(0x20..=0x7E).contains(&b))
        || raw
            .bytes()
            .any(|b| matches!(b, b',' | b';' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
    {
        return Err("invalid_hunt_root");
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 4 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        if raw.contains('/') || raw[2..].contains(':') || raw.ends_with('\\') {
            return Err("invalid_hunt_root");
        }
        for seg in raw[3..].split('\\') {
            if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
                return Err("invalid_hunt_root");
            }
            let stem = seg.split('.').next().unwrap_or("").to_ascii_lowercase();
            if RESERVED_DOS_NAMES.contains(&stem.as_str()) {
                return Err("reserved_device_denied");
            }
        }
        let low = raw.to_ascii_lowercase();
        let no_drive = &low[2..];
        if HUNT_DENIED_WIN_EXACT.contains(&no_drive) {
            return Err("hunt_root_denied");
        }
        for prefix in HUNT_DENIED_WIN_PREFIXES {
            if no_drive == *prefix
                || (no_drive.starts_with(prefix)
                    && no_drive.as_bytes().get(prefix.len()) == Some(&b'\\'))
            {
                return Err("sensitive_path_denied");
            }
        }
        return Ok(raw.to_string());
    }
    if bytes[0] == b'/' {
        if raw.contains('\\') || raw.ends_with('/') {
            return Err("invalid_hunt_root");
        }
        for seg in raw[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err("invalid_hunt_root");
            }
        }
        for prefix in HUNT_DENIED_POSIX_PREFIXES {
            if raw == *prefix
                || (raw.starts_with(prefix) && raw.as_bytes().get(prefix.len()) == Some(&b'/'))
            {
                return Err("sensitive_path_denied");
            }
        }
        return Ok(raw.to_string());
    }
    Err("invalid_hunt_root")
}

/// Strictly validate canonical `hunt_ioc` target:
/// `sha256=<64lowerhex|->,name=<tok|->,persist=<tok|->,parent=<tok|->[,roots=<r1>[;<r2>...]]`
pub fn validate_hunt_ioc_target(raw: &str) -> Result<HuntQuery, &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_HUNT_TARGET_LEN {
        return Err("target_oversized");
    }
    if raw != raw.trim() {
        return Err("non_canonical_target");
    }
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err("invalid_target");
    }
    let sha_raw = parts[0].strip_prefix("sha256=").ok_or("invalid_target")?;
    let name_raw = parts[1].strip_prefix("name=").ok_or("invalid_target")?;
    let persist_raw = parts[2].strip_prefix("persist=").ok_or("invalid_target")?;
    let parent_raw = parts[3].strip_prefix("parent=").ok_or("invalid_target")?;

    let sha256 = if sha_raw == "-" {
        None
    } else if sha_raw.len() == 64
        && sha_raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(sha_raw.to_string())
    } else {
        return Err("invalid_target");
    };
    let name = validate_hunt_token(name_raw, MAX_HUNT_TOKEN_LEN)?;
    let persist = validate_hunt_token(persist_raw, MAX_HUNT_TOKEN_LEN)?;
    let parent = validate_hunt_token(parent_raw, MAX_HUNT_TOKEN_LEN)?;

    let mut extra_roots = Vec::new();
    if parts.len() == 5 {
        let roots_raw = parts[4].strip_prefix("roots=").ok_or("invalid_target")?;
        if roots_raw.is_empty() {
            return Err("invalid_hunt_root");
        }
        let items: Vec<&str> = roots_raw.split(';').collect();
        if items.len() > MAX_HUNT_EXTRA_ROOTS {
            return Err("too_many_hunt_roots");
        }
        for item in items {
            let validated = validate_hunt_extra_root(item)?;
            if extra_roots
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&validated))
            {
                return Err("duplicate_hunt_root");
            }
            extra_roots.push(validated);
        }
    }

    if sha256.is_none() && name.is_none() && persist.is_none() && parent.is_none() {
        return Err("empty_hunt_query");
    }
    Ok(HuntQuery {
        sha256,
        name,
        persist,
        parent,
        extra_roots,
    })
}

fn parse_strict_flag01(raw: &str) -> Result<bool, &'static str> {
    match raw {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err("invalid_flag"),
    }
}

/// Strictly validate canonical `inventory_persistence` target:
/// `scope=<all|tasks|services|autoruns|wmi|defender>,include_microsoft_signed=<0|1>`
pub fn validate_inventory_persistence_target(
    raw: &str,
) -> Result<InventoryPersistenceTarget, &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_PERSISTENCE_TARGET_LEN {
        return Err("target_oversized");
    }
    if raw != raw.trim() {
        return Err("non_canonical_target");
    }
    let Some((left, right)) = raw.split_once(',') else {
        return Err("invalid_target");
    };
    if right.contains(',') {
        return Err("invalid_target");
    }
    let Some(scope_raw) = left.strip_prefix("scope=") else {
        return Err("invalid_target");
    };
    let Some(flag_raw) = right.strip_prefix("include_microsoft_signed=") else {
        return Err("invalid_target");
    };
    let scope = match scope_raw {
        "all" => vindex_ar_win32::PersistenceScopeKind::All,
        "tasks" => vindex_ar_win32::PersistenceScopeKind::Tasks,
        "services" => vindex_ar_win32::PersistenceScopeKind::Services,
        "autoruns" => vindex_ar_win32::PersistenceScopeKind::Autoruns,
        "wmi" => vindex_ar_win32::PersistenceScopeKind::Wmi,
        "defender" => vindex_ar_win32::PersistenceScopeKind::Defender,
        _ => return Err("invalid_persistence_scope"),
    };
    let include_microsoft_signed = parse_strict_flag01(flag_raw)?;
    Ok(InventoryPersistenceTarget {
        scope,
        include_microsoft_signed,
    })
}

/// Strictly validate canonical `inspect_iis_and_httpsys` target:
/// `include_signed_modules=<0|1>,max_sites=<1..32>`
pub fn validate_inspect_iis_target(raw: &str) -> Result<InspectIisTarget, &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_IIS_TARGET_LEN {
        return Err("target_oversized");
    }
    if raw != raw.trim() {
        return Err("non_canonical_target");
    }
    let Some((left, right)) = raw.split_once(',') else {
        return Err("invalid_target");
    };
    if right.contains(',') {
        return Err("invalid_target");
    }
    let Some(flag_raw) = left.strip_prefix("include_signed_modules=") else {
        return Err("invalid_target");
    };
    let Some(sites_raw) = right.strip_prefix("max_sites=") else {
        return Err("invalid_target");
    };
    let include_signed_modules = parse_strict_flag01(flag_raw)?;
    if sites_raw.is_empty()
        || sites_raw.len() > 2
        || sites_raw.starts_with('0')
        || !sites_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid_max_sites");
    }
    let max_sites = sites_raw.parse::<u8>().map_err(|_| "invalid_max_sites")?;
    if !(MIN_IIS_MAX_SITES..=MAX_IIS_MAX_SITES).contains(&max_sites) {
        return Err("invalid_max_sites");
    }
    Ok(InspectIisTarget {
        include_signed_modules,
        max_sites,
    })
}

fn parse_opt_lower_sha256(raw: &str) -> Result<Option<String>, &'static str> {
    if raw == "-" {
        return Ok(None);
    }
    if raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(Some(raw.to_string()))
    } else {
        Err("invalid_target")
    }
}

/// Strictly validate canonical `collect_posture` target:
/// `kinds=<sorted '+'-joined subset of autoruns|listening_ports|services>,s=<64hex|->,p=<64hex|->,a=<64hex|->`
pub fn validate_collect_posture_target(raw: &str) -> Result<CollectPostureTarget, &'static str> {
    if raw.is_empty() {
        return Err("missing_target");
    }
    if raw.len() > MAX_COLLECT_POSTURE_TARGET_LEN {
        return Err("target_oversized");
    }
    if raw != raw.trim() {
        return Err("non_canonical_target");
    }
    let parts: Vec<&str> = raw.split(',').collect();
    if parts.len() != 4 {
        return Err("invalid_target");
    }
    let kinds_raw = parts[0].strip_prefix("kinds=").ok_or("invalid_target")?;
    let s_raw = parts[1].strip_prefix("s=").ok_or("invalid_target")?;
    let p_raw = parts[2].strip_prefix("p=").ok_or("invalid_target")?;
    let a_raw = parts[3].strip_prefix("a=").ok_or("invalid_target")?;

    if kinds_raw.is_empty() {
        return Err("invalid_posture_kinds");
    }
    let kind_tokens: Vec<&str> = kinds_raw.split('+').collect();
    if kind_tokens.is_empty() || kind_tokens.len() > 3 {
        return Err("invalid_posture_kinds");
    }
    let mut prev: Option<&str> = None;
    let mut include_autoruns = false;
    let mut include_listening_ports = false;
    let mut include_services = false;
    for tok in kind_tokens {
        if let Some(p) = prev {
            if tok <= p {
                return Err("non_canonical_target");
            }
        }
        prev = Some(tok);
        match tok {
            "autoruns" => include_autoruns = true,
            "listening_ports" => include_listening_ports = true,
            "services" => include_services = true,
            _ => return Err("invalid_posture_kinds"),
        }
    }

    let known_services_sha256 = parse_opt_lower_sha256(s_raw)?;
    let known_ports_sha256 = parse_opt_lower_sha256(p_raw)?;
    let known_autoruns_sha256 = parse_opt_lower_sha256(a_raw)?;

    if (!include_services && known_services_sha256.is_some())
        || (!include_listening_ports && known_ports_sha256.is_some())
        || (!include_autoruns && known_autoruns_sha256.is_some())
    {
        return Err("non_canonical_target");
    }

    Ok(CollectPostureTarget {
        include_services,
        include_listening_ports,
        include_autoruns,
        known_services_sha256,
        known_ports_sha256,
        known_autoruns_sha256,
    })
}
