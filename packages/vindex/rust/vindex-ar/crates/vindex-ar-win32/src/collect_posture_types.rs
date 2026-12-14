//! Cross-platform data structures and pure path helpers for `collect_posture` (RUST-INV0).
//! Pure safe Rust (zero `unsafe`).

/// NTFS handle-derived cache identity for `pe_sig_cache.v1`.
///
/// Uses kernel-maintained `ChangeTime` (from `FileBasicInfo`) alongside MFT volume serial,
/// file index, and byte length so user-mode `SetFileTime` timestomping cannot forge a hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileCacheKey {
    pub volume_serial: u32,
    pub file_index_hi: u32,
    pub file_index_lo: u32,
    pub file_size: u64,
    pub change_time_100ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PostureServiceRaw {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub start_type: String,
    pub service_type: String,
    pub image_path: String,
    pub service_dll: String,
    pub user_account: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PosturePortRaw {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub executable_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PostureAutorunRaw {
    pub category: String,
    pub location: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CollectPostureSnapshot {
    pub services: Vec<PostureServiceRaw>,
    pub listening_ports: Vec<PosturePortRaw>,
    pub autoruns: Vec<PostureAutorunRaw>,
    pub truncated: bool,
    pub skipped_scopes: Vec<String>,
}

/// Convert an NT device image path (e.g. `\Device\HarddiskVolume3\Windows\System32\lsass.exe`)
/// to a local DOS drive path (`C:\Windows\System32\lsass.exe`) using a longest-prefix-first
/// `(nt_device_prefix, drive_colon)` map built from `QueryDosDeviceW`.
pub fn nt_device_path_to_dos(nt_path: &str, device_map: &[(String, String)]) -> Option<String> {
    let trimmed = nt_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean = trimmed
        .strip_prefix(r"\??\")
        .or_else(|| trimmed.strip_prefix(r"\\?\"))
        .unwrap_or(trimmed);
    let b = clean.as_bytes();
    if b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return Some(clean.to_string());
    }
    let low = clean.to_ascii_lowercase();
    for (dev_prefix, drive) in device_map {
        let pfx = dev_prefix.trim_end_matches('\\');
        if pfx.is_empty() {
            continue;
        }
        let pfx_low = pfx.to_ascii_lowercase();
        if low.starts_with(&pfx_low) {
            let rest = &clean[pfx.len()..];
            if rest.is_empty() {
                return Some(format!(r"{drive}\"));
            }
            if rest.starts_with('\\') {
                return Some(format!("{drive}{rest}"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::nt_device_path_to_dos;

    #[test]
    fn converts_nt_device_paths_without_partial_volume_prefix_collision() {
        // Longest prefix first: HarddiskVolume10 must not be matched by HarddiskVolume1.
        let map = vec![
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume1".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume1\Windows\System32\lsass.exe", &map)
                .as_deref(),
            Some(r"C:\Windows\System32\lsass.exe")
        );
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume10\Tools\app.exe", &map).as_deref(),
            Some(r"D:\Tools\app.exe")
        );
        // Reject partial prefix even if map had only HarddiskVolume1
        let short_map = vec![(r"\Device\HarddiskVolume1".to_string(), "C:".to_string())];
        assert_eq!(
            nt_device_path_to_dos(r"\Device\HarddiskVolume10\Tools\app.exe", &short_map),
            None
        );
        assert_eq!(
            nt_device_path_to_dos(r"\??\C:\Windows\System32\svchost.exe", &map).as_deref(),
            Some(r"C:\Windows\System32\svchost.exe")
        );
    }
}
