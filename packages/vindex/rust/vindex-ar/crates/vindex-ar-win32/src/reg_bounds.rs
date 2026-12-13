//! Cross-platform bounded registry enumeration & query state machine (AR2-3).
//!
//! Pure safe Rust (zero `unsafe`). Used by both `win_hunt.rs` and `win_posture.rs`
//! via `win_reg.rs` so every subkey cap, value cap, `ERROR_MORE_DATA` growth / size cap,
//! and ACL denial records explicit `truncated = true` + bounded `skipped_scopes` markers
//! instead of silently dropping coverage.

pub const INITIAL_REG_VALUE_BYTES: usize = 2_048;
pub const MAX_REG_VALUE_BYTES: usize = 65_536;
pub const MAX_REG_SKIPPED_SCOPES: usize = 32;

pub const WIN_ERROR_FILE_NOT_FOUND: u32 = 2;
pub const WIN_ERROR_ACCESS_DENIED: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegStep<T> {
    Item(T),
    NoMoreItems,
    MoreData { needed_bytes: usize },
    AccessDenied,
    Error(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegQueryStep<T> {
    Found(T),
    NotFound,
    WrongType,
    MoreData { needed_bytes: usize },
    AccessDenied,
    Error(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegEnumResult<T> {
    pub items: Vec<T>,
    pub truncated: bool,
    pub skipped_scopes: Vec<String>,
}

pub fn push_reg_skip(skipped_scopes: &mut Vec<String>, reason: &str, scope: &str) {
    if skipped_scopes.len() >= MAX_REG_SKIPPED_SCOPES {
        return;
    }
    let entry = format!("{reason}:{scope}");
    if !skipped_scopes.contains(&entry) {
        skipped_scopes.push(entry);
    }
}

pub fn merge_reg_skips(dst: &mut Vec<String>, src: Vec<String>) {
    for s in src {
        if dst.len() >= MAX_REG_SKIPPED_SCOPES {
            break;
        }
        if !dst.contains(&s) {
            dst.push(s);
        }
    }
}

/// Record a registry key open failure unless the key genuinely does not exist (`ERROR_FILE_NOT_FOUND`).
pub fn record_reg_open_error(
    rc: u32,
    key_label: &str,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) {
    if rc == WIN_ERROR_FILE_NOT_FOUND {
        return;
    }
    *truncated = true;
    push_reg_skip(skipped_scopes, "registry_unreadable", key_label);
}

/// Bounded subkey enumerator that never silently discards truncation or enumeration errors.
pub fn bounded_enum_subkeys<F>(
    key_label: &str,
    max_keys: usize,
    mut fetch: F,
) -> RegEnumResult<String>
where
    F: FnMut(u32) -> RegStep<String>,
{
    let mut res = RegEnumResult {
        items: Vec::new(),
        truncated: false,
        skipped_scopes: Vec::new(),
    };
    let mut idx = 0u32;
    let hard_limit = max_keys.saturating_add(64);
    loop {
        match fetch(idx) {
            RegStep::NoMoreItems => break,
            RegStep::Item(name) => {
                if res.items.len() >= max_keys {
                    res.truncated = true;
                    push_reg_skip(&mut res.skipped_scopes, "registry_subkey_cap", key_label);
                    break;
                }
                res.items.push(name);
            }
            RegStep::MoreData { .. } => {
                res.truncated = true;
                push_reg_skip(&mut res.skipped_scopes, "registry_subkey_cap", key_label);
            }
            RegStep::AccessDenied | RegStep::Error(_) => {
                res.truncated = true;
                push_reg_skip(&mut res.skipped_scopes, "registry_unreadable", key_label);
                break;
            }
        }
        idx = idx.saturating_add(1);
        if (idx as usize) >= hard_limit {
            res.truncated = true;
            push_reg_skip(&mut res.skipped_scopes, "registry_subkey_cap", key_label);
            break;
        }
    }
    res
}

/// Bounded value enumerator that grows on `MoreData` up to `max_buf`, records
/// `registry_value_size_cap` and CONTINUES past a single oversized value without losing
/// subsequent values, and records `registry_value_cap` / `registry_unreadable` on caps/errors.
pub fn bounded_enum_values<T, F>(
    key_label: &str,
    max_values: usize,
    initial_buf: usize,
    max_buf: usize,
    mut fetch: F,
) -> RegEnumResult<(String, T)>
where
    F: FnMut(u32, usize) -> RegStep<(String, Option<T>)>,
{
    let mut res = RegEnumResult {
        items: Vec::new(),
        truncated: false,
        skipped_scopes: Vec::new(),
    };
    let mut idx = 0u32;
    let init = initial_buf.max(64).min(max_buf);
    let max_raw_indices = max_values.saturating_mul(8).max(1_024);

    loop {
        if (idx as usize) >= max_raw_indices {
            res.truncated = true;
            push_reg_skip(&mut res.skipped_scopes, "registry_value_cap", key_label);
            break;
        }
        let mut buf_bytes = init;
        let mut stop_key = false;
        for _attempt in 0..8 {
            match fetch(idx, buf_bytes) {
                RegStep::NoMoreItems => {
                    stop_key = true;
                    break;
                }
                RegStep::MoreData { needed_bytes } => {
                    if buf_bytes >= max_buf || needed_bytes > max_buf {
                        res.truncated = true;
                        push_reg_skip(
                            &mut res.skipped_scopes,
                            "registry_value_size_cap",
                            &format!(r"{key_label}#idx={idx}"),
                        );
                        break;
                    }
                    let grown = needed_bytes
                        .max(buf_bytes.saturating_mul(2))
                        .min(max_buf);
                    if grown <= buf_bytes {
                        res.truncated = true;
                        push_reg_skip(
                            &mut res.skipped_scopes,
                            "registry_value_size_cap",
                            &format!(r"{key_label}#idx={idx}"),
                        );
                        break;
                    }
                    buf_bytes = grown;
                }
                RegStep::AccessDenied | RegStep::Error(_) => {
                    res.truncated = true;
                    push_reg_skip(&mut res.skipped_scopes, "registry_unreadable", key_label);
                    stop_key = true;
                    break;
                }
                RegStep::Item((name, maybe_val)) => {
                    if let Some(val) = maybe_val {
                        if res.items.len() >= max_values {
                            res.truncated = true;
                            push_reg_skip(
                                &mut res.skipped_scopes,
                                "registry_value_cap",
                                key_label,
                            );
                            stop_key = true;
                            break;
                        }
                        res.items.push((name, val));
                    }
                    break;
                }
            }
        }
        if stop_key {
            break;
        }
        idx = idx.saturating_add(1);
    }
    res
}

/// Bounded single-value query that grows on `MoreData` up to `max_buf` and records
/// explicit skips on oversized values or read errors.
pub fn bounded_query_value<T, F>(
    key_label: &str,
    value_name: &str,
    initial_buf: usize,
    max_buf: usize,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
    mut fetch: F,
) -> Option<T>
where
    F: FnMut(usize) -> RegQueryStep<T>,
{
    let mut buf_bytes = initial_buf.max(64).min(max_buf);
    let scope = if value_name.is_empty() {
        key_label.to_string()
    } else {
        format!(r"{key_label}\{value_name}")
    };
    for _attempt in 0..8 {
        match fetch(buf_bytes) {
            RegQueryStep::Found(val) => return Some(val),
            RegQueryStep::NotFound | RegQueryStep::WrongType => return None,
            RegQueryStep::MoreData { needed_bytes } => {
                if buf_bytes >= max_buf || needed_bytes > max_buf {
                    *truncated = true;
                    push_reg_skip(skipped_scopes, "registry_value_size_cap", &scope);
                    return None;
                }
                let grown = needed_bytes
                    .max(buf_bytes.saturating_mul(2))
                    .min(max_buf);
                if grown <= buf_bytes {
                    *truncated = true;
                    push_reg_skip(skipped_scopes, "registry_value_size_cap", &scope);
                    return None;
                }
                buf_bytes = grown;
            }
            RegQueryStep::AccessDenied | RegQueryStep::Error(_) => {
                *truncated = true;
                push_reg_skip(skipped_scopes, "registry_unreadable", &scope);
                return None;
            }
        }
    }
    *truncated = true;
    push_reg_skip(skipped_scopes, "registry_value_size_cap", &scope);
    None
}

#[cfg(test)]
mod reg_bounds_tests {
    use super::*;

    #[test]
    fn ar2_3_subkey_cap_value_cap_more_data_growth_oversize_continue_and_acl_denied() {
        // 1) 300 IFEO subkeys against cap=256 -> truncated + registry_subkey_cap.
        let sub_res = bounded_enum_subkeys(r"HKLM\IFEO", 256, |idx| {
            if idx < 300 {
                RegStep::Item(format!("app_{idx:03}.exe"))
            } else {
                RegStep::NoMoreItems
            }
        });
        assert_eq!(sub_res.items.len(), 256);
        assert!(sub_res.truncated);
        assert!(sub_res
            .skipped_scopes
            .iter()
            .any(|s| s == r"registry_subkey_cap:HKLM\IFEO"));

        // 2) 300 Run values against cap=256 -> truncated + registry_value_cap.
        let val_cap = bounded_enum_values(r"HKLM\Run", 256, 2048, MAX_REG_VALUE_BYTES, |idx, _| {
            if idx < 300 {
                RegStep::Item((format!("v{idx:03}"), Some(format!("cmd_{idx}.exe"))))
            } else {
                RegStep::NoMoreItems
            }
        });
        assert_eq!(val_cap.items.len(), 256);
        assert!(val_cap.truncated);
        assert!(val_cap
            .skipped_scopes
            .iter()
            .any(|s| s == r"registry_value_cap:HKLM\Run"));

        // 3) 4 KiB value (> old 2 KiB buffer) grows dynamically and succeeds with truncated=false!
        let big_4k = "A".repeat(4_096);
        let grown = bounded_enum_values(r"HKLM\Run", 64, 2048, MAX_REG_VALUE_BYTES, |idx, buf| {
            match idx {
                0 => {
                    if buf < 8_192 {
                        RegStep::MoreData { needed_bytes: 8_192 }
                    } else {
                        RegStep::Item(("BigRun".into(), Some(big_4k.clone())))
                    }
                }
                _ => RegStep::NoMoreItems,
            }
        });
        assert!(!grown.truncated);
        assert_eq!(grown.items.len(), 1);
        assert_eq!(grown.items[0].1.len(), 4_096);

        // 4) 128 KiB value (> 64 KiB cap) at idx=0 records registry_value_size_cap AND
        //    STILL enumerates idx=1 instead of aborting the key!
        let oversize = bounded_enum_values(
            r"HKLM\UrlAclInfo",
            64,
            2048,
            MAX_REG_VALUE_BYTES,
            |idx, _buf| match idx {
                0 => RegStep::MoreData { needed_bytes: 131_072 },
                1 => RegStep::Item((
                    "http://+:8080/evil/".into(),
                    Some("D:(A;;GX;;;WD)".to_string()),
                )),
                _ => RegStep::NoMoreItems,
            },
        );
        assert!(oversize.truncated);
        assert!(oversize
            .skipped_scopes
            .iter()
            .any(|s| s.starts_with(r"registry_value_size_cap:HKLM\UrlAclInfo")));
        assert_eq!(oversize.items.len(), 1);
        assert_eq!(oversize.items[0].0, "http://+:8080/evil/");

        // 5) Single-value query grows for 4 KiB, records skip for 128 KiB, and records ACL deny.
        let mut trunc = false;
        let mut skips = Vec::new();
        let ok4k = bounded_query_value(
            r"HKLM\Svc\X",
            "ImagePath",
            2048,
            MAX_REG_VALUE_BYTES,
            &mut trunc,
            &mut skips,
            |buf| {
                if buf < 8192 {
                    RegQueryStep::MoreData { needed_bytes: 8192 }
                } else {
                    RegQueryStep::Found(big_4k.clone())
                }
            },
        );
        assert_eq!(ok4k.as_deref(), Some(big_4k.as_str()));
        assert!(!trunc && skips.is_empty());

        let too_big: Option<String> = bounded_query_value(
            r"HKLM\Svc\Y",
            "ImagePath",
            2048,
            MAX_REG_VALUE_BYTES,
            &mut trunc,
            &mut skips,
            |_| RegQueryStep::MoreData { needed_bytes: 131_072 },
        );
        assert!(too_big.is_none() && trunc);
        assert!(skips
            .iter()
            .any(|s| s == r"registry_value_size_cap:HKLM\Svc\Y\ImagePath"));

        // 6) Open ACL-denied records registry_unreadable; FileNotFound does not.
        let mut t2 = false;
        let mut s2 = Vec::new();
        record_reg_open_error(WIN_ERROR_FILE_NOT_FOUND, r"HKLM\Absent", &mut t2, &mut s2);
        assert!(!t2 && s2.is_empty());
        record_reg_open_error(WIN_ERROR_ACCESS_DENIED, r"HKLM\Secret", &mut t2, &mut s2);
        assert!(t2 && s2 == vec![r"registry_unreadable:HKLM\Secret".to_string()]);

        // 7) Enumeration AccessDenied/Error & query NotFound/WrongType/AccessDenied.
        let denied_sub = bounded_enum_subkeys(r"HKLM\Denied", 16, |_| RegStep::AccessDenied);
        assert!(denied_sub.truncated && denied_sub.skipped_scopes == vec![r"registry_unreadable:HKLM\Denied"]);
        let mut t3 = false;
        let mut s3 = Vec::new();
        let miss: Option<String> = bounded_query_value(r"HKLM\K", "Missing", 64, 128, &mut t3, &mut s3, |_| RegQueryStep::NotFound);
        let wrong: Option<String> = bounded_query_value(r"HKLM\K", "Dword", 64, 128, &mut t3, &mut s3, |_| RegQueryStep::WrongType);
        assert!(miss.is_none() && wrong.is_none() && !t3 && s3.is_empty());
        let denied_q: Option<String> = bounded_query_value(r"HKLM\K", "Acl", 64, 128, &mut t3, &mut s3, |_| RegQueryStep::AccessDenied);
        assert!(denied_q.is_none() && t3 && s3 == vec![r"registry_unreadable:HKLM\K\Acl"]);
    }
}
