//! Shared Win32 Registry API adapter backing `win_hunt.rs` and `win_posture.rs` (AR2-3).
//!
//! Routes every subkey enumeration, value enumeration, and single-value query through
//! `reg_bounds` so caps, `ERROR_MORE_DATA`, and `ERROR_ACCESS_DENIED` are never dropped.

use crate::reg_bounds::{
    bounded_enum_subkeys, bounded_enum_values, bounded_query_value, merge_reg_skips, push_reg_skip,
    record_reg_open_error, RegQueryStep, RegStep, INITIAL_REG_VALUE_BYTES, MAX_REG_VALUE_BYTES,
};
use crate::util::to_wide;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ,
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
};

pub(crate) struct OwnedRegKey(pub(crate) HKEY);

impl Drop for OwnedRegKey {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

#[allow(unsafe_code)]
pub(crate) fn open_reg_key_rc(root: HKEY, subkey: &str) -> Result<OwnedRegKey, u32> {
    let w = to_wide(subkey);
    let mut h: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ, &mut h) };
    if rc == ERROR_SUCCESS && !h.is_null() {
        Ok(OwnedRegKey(h))
    } else {
        Err(rc)
    }
}

pub(crate) fn open_reg_key_tracked(
    root: HKEY,
    subkey: &str,
    key_label: &str,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Option<OwnedRegKey> {
    match open_reg_key_rc(root, subkey) {
        Ok(k) => Some(k),
        Err(rc) => {
            record_reg_open_error(rc, key_label, truncated, skipped_scopes);
            None
        }
    }
}

pub(crate) fn decode_reg_wide_string(val_type: u32, raw: &[u8]) -> Option<String> {
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ && val_type != REG_MULTI_SZ {
        return None;
    }
    let u16s: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    if val_type == REG_MULTI_SZ {
        let parts: Vec<String> = u16s
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        return Some(parts.join("; "));
    }
    let nul = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    Some(String::from_utf16_lossy(&u16s[..nul]))
}

#[allow(unsafe_code)]
pub(crate) fn query_reg_string_tracked(
    h: HKEY,
    key_label: &str,
    value_name: &str,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Option<String> {
    let vn = to_wide(value_name);
    bounded_query_value(
        key_label,
        value_name,
        INITIAL_REG_VALUE_BYTES,
        MAX_REG_VALUE_BYTES,
        truncated,
        skipped_scopes,
        |buf_bytes| {
            let mut val_type: u32 = 0;
            let mut data_buf = vec![0u8; buf_bytes];
            let mut data_len = data_buf.len() as u32;
            let rc = unsafe {
                RegQueryValueExW(
                    h,
                    vn.as_ptr(),
                    null(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            match rc {
                ERROR_SUCCESS => match decode_reg_wide_string(
                    val_type,
                    &data_buf[..(data_len as usize).min(data_buf.len())],
                ) {
                    Some(s) => RegQueryStep::Found(s),
                    None => RegQueryStep::WrongType,
                },
                ERROR_FILE_NOT_FOUND => RegQueryStep::NotFound,
                ERROR_MORE_DATA => RegQueryStep::MoreData {
                    needed_bytes: (data_len as usize).max(buf_bytes.saturating_mul(2)),
                },
                ERROR_ACCESS_DENIED => RegQueryStep::AccessDenied,
                other => RegQueryStep::Error(other),
            }
        },
    )
}

#[allow(unsafe_code)]
pub(crate) fn query_reg_dword_tracked(
    h: HKEY,
    key_label: &str,
    name: &str,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Option<u32> {
    let w = to_wide(name);
    let mut vtype: u32 = 0;
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            h,
            w.as_ptr(),
            null(),
            &mut vtype,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    if rc == ERROR_SUCCESS && vtype == REG_DWORD && len == 4 {
        Some(val)
    } else if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_SUCCESS {
        None
    } else {
        *truncated = true;
        push_reg_skip(skipped_scopes, "registry_unreadable", &format!(r"{key_label}\{name}"));
        None
    }
}

#[allow(unsafe_code)]
pub(crate) fn enum_subkeys_tracked(
    h: HKEY,
    key_label: &str,
    max_keys: usize,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Vec<String> {
    let res = bounded_enum_subkeys(key_label, max_keys, |idx| {
        let mut name_buf = vec![0u16; 512];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match rc {
            ERROR_SUCCESS => RegStep::Item(String::from_utf16_lossy(
                &name_buf[..(name_len as usize).min(name_buf.len())],
            )),
            ERROR_NO_MORE_ITEMS => RegStep::NoMoreItems,
            ERROR_MORE_DATA => RegStep::MoreData {
                needed_bytes: (name_len as usize).saturating_mul(2),
            },
            ERROR_ACCESS_DENIED => RegStep::AccessDenied,
            other => RegStep::Error(other),
        }
    });
    if res.truncated {
        *truncated = true;
    }
    merge_reg_skips(skipped_scopes, res.skipped_scopes);
    res.items
}

#[allow(unsafe_code)]
pub(crate) fn enum_string_values_tracked(
    h: HKEY,
    key_label: &str,
    max_values: usize,
    include_non_string_names: bool,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Vec<(String, String)> {
    let res = bounded_enum_values(
        key_label,
        max_values,
        INITIAL_REG_VALUE_BYTES,
        MAX_REG_VALUE_BYTES,
        |idx, buf_bytes| {
            let mut nbuf = vec![0u16; 512];
            let mut nlen = nbuf.len() as u32;
            let mut vtype: u32 = 0;
            let mut dbuf = vec![0u8; buf_bytes];
            let mut dlen = dbuf.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    h,
                    idx,
                    nbuf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    &mut vtype,
                    dbuf.as_mut_ptr(),
                    &mut dlen,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(
                        &nbuf[..(nlen as usize).min(nbuf.len())],
                    );
                    let decoded = decode_reg_wide_string(
                        vtype,
                        &dbuf[..(dlen as usize).min(dbuf.len())],
                    );
                    let val = match decoded {
                        Some(v) => {
                            if name.is_empty() && v.is_empty() {
                                None
                            } else {
                                Some(v)
                            }
                        }
                        None if include_non_string_names && !name.is_empty() => Some(String::new()),
                        None => None,
                    };
                    RegStep::Item((name, val))
                }
                ERROR_NO_MORE_ITEMS => RegStep::NoMoreItems,
                ERROR_MORE_DATA => RegStep::MoreData {
                    needed_bytes: (dlen as usize).max(buf_bytes.saturating_mul(2)),
                },
                ERROR_ACCESS_DENIED => RegStep::AccessDenied,
                other => RegStep::Error(other),
            }
        },
    );
    if res.truncated {
        *truncated = true;
    }
    merge_reg_skips(skipped_scopes, res.skipped_scopes);
    res.items
}

#[allow(unsafe_code)]
pub(crate) fn enum_binary_values_tracked(
    h: HKEY,
    key_label: &str,
    max_values: usize,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
) -> Vec<(String, Vec<u8>)> {
    let res = bounded_enum_values(
        key_label,
        max_values,
        4_096,
        MAX_REG_VALUE_BYTES,
        |idx, buf_bytes| {
            let mut nbuf = vec![0u16; 512];
            let mut nlen = nbuf.len() as u32;
            let mut vtype: u32 = 0;
            let mut dbuf = vec![0u8; buf_bytes];
            let mut dlen = dbuf.len() as u32;
            let rc = unsafe {
                RegEnumValueW(
                    h,
                    idx,
                    nbuf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    &mut vtype,
                    dbuf.as_mut_ptr(),
                    &mut dlen,
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let name = String::from_utf16_lossy(
                        &nbuf[..(nlen as usize).min(nbuf.len())],
                    );
                    if name.is_empty() {
                        RegStep::Item((name, None))
                    } else if vtype == REG_BINARY {
                        let used = (dlen as usize).min(dbuf.len());
                        RegStep::Item((name, Some(dbuf[..used].to_vec())))
                    } else {
                        RegStep::Item((name, Some(Vec::new())))
                    }
                }
                ERROR_NO_MORE_ITEMS => RegStep::NoMoreItems,
                ERROR_MORE_DATA => RegStep::MoreData {
                    needed_bytes: (dlen as usize).max(buf_bytes.saturating_mul(2)),
                },
                ERROR_ACCESS_DENIED => RegStep::AccessDenied,
                other => RegStep::Error(other),
            }
        },
    );
    if res.truncated {
        *truncated = true;
    }
    merge_reg_skips(skipped_scopes, res.skipped_scopes);
    res.items
}
