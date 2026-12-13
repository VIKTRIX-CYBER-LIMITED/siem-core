#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeInfo {
    pub status: &'static str,
    pub signer_subject: String,
    pub issuer: String,
    pub catalog: bool,
}

impl Default for AuthenticodeInfo {
    fn default() -> Self {
        Self {
            status: "UnknownError",
            signer_subject: String::new(),
            issuer: String::new(),
            catalog: false,
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::AuthenticodeInfo;
    use crate::file_walk::open_verified_disk_file;
    use crate::util::{seek_handle_to_start, to_wide};
    use std::fs::File;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_RDN_TYPE,
        CERT_NAME_STR_REVERSE_FLAG, CERT_X500_NAME_STR,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010u32 as i32;

    #[allow(unsafe_code)]
    fn cert_rdn(cert_ctx: *const CERT_CONTEXT, flags: u32) -> String {
        if cert_ctx.is_null() {
            return String::new();
        }
        // X.500 RDN order matching PowerShell Get-AuthenticodeSignature / .NET X509Certificate2
        // (`CN=..., O=Microsoft Corporation, L=Redmond, S=Washington, C=US`).
        let str_type: u32 = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
        let type_para = (&raw const str_type).cast();
        unsafe {
            let needed =
                CertGetNameStringW(cert_ctx, CERT_NAME_RDN_TYPE, flags, type_para, null_mut(), 0);
            if needed <= 1 || needed > 1024 {
                return String::new();
            }
            let mut buf = vec![0u16; needed as usize];
            let written = CertGetNameStringW(
                cert_ctx,
                CERT_NAME_RDN_TYPE,
                flags,
                type_para,
                buf.as_mut_ptr(),
                needed,
            );
            if written <= 1 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..(written as usize - 1)])
        }
    }

    #[allow(unsafe_code)]
    fn extract_signer_names(state_data: HANDLE) -> (String, String) {
        if state_data.is_null() {
            return (String::new(), String::new());
        }
        unsafe {
            let prov = WTHelperProvDataFromStateData(state_data);
            if prov.is_null() {
                return (String::new(), String::new());
            }
            let signer = WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0);
            if signer.is_null() {
                return (String::new(), String::new());
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() || (*cert).pCert.is_null() {
                return (String::new(), String::new());
            }
            (
                cert_rdn((*cert).pCert, 0),
                cert_rdn((*cert).pCert, CERT_NAME_ISSUER_FLAG),
            )
        }
    }

    fn map_wvt_status(status: i32) -> &'static str {
        match status {
            0 => "Valid",
            TRUST_E_NOSIGNATURE => "NotSigned",
            TRUST_E_BAD_DIGEST => "HashMismatch",
            _ => "UnknownError",
        }
    }

    struct OwnedCatAdmin(isize);

    impl Drop for OwnedCatAdmin {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    let _ = CryptCATAdminReleaseContext(self.0, 0);
                }
            }
        }
    }

    thread_local! {
        static CAT_ADMIN_SHA256: std::cell::RefCell<Option<OwnedCatAdmin>> =
            const { std::cell::RefCell::new(None) };
    }

    #[allow(unsafe_code)]
    fn with_cat_admin<T>(f: impl FnOnce(isize) -> Option<T>) -> Option<T> {
        CAT_ADMIN_SHA256.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                let sha256_wide = to_wide("SHA256");
                let mut cat_admin_raw: isize = 0;
                let ok = unsafe {
                    CryptCATAdminAcquireContext2(
                        &mut cat_admin_raw,
                        null(),
                        sha256_wide.as_ptr(),
                        null(),
                        0,
                    )
                };
                if ok == 0 || cat_admin_raw == 0 {
                    return None;
                }
                *slot = Some(OwnedCatAdmin(cat_admin_raw));
            }
            let h = slot.as_ref()?.0;
            f(h)
        })
    }

    #[allow(unsafe_code)]
    fn verify_catalog(path_wide: &[u16], file_handle: HANDLE) -> Option<AuthenticodeInfo> {
        const MAX_CATALOG_CANDIDATES: usize = 16;
        if !seek_handle_to_start(file_handle) {
            return None;
        }
        with_cat_admin(|cat_admin_h| unsafe {
            let mut hash_len: u32 = 0;
            let _ = CryptCATAdminCalcHashFromFileHandle2(
                cat_admin_h,
                file_handle,
                &mut hash_len,
                null_mut(),
                0,
            );
            if hash_len == 0 || hash_len > 128 || !seek_handle_to_start(file_handle) {
                return None;
            }
            let mut hash_buf = vec![0u8; hash_len as usize];
            if CryptCATAdminCalcHashFromFileHandle2(
                cat_admin_h,
                file_handle,
                &mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            ) == 0
            {
                return None;
            }

            let tag_hex: String = hash_buf.iter().map(|b| format!("{b:02X}")).collect();
            let tag_wide = to_wide(&tag_hex);

            let mut prev_cat: isize = 0;
            let mut fallback: Option<AuthenticodeInfo> = None;
            for _ in 0..MAX_CATALOG_CANDIDATES {
                let cat_info_hdl = CryptCATAdminEnumCatalogFromHash(
                    cat_admin_h,
                    hash_buf.as_ptr(),
                    hash_len,
                    0,
                    &mut prev_cat,
                );
                if cat_info_hdl == 0 {
                    // CryptCATAdminEnumCatalogFromHash already freed the previous context.
                    prev_cat = 0;
                    break;
                }
                prev_cat = cat_info_hdl;

                let mut cat_info: CATALOG_INFO = zeroed();
                cat_info.cbStruct = size_of::<CATALOG_INFO>() as u32;
                if CryptCATCatalogInfoFromContext(cat_info_hdl, &mut cat_info, 0) == 0 {
                    continue;
                }
                if !seek_handle_to_start(file_handle) {
                    continue;
                }

                let mut wci: WINTRUST_CATALOG_INFO = zeroed();
                wci.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wci.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wci.pcwszMemberTag = tag_wide.as_ptr();
                wci.pcwszMemberFilePath = path_wide.as_ptr();
                wci.hMemberFile = file_handle;
                wci.pbCalculatedFileHash = hash_buf.as_mut_ptr();
                wci.cbCalculatedFileHash = hash_len;
                wci.hCatAdmin = cat_admin_h;

                let mut wtd: WINTRUST_DATA = zeroed();
                wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtd.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wci };
                wtd.dwStateAction = WTD_STATEACTION_VERIFY;
                wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

                let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let status =
                    WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
                let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());

                let result = AuthenticodeInfo {
                    status: map_wvt_status(status),
                    signer_subject,
                    issuer,
                    catalog: true,
                };
                if status == 0 {
                    let _ = CryptCATAdminReleaseCatalogContext(cat_admin_h, prev_cat, 0);
                    return Some(result);
                }
                if fallback.is_none() {
                    fallback = Some(result);
                }
            }
            if prev_cat != 0 {
                let _ = CryptCATAdminReleaseCatalogContext(cat_admin_h, prev_cat, 0);
            }
            fallback
        })
    }

    /// Verify embedded or catalog Authenticode strictly against a verified
    /// local disk file handle (never lets `WinVerifyTrust` or `File::open`
    /// resolve an unverified path string or traverse a junction to SMB).
    #[allow(unsafe_code)]
    pub fn verify_authenticode(path: &str, open_handle: Option<&File>) -> AuthenticodeInfo {
        let owned_handle: Option<File>;
        let handle_ref: &File = if let Some(f) = open_handle {
            f
        } else {
            let Ok((f, final_path)) = open_verified_disk_file(path) else {
                return AuthenticodeInfo::default();
            };
            if !final_path.eq_ignore_ascii_case(path) {
                return AuthenticodeInfo::default();
            }
            owned_handle = Some(f);
            match owned_handle.as_ref() {
                Some(f_ref) => f_ref,
                None => return AuthenticodeInfo::default(),
            }
        };

        let raw_handle = handle_ref.as_raw_handle() as HANDLE;
        if !seek_handle_to_start(raw_handle) {
            return AuthenticodeInfo::default();
        }
        let path_wide = to_wide(path);
        unsafe {
            let mut file_info: WINTRUST_FILE_INFO = zeroed();
            file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
            file_info.pcwszFilePath = path_wide.as_ptr();
            file_info.hFile = raw_handle;
            let mut wtd: WINTRUST_DATA = zeroed();
            wtd.cbStruct = size_of::<WINTRUST_DATA>() as u32;
            wtd.dwUIChoice = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice = WTD_CHOICE_FILE;
            wtd.Anonymous = WINTRUST_DATA_0 {
                pFile: &mut file_info,
            };
            wtd.dwStateAction = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());
            let (signer_subject, issuer) = extract_signer_names(wtd.hWVTStateData);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut wtd).cast());

            if status == TRUST_E_NOSIGNATURE {
                if let Some(cat_res) = verify_catalog(&path_wide, raw_handle) {
                    return cat_res;
                }
            }
            AuthenticodeInfo {
                status: map_wvt_status(status),
                signer_subject,
                issuer,
                catalog: false,
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::AuthenticodeInfo;
    use std::fs::File;

    pub fn verify_authenticode(_path: &str, _open_handle: Option<&File>) -> AuthenticodeInfo {
        AuthenticodeInfo::default()
    }
}

pub use imp::verify_authenticode;
