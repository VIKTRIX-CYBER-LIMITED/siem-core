//! Read-only IIS and HTTP.sys inspection (`inspect_iis_and_httpsys`) for Responder v1 slice 2.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]` via crate root). Consumes allowlist-parsed
//! IIS config & HTTP.sys snapshots from `vindex-ar-win32`, enriches file-backed modules
//! via `BinaryEnricher` (UNC flagged `unc_path_unverified` with 0 opens), and trims
//! deterministically to the `4 x 16 KiB` chunked receipt budget.

use crate::envelope::VerifiedIntent;
use crate::posture::{
    binary_from_snapshot, binary_is_ms_valid, binary_is_valid, canonical_body_len, BinaryEnricher,
    BinaryIdentityReceipt,
};
use crate::receipt::{
    max_chunked_payload_bytes, redact_secret_text, sanitize_field, ArReceiptBody, SocketReceipt,
    MAX_RECEIPT_PART_BYTES,
};
use crate::target::InspectIisTarget;
use crate::{finish_outcome, verified_body, EndpointHost, ExecutionOutcome};
use serde::Serialize;
use std::time::{Duration, Instant};
use vindex_ar_win32::{is_iis_file_backed_kind, IisModuleEntry, IIS_KIND_BIN_DLL};

pub const IIS_DEADLINE_SECS: u64 = 15;
const MAX_IIS_MODULES_RETURNED: usize = 128;
const MAX_IIS_URL_ACLS_RETURNED: usize = 128;
const MAX_IIS_LISTENERS_RETURNED: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IisModuleReceipt {
    pub scope: String,
    pub kind: String,
    pub name: String,
    pub path_or_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub site_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryIdentityReceipt>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IisAppPoolReceipt {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub runtime_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub identity_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IisSiteReceipt {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub physical_path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HttpSysUrlAclReceipt {
    pub url_prefix: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sddl: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HttpSysSslBindingReceipt {
    pub binding: String,
}

fn is_iis_system_module_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.starts_with(r"c:\windows\system32\inetsrv\")
        || low.starts_with(r"c:\windows\syswow64\inetsrv\")
        || low.starts_with(r"c:\windows\microsoft.net\")
}

fn build_iis_module_receipts(
    entries: Vec<IisModuleEntry>,
    include_signed: bool,
    enricher: &mut BinaryEnricher<'_>,
) -> (Vec<IisModuleReceipt>, bool) {
    let mut out = Vec::new();
    for entry in entries {
        let is_file_backed = is_iis_file_backed_kind(&entry.kind);
        let bin = if is_file_backed {
            enricher.enrich(entry.binary, &entry.path_or_type)
        } else {
            entry.binary.map(binary_from_snapshot)
        };
        let skip_ms = !include_signed
            && entry.kind != IIS_KIND_BIN_DLL
            && binary_is_ms_valid(&bin)
            && bin
                .as_ref()
                .map(|b| is_iis_system_module_path(&b.path))
                .unwrap_or(false);
        if skip_ms {
            continue;
        }
        out.push(IisModuleReceipt {
            scope: sanitize_field(&entry.scope, 32),
            kind: sanitize_field(&entry.kind, 32),
            name: sanitize_field(&entry.name, 160),
            path_or_type: redact_secret_text(&entry.path_or_type, 384),
            site_name: sanitize_field(&entry.site_name, 128),
            binary: bin,
        });
    }
    out.sort_by_key(|m| {
        let tier = if m.binary.is_some() && !binary_is_valid(&m.binary) {
            0u8
        } else if m.kind == IIS_KIND_BIN_DLL
            || (m.binary.is_some() && !binary_is_ms_valid(&m.binary))
        {
            1u8
        } else {
            2u8
        };
        (
            tier,
            m.scope.to_ascii_lowercase(),
            m.kind.to_ascii_lowercase(),
            m.name.to_ascii_lowercase(),
        )
    });
    let truncated = out.len() > MAX_IIS_MODULES_RETURNED;
    out.truncate(MAX_IIS_MODULES_RETURNED);
    (out, truncated)
}

fn mark_iis_budget_trimmed(body: &mut ArReceiptBody) {
    body.posture_truncated = Some(true);
    body.status = "partial".to_string();
    let scopes = body.skipped_scopes.get_or_insert_with(Vec::new);
    if scopes.len() < 32 && !scopes.iter().any(|s| s == "budget_trimmed") {
        scopes.push("budget_trimmed".to_string());
    }
}

fn trim_iis_to_budget(body: &mut ArReceiptBody, has_hmac: bool) {
    let budget = max_chunked_payload_bytes(body, has_hmac, MAX_RECEIPT_PART_BYTES);
    if budget == 0 {
        mark_iis_budget_trimmed(body);
        return;
    }
    while canonical_body_len(body) > budget {
        let mut popped = false;
        if let Some(mods) = body.iis_modules.as_mut() {
            if !mods.is_empty() {
                mods.pop();
                popped = true;
            }
        }
        if !popped {
            if let Some(list) = body.listeners.as_mut() {
                if !list.is_empty() {
                    list.pop();
                    popped = true;
                }
            }
        }
        if !popped {
            if let Some(acls) = body.url_acls.as_mut() {
                if !acls.is_empty() {
                    acls.pop();
                    popped = true;
                }
            }
        }
        if !popped {
            if let Some(sites) = body.sites.as_mut() {
                if !sites.is_empty() {
                    sites.pop();
                    popped = true;
                }
            }
        }
        if !popped {
            if let Some(pools) = body.app_pools.as_mut() {
                if !pools.is_empty() {
                    pools.pop();
                    popped = true;
                }
            }
        }
        if !popped {
            if let Some(ssl) = body.ssl_bindings.as_mut() {
                if !ssl.is_empty() {
                    ssl.pop();
                    popped = true;
                }
            }
        }
        if !popped {
            mark_iis_budget_trimmed(body);
            break;
        }
        mark_iis_budget_trimmed(body);
    }
}

pub fn run_inspect_iis_and_httpsys(
    verified: &VerifiedIntent,
    alert_id: &str,
    target: InspectIisTarget,
    host: &dyn EndpointHost,
    hmac_key: Option<&[u8; 32]>,
) -> ExecutionOutcome {
    let deadline = Instant::now() + Duration::from_secs(IIS_DEADLINE_SECS);
    let snap = match host.collect_iis_and_httpsys(target.max_sites, deadline) {
        Ok(s) => s,
        Err(err_code) => {
            let mut body = verified_body(
                verified,
                alert_id,
                "inspect_iis_and_httpsys",
                false,
                "error",
            );
            body.ocsf_class_uids = vec![5002, 5011, 5012];
            body.include_signed_modules = Some(target.include_signed_modules);
            body.max_sites = Some(target.max_sites);
            body.error = Some(err_code.to_string());
            return finish_outcome(1, false, Some(err_code), body, hmac_key);
        }
    };

    let mut enricher = BinaryEnricher::new(host, deadline);
    let (iis_modules, mods_trunc) =
        build_iis_module_receipts(snap.modules, target.include_signed_modules, &mut enricher);

    let pools_trunc = snap.app_pools.len() > 64;
    let app_pools: Vec<IisAppPoolReceipt> = snap
        .app_pools
        .into_iter()
        .take(64)
        .map(|p| IisAppPoolReceipt {
            name: sanitize_field(&p.name, 128),
            runtime_version: sanitize_field(&p.runtime_version, 32),
            identity_type: sanitize_field(&p.identity_type, 64),
            user_name: sanitize_field(&p.user_name, 128),
        })
        .collect();

    let max_sites = usize::from(target.max_sites);
    let sites_trunc = snap.sites.len() > max_sites;
    let mut bindings_trunc = false;
    let sites: Vec<IisSiteReceipt> = snap
        .sites
        .into_iter()
        .take(max_sites)
        .map(|s| {
            if s.bindings.len() > 16 {
                bindings_trunc = true;
            }
            IisSiteReceipt {
                name: sanitize_field(&s.name, 128),
                id: sanitize_field(&s.id, 32),
                physical_path: sanitize_field(&s.physical_path, 384),
                bindings: s
                    .bindings
                    .into_iter()
                    .take(16)
                    .map(|b| sanitize_field(&b, 192))
                    .collect(),
            }
        })
        .collect();

    let mut url_acls: Vec<HttpSysUrlAclReceipt> = snap
        .url_acls
        .into_iter()
        .map(|u| HttpSysUrlAclReceipt {
            url_prefix: sanitize_field(&u.url_prefix, 256),
            sddl: sanitize_field(&u.sddl, 256),
        })
        .collect();
    url_acls.sort_by(|a, b| a.url_prefix.cmp(&b.url_prefix));
    let acl_trunc = url_acls.len() > MAX_IIS_URL_ACLS_RETURNED;
    url_acls.truncate(MAX_IIS_URL_ACLS_RETURNED);

    let ssl_trunc = snap.ssl_bindings.len() > 64;
    let mut ssl_bindings: Vec<HttpSysSslBindingReceipt> = snap
        .ssl_bindings
        .into_iter()
        .take(64)
        .map(|s| HttpSysSslBindingReceipt {
            binding: sanitize_field(&s.binding, 128),
        })
        .collect();
    ssl_bindings.sort_by(|a, b| a.binding.cmp(&b.binding));

    let mut listeners: Vec<SocketReceipt> = snap
        .listeners
        .into_iter()
        .map(|s| SocketReceipt {
            pid: s.pid,
            protocol: s.protocol.to_string(),
            ip_version: s.ip_version,
            local_ip: sanitize_field(&s.local_ip, 64),
            local_port: s.local_port,
            remote_ip: s.remote_ip.map(|ip| sanitize_field(&ip, 64)),
            remote_port: s.remote_port,
            state: s.state.to_string(),
            state_id: s.state_id,
            direction_id: s.direction_id,
        })
        .collect();
    listeners.sort_by_key(|s| (s.pid, s.local_port, s.local_ip.clone()));
    let list_trunc = listeners.len() > MAX_IIS_LISTENERS_RETURNED;
    listeners.truncate(MAX_IIS_LISTENERS_RETURNED);

    let mut skipped_scopes: Vec<String> = snap
        .skipped_scopes
        .into_iter()
        .take(32)
        .map(|s| sanitize_field(&s, 96))
        .collect();
    for (flag, marker) in [
        (mods_trunc, "iis_modules_cap"),
        (pools_trunc, "iis_pools_cap"),
        (sites_trunc, "iis_sites_cap"),
        (bindings_trunc, "iis_bindings_cap"),
        (acl_trunc, "httpsys_url_acl_cap"),
        (ssl_trunc, "httpsys_ssl_cap"),
        (list_trunc, "listeners_cap"),
        (enricher.truncated, "enricher_cap"),
    ] {
        if flag && skipped_scopes.len() < 32 && !skipped_scopes.iter().any(|s| s == marker) {
            skipped_scopes.push(marker.to_string());
        }
    }
    let truncated = snap.truncated
        || enricher.truncated
        || mods_trunc
        || pools_trunc
        || sites_trunc
        || bindings_trunc
        || acl_trunc
        || ssl_trunc
        || list_trunc;
    let partial = truncated || !skipped_scopes.is_empty() || snap.config_error.is_some();

    let mut body = verified_body(
        verified,
        alert_id,
        "inspect_iis_and_httpsys",
        true,
        if partial { "partial" } else { "ok" },
    );
    body.ocsf_class_uids = vec![5002, 5011, 5012];
    body.include_signed_modules = Some(target.include_signed_modules);
    body.max_sites = Some(target.max_sites);
    body.iis_installed = Some(snap.iis_installed);
    body.config_error = snap.config_error.map(|e| sanitize_field(&e, 128));
    body.iis_modules = Some(iis_modules);
    body.app_pools = Some(app_pools);
    body.sites = Some(sites);
    body.url_acls = Some(url_acls);
    body.ssl_bindings = Some(ssl_bindings);
    body.listeners = Some(listeners);
    body.skipped_scopes = Some(skipped_scopes);
    body.posture_truncated = Some(truncated);

    trim_iis_to_budget(&mut body, hmac_key.is_some());
    finish_outcome(0, true, None, body, hmac_key)
}

#[cfg(test)]
mod iis_tests {
    use super::*;
    use crate::envelope::CompiledAction;
    use serde_json::Value;
    use std::fs::File;
    use std::net::IpAddr;
    use vindex_ar_win32::{
        AuthenticodeInfo, BinaryIdentity, HttpSysSslBindingEntry, HttpSysUrlAclEntry,
        IisAppPoolEntry, IisHttpSysSnapshot, IisSiteEntry, ProcessModulesSnapshot, ProcessSocket,
        ProcessTreeSnapshot, TcpOwner,
    };

    struct FakeIisHost(IisHttpSysSnapshot);

    impl EndpointHost for FakeIisHost {
        fn open_verified_file(&self, _c: &str) -> Result<(File, String), &'static str> {
            Err("file_not_found")
        }
        fn read_zone_identifier(&self, _f: &File) -> Option<String> {
            None
        }
        fn verify_authenticode(&self, _p: &str, _h: Option<&File>) -> AuthenticodeInfo {
            AuthenticodeInfo::default()
        }
        fn lookup_tcp_owner(&self, _ip: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
            Err("unused")
        }
        fn enumerate_process_modules(
            &self,
            _pid: u32,
            _ct: u64,
        ) -> Result<ProcessModulesSnapshot, &'static str> {
            Err("unused")
        }
        fn snapshot_process_tree(
            &self,
            _pid: u32,
            _d: u8,
            _m: usize,
        ) -> Result<ProcessTreeSnapshot, &'static str> {
            Err("unused")
        }
        fn list_sockets_for_pids(
            &self,
            _pids: &[u32],
            _m: usize,
        ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
            Err("unused")
        }
        fn collect_iis_and_httpsys(
            &self,
            _max_sites: u8,
            _deadline: Instant,
        ) -> Result<IisHttpSysSnapshot, &'static str> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn iis_inspection_emits_allowlisted_modules_url_acls_and_listeners() {
        let iis_snap = IisHttpSysSnapshot {
            iis_installed: true,
            config_error: None,
            modules: vec![
                IisModuleEntry {
                    scope: "global".to_string(),
                    kind: "native_module".to_string(),
                    name: "AnonymousAuthenticationModule".to_string(),
                    path_or_type: r"C:\Windows\System32\inetsrv\authanon.dll".to_string(),
                    site_name: String::new(),
                    binary: Some(BinaryIdentity {
                        path: r"C:\Windows\System32\inetsrv\authanon.dll".to_string(),
                        sha256: Some("a".repeat(64)),
                        signature_status: "Valid".to_string(),
                        signature_state_id: 1,
                        signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".to_string(),
                        issuer: "CN=Microsoft Windows Production PCA 2011".to_string(),
                        catalog: true,
                    }),
                },
                IisModuleEntry {
                    scope: "global".to_string(),
                    kind: "native_module".to_string(),
                    name: "EvilNativeBackdoor".to_string(),
                    path_or_type: r"C:\inetpub\wwwroot\bin\backdoor.dll".to_string(),
                    site_name: String::new(),
                    binary: Some(BinaryIdentity {
                        path: r"C:\inetpub\wwwroot\bin\backdoor.dll".to_string(),
                        sha256: Some("f".repeat(64)),
                        signature_status: "NotSigned".to_string(),
                        signature_state_id: 99,
                        signer_subject: String::new(),
                        issuer: String::new(),
                        catalog: false,
                    }),
                },
            ],
            app_pools: vec![IisAppPoolEntry {
                name: "DefaultAppPool".to_string(),
                runtime_version: "v4.0".to_string(),
                identity_type: "ApplicationPoolIdentity".to_string(),
                user_name: String::new(),
            }],
            sites: vec![IisSiteEntry {
                name: "Default Web Site".to_string(),
                id: "1".to_string(),
                physical_path: r"C:\inetpub\wwwroot".to_string(),
                bindings: vec!["http/*:80:".to_string()],
            }],
            url_acls: vec![HttpSysUrlAclEntry {
                url_prefix: "http://+:5985/wsman/".to_string(),
                sddl: "D:(A;;GX;;;S-1-5-80-569256582)".to_string(),
            }],
            ssl_bindings: vec![HttpSysSslBindingEntry {
                binding: "0.0.0.0:443".to_string(),
            }],
            listeners: vec![ProcessSocket {
                pid: 4,
                protocol: "tcp",
                ip_version: 4,
                local_ip: "0.0.0.0".to_string(),
                local_port: 80,
                remote_ip: None,
                remote_port: None,
                state: "LISTEN",
                state_id: 10,
                direction_id: 1,
            }],
            truncated: false,
            skipped_scopes: Vec::new(),
        };
        let host = FakeIisHost(iis_snap);
        let target = InspectIisTarget {
            include_signed_modules: false,
            max_sites: 16,
        };
        let verified = VerifiedIntent {
            action: CompiledAction::InspectIisAndHttpSys(target),
            target: "include_signed_modules=0,max_sites=16".to_string(),
            tenant_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            wazuh_instance_id: "wazuh-dev".to_string(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".to_string(),
            execution_id: "11111111-1111-4111-8111-111111111111".to_string(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
            key_id: "ed25519:0123456789abcdef".to_string(),
            intent_sha256: "b".repeat(64),
        };
        let key = [0x22u8; 32];
        let out = run_inspect_iis_and_httpsys(&verified, "alert-iis", target, &host, Some(&key));
        assert!(out.ok);
        let parsed: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        assert_eq!(parsed["soc_ar"], "inspect_iis_and_httpsys");
        assert_eq!(parsed["iis_installed"], true);
        let mods = parsed["iis_modules"].as_array().unwrap();
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0]["name"], "EvilNativeBackdoor");
        assert_eq!(parsed["url_acls"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["listeners"].as_array().unwrap()[0]["pid"], 4);
    }

    #[test]
    fn ar2_1_parsed_application_host_and_site_bin_modules_share_vocabulary_and_enrich() {
        use vindex_ar_win32::{
            parse_iis_application_host_xml, parse_iis_site_web_config_xml, IIS_ALL_MODULE_KINDS,
            IIS_KIND_BIN_DLL, IIS_KIND_ISAPI_FILTER, IIS_KIND_MANAGED_HANDLER,
            IIS_KIND_MANAGED_MODULE, IIS_KIND_NATIVE_HANDLER, IIS_KIND_NATIVE_MODULE,
        };

        struct EnrichHost {
            snap: IisHttpSysSnapshot,
            dll: std::path::PathBuf,
        }
        impl EndpointHost for EnrichHost {
            fn open_verified_file(&self, canonical: &str) -> Result<(File, String), &'static str> {
                let f = File::open(&self.dll).map_err(|_| "file_not_found")?;
                Ok((f, canonical.to_string()))
            }
            fn read_zone_identifier(&self, _: &File) -> Option<String> { None }
            fn verify_authenticode(&self, path: &str, _: Option<&File>) -> AuthenticodeInfo {
                if path.to_ascii_lowercase().contains(r"\inetsrv\authanon.dll") {
                    AuthenticodeInfo {
                        status: "Valid",
                        signer_subject: "CN=Microsoft Windows, O=Microsoft Corporation".into(),
                        issuer: "CN=Microsoft Windows Production PCA 2011".into(),
                        catalog: true,
                    }
                } else {
                    AuthenticodeInfo {
                        status: "NotSigned",
                        signer_subject: String::new(),
                        issuer: String::new(),
                        catalog: false,
                    }
                }
            }
            fn lookup_tcp_owner(&self, _: IpAddr) -> Result<Option<TcpOwner>, &'static str> { Err("unused") }
            fn enumerate_process_modules(&self, _: u32, _: u64) -> Result<ProcessModulesSnapshot, &'static str> { Err("unused") }
            fn snapshot_process_tree(&self, _: u32, _: u8, _: usize) -> Result<ProcessTreeSnapshot, &'static str> { Err("unused") }
            fn list_sockets_for_pids(&self, _: &[u32], _: usize) -> Result<(Vec<ProcessSocket>, bool), &'static str> { Err("unused") }
            fn collect_iis_and_httpsys(&self, _: u8, _: Instant) -> Result<IisHttpSysSnapshot, &'static str> {
                Ok(self.snap.clone())
            }
        }

        let app_host = r#"<configuration><system.applicationHost><sites>
          <site name="Default Web Site" id="1">
            <application path="/"><virtualDirectory path="/" physicalPath="C:\inetpub\wwwroot" /></application>
          </site></sites></system.applicationHost>
          <system.webServer>
            <globalModules>
              <add name="AnonymousAuthenticationModule" image="%windir%\System32\inetsrv\authanon.dll" />
              <add name="EvilNativeGlobal" image="C:\inetpub\wwwroot\bin\evil_global.dll" />
            </globalModules>
            <isapiFilters><add name="EvilIsapi" path="C:\inetpub\filters\evil_filt.dll" /></isapiFilters>
            <modules><add name="EvilManaged" type="Evil.Implant, EvilDll" /></modules>
            <handlers>
              <add name="EvilNativeHandler" path="*.cgi" verb="*" scriptProcessor="C:\inetpub\handlers\evil_cgi.dll" />
            </handlers>
          </system.webServer></configuration>"#;
        let web_cfg = r#"<configuration><system.webServer><handlers>
          <add name="ManagedAshx" path="*.ashx" verb="*" type="Site.ShellHandler" />
        </handlers></system.webServer></configuration>"#;

        let parsed = parse_iis_application_host_xml(app_host, 16);
        let (site_mods, web_trunc) = parse_iis_site_web_config_xml(web_cfg, "Default Web Site");
        assert!(!parsed.truncated && !web_trunc);
        let mut modules: Vec<IisModuleEntry> = parsed
            .modules
            .into_iter()
            .chain(site_mods)
            .map(|m| IisModuleEntry {
                scope: m.scope,
                kind: m.kind,
                name: m.name,
                path_or_type: m.path_or_type,
                site_name: m.site_name,
                binary: None,
            })
            .collect();
        modules.push(IisModuleEntry {
            scope: "site_bin".into(),
            kind: IIS_KIND_BIN_DLL.into(),
            name: "evil_site.dll".into(),
            path_or_type: r"C:\inetpub\wwwroot\bin\evil_site.dll".into(),
            site_name: "Default Web Site".into(),
            binary: None,
        });
        assert!(modules.iter().all(|m| IIS_ALL_MODULE_KINDS.contains(&m.kind.as_str())));

        let tmp = std::env::temp_dir().join(format!("ar2-1-iis-{}.dll", std::process::id()));
        std::fs::write(&tmp, b"MZ-ar2-1-test-dll").unwrap();
        let snap = IisHttpSysSnapshot {
            iis_installed: true,
            modules,
            sites: parsed.sites,
            ..Default::default()
        };
        let target = InspectIisTarget { include_signed_modules: false, max_sites: 16 };
        let verified = VerifiedIntent {
            action: CompiledAction::InspectIisAndHttpSys(target),
            target: "include_signed_modules=0,max_sites=16".into(),
            tenant_uuid: "00000000-0000-4000-8000-000000000001".into(),
            wazuh_instance_id: "wazuh-dev".into(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".into(),
            execution_id: "11111111-2222-4333-8444-555555555555".into(),
            nonce: "0".repeat(32),
            issued_at: 1_765_600_000,
            expires_at: 1_765_600_120,
            key_id: "ed25519:0123456789abcdef".into(),
            intent_sha256: "b".repeat(64),
        };
        let host = EnrichHost { snap, dll: tmp.clone() };
        let out = run_inspect_iis_and_httpsys(&verified, "alert-ar2-1", target, &host, None);
        let _ = std::fs::remove_file(&tmp);
        assert!(out.ok);
        let v: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        let mods = v["iis_modules"].as_array().unwrap();
        // Stock MS-signed authanon.dll MUST be filtered out when include_signed_modules=false.
        assert!(!mods.iter().any(|m| m["name"] == "AnonymousAuthenticationModule"));
        // Every file-backed module kind gets SHA-256 + Authenticode enrichment.
        for (name, expected_kind) in [
            ("EvilNativeGlobal", IIS_KIND_NATIVE_MODULE),
            ("EvilIsapi", IIS_KIND_ISAPI_FILTER),
            ("EvilNativeHandler", IIS_KIND_NATIVE_HANDLER),
            ("evil_site.dll", IIS_KIND_BIN_DLL),
        ] {
            let m = mods.iter().find(|x| x["name"] == name).expect(name);
            assert_eq!(m["kind"], expected_kind);
            assert_eq!(m["binary"]["signature_status"], "NotSigned");
            assert_eq!(m["binary"]["signature_state_id"], 99);
            assert_eq!(m["binary"]["sha256"].as_str().unwrap().len(), 64);
        }
        // Non-file-backed managed module/handler keep canonical kinds with no binary.
        assert_eq!(mods.iter().find(|x| x["name"] == "EvilManaged").unwrap()["kind"], IIS_KIND_MANAGED_MODULE);
        assert_eq!(mods.iter().find(|x| x["name"] == "ManagedAshx").unwrap()["kind"], IIS_KIND_MANAGED_HANDLER);
    }

    #[test]
    fn ar2_5_iis_receipt_surfaces_pool_site_binding_and_ssl_caps_as_partial() {
        let snap = IisHttpSysSnapshot {
            iis_installed: true,
            app_pools: (0..65)
                .map(|i| IisAppPoolEntry {
                    name: format!("Pool{i}"),
                    runtime_version: "v4.0".into(),
                    identity_type: "ApplicationPoolIdentity".into(),
                    user_name: String::new(),
                })
                .collect(),
            sites: (0..3)
                .map(|i| IisSiteEntry {
                    name: format!("Site{i}"),
                    id: format!("{}", i + 1),
                    physical_path: format!(r"C:\inetpub\site{i}"),
                    bindings: (0..17).map(|p| format!("http:*:{}:", 8000 + p)).collect(),
                })
                .collect(),
            ssl_bindings: (0..65)
                .map(|i| HttpSysSslBindingEntry {
                    binding: format!("0.0.0.0:{}", 9000 + i),
                })
                .collect(),
            ..Default::default()
        };
        let host = FakeIisHost(snap);
        let target = InspectIisTarget {
            include_signed_modules: false,
            max_sites: 2,
        };
        let verified = VerifiedIntent {
            action: CompiledAction::InspectIisAndHttpSys(target),
            target: "include_signed_modules=0,max_sites=2".into(),
            tenant_uuid: "00000000-0000-4000-8000-000000000001".into(),
            wazuh_instance_id: "wazuh-dev".into(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".into(),
            execution_id: "22222222-2222-4222-8222-222222222222".into(),
            nonce: "1".repeat(32),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
            key_id: "ed25519:0123456789abcdef".into(),
            intent_sha256: "c".repeat(64),
        };
        let out = run_inspect_iis_and_httpsys(&verified, "alert-cap", target, &host, None);
        assert!(out.ok);
        let parsed: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        assert_eq!(parsed["status"], "partial");
        assert_eq!(parsed["posture_truncated"], true);
        let skips: Vec<&str> = parsed["skipped_scopes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        for expected in ["iis_pools_cap", "iis_sites_cap", "iis_bindings_cap", "httpsys_ssl_cap"] {
            assert!(skips.contains(&expected), "missing {expected} in {skips:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn enricher_hash_failure_marks_posture_truncated() {
        struct DirHashFailHost {
            snap: IisHttpSysSnapshot,
            dir: std::path::PathBuf,
        }
        impl EndpointHost for DirHashFailHost {
            fn open_verified_file(&self, canonical: &str) -> Result<(File, String), &'static str> {
                // Opening a directory succeeds on Unix, then stream_sha256_bounded read() fails with EISDIR.
                let f = File::open(&self.dir).map_err(|_| "file_not_found")?;
                Ok((f, canonical.to_string()))
            }
            fn read_zone_identifier(&self, _: &File) -> Option<String> { None }
            fn verify_authenticode(&self, _: &str, _: Option<&File>) -> AuthenticodeInfo {
                AuthenticodeInfo { status: "NotSigned", ..Default::default() }
            }
            fn lookup_tcp_owner(&self, _: IpAddr) -> Result<Option<TcpOwner>, &'static str> { Err("unused") }
            fn enumerate_process_modules(&self, _: u32, _: u64) -> Result<ProcessModulesSnapshot, &'static str> { Err("unused") }
            fn snapshot_process_tree(&self, _: u32, _: u8, _: usize) -> Result<ProcessTreeSnapshot, &'static str> { Err("unused") }
            fn list_sockets_for_pids(&self, _: &[u32], _: usize) -> Result<(Vec<ProcessSocket>, bool), &'static str> { Err("unused") }
            fn collect_iis_and_httpsys(&self, _: u8, _: Instant) -> Result<IisHttpSysSnapshot, &'static str> {
                Ok(self.snap.clone())
            }
        }
        let dir = std::env::temp_dir().join(format!("vindex-enrich-fail-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let snap = IisHttpSysSnapshot {
            iis_installed: true,
            modules: vec![IisModuleEntry {
                scope: "global".into(),
                kind: vindex_ar_win32::IIS_KIND_NATIVE_MODULE.into(),
                name: "FailHashMod".into(),
                path_or_type: r"C:\inetpub\wwwroot\bin\fail.dll".into(),
                site_name: String::new(),
                binary: None,
            }],
            ..Default::default()
        };
        let host = DirHashFailHost { snap, dir: dir.clone() };
        let target = InspectIisTarget { include_signed_modules: false, max_sites: 4 };
        let verified = VerifiedIntent {
            action: CompiledAction::InspectIisAndHttpSys(target),
            target: "include_signed_modules=0,max_sites=4".into(),
            tenant_uuid: "00000000-0000-4000-8000-000000000001".into(),
            wazuh_instance_id: "wazuh-dev".into(),
            enrollment_ref: format!("sha256:{}", "a".repeat(64)),
            agent_id: "007".into(),
            execution_id: "33333333-3333-4333-8333-333333333333".into(),
            nonce: "2".repeat(32),
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_300,
            key_id: "ed25519:0123456789abcdef".into(),
            intent_sha256: "d".repeat(64),
        };
        let out = run_inspect_iis_and_httpsys(&verified, "alert-hash-fail", target, &host, None);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(out.ok);
        let v: Value = serde_json::from_str(&out.receipt_lines[0]).unwrap();
        assert_eq!(v["status"], "partial", "hash failure must set status=partial: {v}");
        assert_eq!(v["posture_truncated"], true);
        assert!(v["skipped_scopes"].as_array().unwrap().iter().any(|s| s == "enricher_cap"));
    }
}
