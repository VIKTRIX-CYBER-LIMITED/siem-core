//! Pure safe Rust filesystem helpers shared by Windows posture collectors and cross-platform
//! unit tests so unreadable inputs, reparse skips, oversize XML, and directory/item caps
//! ALWAYS set `truncated = true` and append a descriptive `skipped_scopes` marker.

use crate::hunt_os::decode_xml_bytes;
use crate::posture_types::{
    IisHttpSysSnapshot, IisModuleEntry, ScheduledTaskEntry, IIS_KIND_BIN_DLL,
};
use crate::reg_bounds::push_reg_skip;
use crate::xml_allowlist::{
    parse_iis_application_host_xml, parse_iis_site_web_config_xml, parse_scheduled_task_xml,
};
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const MAX_POSTURE_TASKS: usize = 256;
pub const MAX_POSTURE_TASK_XML_BYTES: u64 = 65_536;
pub const MAX_POSTURE_APP_HOST_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_POSTURE_WEB_CONFIG_BYTES: u64 = 1024 * 1024;
pub const MAX_POSTURE_SITE_BIN_DLLS: usize = 64;

/// Read at most `max_bytes` from `file`, probing one extra byte so truncation is NEVER silent.
pub fn read_bounded_file_checked(
    file: File,
    max_bytes: u64,
) -> Result<(Vec<u8>, bool), &'static str> {
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| "file_read_failed")?;
    if (buf.len() as u64) > max_bytes {
        buf.truncate(max_bytes as usize);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

/// Walk scheduled task XML tree (`C:\Windows\System32\Tasks`) recording EVERY unreadable dir,
/// unreadable/oversize/reparse task file, depth/count cap, deadline, and XML truncation.
#[allow(clippy::too_many_arguments)]
pub fn walk_tasks_inventory_with<FOpen, FReparse>(
    dir: &Path,
    rel: &str,
    depth: usize,
    deadline: Instant,
    max_tasks: usize,
    file_count: &mut usize,
    out: &mut Vec<ScheduledTaskEntry>,
    truncated: &mut bool,
    skipped_scopes: &mut Vec<String>,
    open_file: &FOpen,
    is_reparse: &FReparse,
) where
    FOpen: Fn(&str) -> Result<(File, String), &'static str>,
    FReparse: Fn(&Metadata) -> bool,
{
    if depth > 4 {
        *truncated = true;
        push_reg_skip(skipped_scopes, "tasks_depth_cap", &dir.display().to_string());
        return;
    }
    if *file_count >= max_tasks {
        *truncated = true;
        push_reg_skip(skipped_scopes, "tasks_cap", &dir.display().to_string());
        return;
    }
    if Instant::now() >= deadline {
        *truncated = true;
        push_reg_skip(skipped_scopes, "tasks_deadline", &dir.display().to_string());
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => {
            *truncated = true;
            push_reg_skip(skipped_scopes, "tasks_unreadable", &dir.display().to_string());
            return;
        }
    };
    let mut items: Vec<(PathBuf, String, bool)> = Vec::new();
    for entry_res in entries {
        let Ok(e) = entry_res else {
            *truncated = true;
            push_reg_skip(skipped_scopes, "tasks_unreadable", &dir.display().to_string());
            continue;
        };
        let p = e.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            *truncated = true;
            push_reg_skip(skipped_scopes, "task_unreadable", &p.display().to_string());
            continue;
        };
        if is_reparse(&meta) {
            *truncated = true;
            push_reg_skip(skipped_scopes, "reparse_skipped", &p.display().to_string());
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        items.push((p, name, meta.is_dir()));
    }
    // Non-Microsoft custom task folders first so OS tasks never starve custom persistence.
    items.sort_by_key(|(_, name, is_dir)| {
        let is_ms = depth == 0 && name.eq_ignore_ascii_case("Microsoft");
        (u8::from(is_ms), u8::from(*is_dir), name.to_ascii_lowercase())
    });

    for (p, name, is_dir) in items {
        let child_rel = if rel.is_empty() {
            format!(r"\{name}")
        } else {
            format!(r"{rel}\{name}")
        };
        if Instant::now() >= deadline {
            *truncated = true;
            push_reg_skip(skipped_scopes, "tasks_deadline", &child_rel);
            return;
        }
        if *file_count >= max_tasks {
            *truncated = true;
            push_reg_skip(skipped_scopes, "tasks_cap", &child_rel);
            return;
        }
        if is_dir {
            walk_tasks_inventory_with(
                &p,
                &child_rel,
                depth + 1,
                deadline,
                max_tasks,
                file_count,
                out,
                truncated,
                skipped_scopes,
                open_file,
                is_reparse,
            );
            continue;
        }
        *file_count += 1;
        let Some(p_str) = p.to_str() else {
            *truncated = true;
            push_reg_skip(skipped_scopes, "task_unreadable", &child_rel);
            continue;
        };
        let Ok((f, final_path)) = open_file(p_str) else {
            *truncated = true;
            push_reg_skip(skipped_scopes, "task_unreadable", &child_rel);
            continue;
        };
        if !final_path.eq_ignore_ascii_case(p_str) {
            *truncated = true;
            push_reg_skip(skipped_scopes, "reparse_skipped", &child_rel);
            continue;
        }
        let (bytes, file_trunc) = match read_bounded_file_checked(f, MAX_POSTURE_TASK_XML_BYTES) {
            Ok(pair) => pair,
            Err(_) => {
                *truncated = true;
                push_reg_skip(skipped_scopes, "task_unreadable", &child_rel);
                continue;
            }
        };
        if file_trunc {
            *truncated = true;
            push_reg_skip(skipped_scopes, "task_xml_cap", &child_rel);
        }
        let xml = decode_xml_bytes(&bytes);
        if let Some(parsed) = parse_scheduled_task_xml(&xml) {
            if parsed.truncated {
                *truncated = true;
                push_reg_skip(skipped_scopes, "task_xml_truncated", &child_rel);
            }
            if !parsed.command.is_empty() || !parsed.com_clsid.is_empty() {
                out.push(ScheduledTaskEntry {
                    task_path: child_rel,
                    command: parsed.command,
                    arguments: parsed.arguments,
                    working_dir: parsed.working_dir,
                    user_id: parsed.user_id,
                    run_level: parsed.run_level,
                    com_clsid: parsed.com_clsid,
                    enabled: parsed.enabled,
                    binary: None,
                });
            }
        }
    }
}

/// Read and allowlist-parse IIS `applicationHost.config` with explicit error/cap accounting.
pub fn read_iis_app_host_with<FOpen>(
    app_host_path: &str,
    max_sites: usize,
    snap: &mut IisHttpSysSnapshot,
    open_file: &FOpen,
) where
    FOpen: Fn(&str) -> Result<(File, String), &'static str>,
{
    match open_file(app_host_path) {
        Ok((file, final_path)) => {
            if !final_path.eq_ignore_ascii_case(app_host_path) {
                snap.config_error = Some("reparse_target_mismatch".into());
                snap.truncated = true;
                push_reg_skip(&mut snap.skipped_scopes, "reparse_skipped", app_host_path);
            } else if file.metadata().map(|m| m.len()).unwrap_or(0) > MAX_POSTURE_APP_HOST_BYTES {
                snap.iis_installed = true;
                snap.config_error = Some("file_too_large".into());
                snap.truncated = true;
                push_reg_skip(&mut snap.skipped_scopes, "iis_config_cap", app_host_path);
            } else {
                snap.iis_installed = true;
                match read_bounded_file_checked(file, MAX_POSTURE_APP_HOST_BYTES) {
                    Ok((_, true)) => {
                        snap.config_error = Some("file_too_large".into());
                        snap.truncated = true;
                        push_reg_skip(&mut snap.skipped_scopes, "iis_config_cap", app_host_path);
                    }
                    Ok((buf, false)) => {
                        let xml = decode_xml_bytes(&buf);
                        let parsed = parse_iis_application_host_xml(&xml, max_sites);
                        if parsed.truncated {
                            snap.truncated = true;
                            push_reg_skip(
                                &mut snap.skipped_scopes,
                                "iis_config_truncated",
                                app_host_path,
                            );
                        }
                        for m in parsed.modules {
                            snap.modules.push(IisModuleEntry {
                                scope: m.scope,
                                kind: m.kind,
                                name: m.name,
                                path_or_type: m.path_or_type,
                                site_name: m.site_name,
                                binary: None,
                            });
                        }
                        snap.app_pools = parsed.app_pools;
                        snap.sites = parsed.sites;
                    }
                    Err(err) => {
                        snap.config_error = Some(err.to_string());
                        snap.truncated = true;
                        push_reg_skip(
                            &mut snap.skipped_scopes,
                            "iis_config_unreadable",
                            app_host_path,
                        );
                    }
                }
            }
        }
        Err("path_missing") => {
            snap.iis_installed = false;
        }
        Err(err) => {
            snap.config_error = Some(err.to_string());
            snap.truncated = true;
            push_reg_skip(&mut snap.skipped_scopes, "iis_config_unreadable", app_host_path);
        }
    }
}

/// Inspect a single IIS site's `web.config` and `bin/` DLL directory, recording EVERY
/// unreadable file/dir, reparse skip, oversize config, and DLL count cap.
#[allow(clippy::too_many_arguments)]
pub fn collect_iis_site_artifacts_with<FOpen, FReparse>(
    site_name: &str,
    site_dir: &Path,
    deadline: Instant,
    max_bin_dlls: usize,
    bin_dlls: &mut usize,
    snap: &mut IisHttpSysSnapshot,
    open_file: &FOpen,
    is_reparse: &FReparse,
) where
    FOpen: Fn(&str) -> Result<(File, String), &'static str>,
    FReparse: Fn(&Metadata) -> bool,
{
    let web_cfg_path = site_dir.join("web.config");
    if let Some(web_cfg_str) = web_cfg_path.to_str() {
        match open_file(web_cfg_str) {
            Ok((f, fp)) => {
                if !fp.eq_ignore_ascii_case(web_cfg_str) {
                    snap.truncated = true;
                    push_reg_skip(&mut snap.skipped_scopes, "reparse_skipped", web_cfg_str);
                } else {
                    match read_bounded_file_checked(f, MAX_POSTURE_WEB_CONFIG_BYTES) {
                        Ok((buf, file_trunc)) => {
                            if file_trunc {
                                snap.truncated = true;
                                push_reg_skip(&mut snap.skipped_scopes, "web_config_cap", site_name);
                            }
                            let xml = decode_xml_bytes(&buf);
                            let (site_mods, web_trunc) =
                                parse_iis_site_web_config_xml(&xml, site_name);
                            if web_trunc {
                                snap.truncated = true;
                                push_reg_skip(
                                    &mut snap.skipped_scopes,
                                    "web_config_truncated",
                                    site_name,
                                );
                            }
                            for m in site_mods {
                                snap.modules.push(IisModuleEntry {
                                    scope: m.scope,
                                    kind: m.kind,
                                    name: m.name,
                                    path_or_type: m.path_or_type,
                                    site_name: m.site_name,
                                    binary: None,
                                });
                            }
                        }
                        Err(_) => {
                            snap.truncated = true;
                            push_reg_skip(
                                &mut snap.skipped_scopes,
                                "web_config_unreadable",
                                site_name,
                            );
                        }
                    }
                }
            }
            Err("path_missing") => {}
            Err(_) => {
                snap.truncated = true;
                push_reg_skip(&mut snap.skipped_scopes, "web_config_unreadable", site_name);
            }
        }
    } else {
        snap.truncated = true;
        push_reg_skip(&mut snap.skipped_scopes, "web_config_unreadable", site_name);
    }

    let bin_dir = site_dir.join("bin");
    match fs::symlink_metadata(&bin_dir) {
        Ok(meta) => {
            if is_reparse(&meta) {
                snap.truncated = true;
                push_reg_skip(
                    &mut snap.skipped_scopes,
                    "reparse_skipped",
                    &bin_dir.display().to_string(),
                );
            } else if meta.is_dir() {
                match fs::read_dir(&bin_dir) {
                    Ok(entries) => {
                        for entry_res in entries {
                            if *bin_dlls >= max_bin_dlls {
                                snap.truncated = true;
                                push_reg_skip(&mut snap.skipped_scopes, "site_bin_cap", site_name);
                                break;
                            }
                            if Instant::now() >= deadline {
                                snap.truncated = true;
                                push_reg_skip(&mut snap.skipped_scopes, "iis_deadline", site_name);
                                break;
                            }
                            let Ok(entry) = entry_res else {
                                snap.truncated = true;
                                push_reg_skip(
                                    &mut snap.skipped_scopes,
                                    "site_bin_unreadable",
                                    site_name,
                                );
                                continue;
                            };
                            let p = entry.path();
                            let Ok(emeta) = fs::symlink_metadata(&p) else {
                                snap.truncated = true;
                                push_reg_skip(
                                    &mut snap.skipped_scopes,
                                    "site_bin_unreadable",
                                    &p.display().to_string(),
                                );
                                continue;
                            };
                            if is_reparse(&emeta) {
                                snap.truncated = true;
                                push_reg_skip(
                                    &mut snap.skipped_scopes,
                                    "reparse_skipped",
                                    &p.display().to_string(),
                                );
                                continue;
                            }
                            if !emeta.is_file() {
                                continue;
                            }
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if !name.to_ascii_lowercase().ends_with(".dll") {
                                continue;
                            }
                            *bin_dlls += 1;
                            snap.modules.push(IisModuleEntry {
                                scope: "site_bin".into(),
                                kind: IIS_KIND_BIN_DLL.into(),
                                name,
                                path_or_type: p.to_string_lossy().into_owned(),
                                site_name: site_name.to_string(),
                                binary: None,
                            });
                        }
                    }
                    Err(_) => {
                        snap.truncated = true;
                        push_reg_skip(&mut snap.skipped_scopes, "site_bin_unreadable", site_name);
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            snap.truncated = true;
            push_reg_skip(&mut snap.skipped_scopes, "site_bin_unreadable", site_name);
        }
    }
}

#[cfg(test)]
mod posture_fs_tests {
    use super::*;
    use std::time::Duration;

    fn mk_tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ar2-5-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ar2_5_tasks_and_iis_record_unreadable_oversize_reparse_and_caps() {
        let root = mk_tmp("posture");
        let tasks_dir = root.join("Tasks");
        fs::create_dir_all(&tasks_dir).unwrap();
        // 1. Oversize task XML (>64 KiB) + unreadable task XML + missing dir.
        let mut big_xml = String::from("<Task><Actions><Exec><Command>C:\\ok.exe</Command></Exec></Actions><!-- ");
        big_xml.push_str(&"A".repeat((MAX_POSTURE_TASK_XML_BYTES as usize) + 128));
        big_xml.push_str(" --></Task>");
        fs::write(tasks_dir.join("BigTask"), big_xml).unwrap();
        fs::write(tasks_dir.join("DeniedTask"), "<Task/>").unwrap();

        let mut fcount = 0usize;
        let mut tasks = Vec::new();
        let mut trunc = false;
        let mut skips = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        walk_tasks_inventory_with(
            &tasks_dir,
            "",
            0,
            deadline,
            MAX_POSTURE_TASKS,
            &mut fcount,
            &mut tasks,
            &mut trunc,
            &mut skips,
            &|p| {
                if p.ends_with("DeniedTask") {
                    return Err("access_denied");
                }
                Ok((File::open(p).map_err(|_| "open_failed")?, p.to_string()))
            },
            &|_| false,
        );
        assert!(trunc, "oversize + denied tasks must set truncated=true");
        assert!(skips.iter().any(|s| s.starts_with("task_xml_cap:")), "skips={skips:?}");
        assert!(skips.iter().any(|s| s.starts_with("task_unreadable:")), "skips={skips:?}");
        assert_eq!(tasks.len(), 1);

        // 2. Unreadable applicationHost.config sets config_error + truncated + skipped_scopes.
        let mut snap = IisHttpSysSnapshot::default();
        read_iis_app_host_with(
            r"C:\Windows\System32\inetsrv\config\applicationHost.config",
            16,
            &mut snap,
            &|_| Err("access_denied"),
        );
        assert!(snap.truncated);
        assert_eq!(snap.config_error.as_deref(), Some("access_denied"));
        assert!(snap.skipped_scopes.iter().any(|s| s.starts_with("iis_config_unreadable:")));

        // 3. Site web.config access_denied + bin/ DLL cap both set truncated + skipped_scopes.
        let site_dir = root.join("SiteA");
        let bin_dir = site_dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(site_dir.join("web.config"), "<configuration/>").unwrap();
        for i in 0..4 {
            fs::write(bin_dir.join(format!("mod{i}.dll")), b"MZ").unwrap();
        }
        let mut snap2 = IisHttpSysSnapshot::default();
        let mut bin_dlls = 0usize;
        collect_iis_site_artifacts_with(
            "SiteA",
            &site_dir,
            deadline,
            2,
            &mut bin_dlls,
            &mut snap2,
            &|_| Err("access_denied"),
            &|_| false,
        );
        assert!(snap2.truncated);
        assert_eq!(bin_dlls, 2);
        assert!(
            snap2.skipped_scopes.iter().any(|s| s == "web_config_unreadable:SiteA"),
            "skips={:?}",
            snap2.skipped_scopes
        );
        assert!(
            snap2.skipped_scopes.iter().any(|s| s == "site_bin_cap:SiteA"),
            "skips={:?}",
            snap2.skipped_scopes
        );

        let _ = fs::remove_dir_all(&root);
    }
}
