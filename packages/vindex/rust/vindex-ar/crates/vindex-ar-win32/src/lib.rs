//! Isolated Win32 syscall boundary for `vindex-ar`.
//!
//! Every `unsafe` block in the entire workspace is confined to this crate and
//! gated strictly to `#[cfg(windows)]`. Non-Windows builds forbid `unsafe_code`.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

mod authenticode;
mod collect_posture_types;
mod file_walk;
mod harden;
mod hunt_os;
mod network;
mod posture_fs;
mod posture_types;
mod process;
mod reg_bounds;
#[cfg(windows)]
mod util;
#[cfg(windows)]
mod win_collect_posture;
#[cfg(windows)]
mod win_hunt;
#[cfg(windows)]
mod win_posture;
#[cfg(windows)]
mod win_reg;
#[cfg(windows)]
mod win_wmi;
mod xml_allowlist;

pub use authenticode::{verify_authenticode, AuthenticodeInfo};
pub use collect_posture_types::{
    nt_device_path_to_dos, CollectPostureSnapshot, FileCacheKey, PostureAutorunRaw, PosturePortRaw,
    PostureServiceRaw,
};
pub use file_walk::{
    atomic_replace_file, lock_file_exclusive, normalize_final_dos_path, open_verified_disk_file,
    open_verified_disk_file_metadata, read_zone_identifier_from_handle, split_local_drive_path,
    walk_verified_path, ComponentFs, HandleMetadata, VerifiedMetadataCache,
};
pub use harden::harden_process;
pub use hunt_os::{
    collect_linux_persistence_in, decode_xml_bytes, discover_linux_hunt_roots_in,
    enumerate_linux_processes_in, extract_iis_module_entries, extract_iis_module_entries_checked,
    extract_task_xml_action, is_excluded_linux_top_dir, is_excluded_windows_top_dir,
    order_hunt_roots, summarize_authorized_keys_checked, summarize_authorized_keys_no_body,
    HuntDiscoveryResult, HuntPersistenceEntry, HuntPersistenceResult, HuntProcessEntry,
    HuntProcessEnumResult, HuntRootSpec, LINUX_OS_TOP_LEVEL_EXCLUDES, MAX_PERSIST_FILE_BYTES,
    MAX_PERSIST_TOTAL_BYTES, MAX_PROC_CMDLINE_BYTES, MAX_PROC_STATUS_BYTES,
    WINDOWS_OS_TOP_LEVEL_EXCLUDES,
};
#[cfg(not(windows))]
pub use hunt_os::{
    collect_hunt_persistence, discover_hunt_roots, enumerate_hunt_processes, is_reparse_metadata,
    open_hunt_file,
};
#[cfg(windows)]
pub use win_hunt::{
    collect_hunt_persistence, discover_hunt_roots, enumerate_hunt_processes, is_reparse_metadata,
    open_hunt_file,
};
pub use network::{
    list_sockets_for_pids, lookup_tcp_owner, map_tcp_state_ocsf, ntohs_u32, ProcessSocket,
    TcpOwner,
};
pub use posture_fs::{
    collect_iis_site_artifacts_with, read_bounded_file_checked, read_iis_app_host_with,
    walk_tasks_inventory_with, MAX_POSTURE_APP_HOST_BYTES, MAX_POSTURE_SITE_BIN_DLLS,
    MAX_POSTURE_TASKS, MAX_POSTURE_TASK_XML_BYTES, MAX_POSTURE_WEB_CONFIG_BYTES,
};
pub use posture_types::{
    expand_known_win_env, extract_windows_binary_path, is_iis_file_backed_kind,
    is_microsoft_signed_valid, is_unc_path, map_signature_state_id, AutorunEntry, BinaryIdentity,
    DefenderStateSnapshot, HttpSysSslBindingEntry, HttpSysUrlAclEntry, IisAppPoolEntry,
    IisHttpSysSnapshot, IisModuleEntry, IisSiteEntry, PersistenceInventorySnapshot,
    PersistenceScopeKind, ScheduledTaskEntry, ServiceEntry, WmiSubscriptionEntry,
    IIS_ALL_MODULE_KINDS, IIS_FILE_BACKED_MODULE_KINDS, IIS_KIND_BIN_DLL, IIS_KIND_ISAPI_FILTER,
    IIS_KIND_MANAGED_HANDLER, IIS_KIND_MANAGED_MODULE, IIS_KIND_NATIVE_HANDLER,
    IIS_KIND_NATIVE_MODULE, IIS_KIND_NATIVE_MODULE_REF,
};
pub use process::{
    enumerate_process_modules, is_protected_process_name, map_integrity_rid, resolve_process_tree,
    snapshot_process_tree, LoadedModule, ProcessModulesSnapshot, ProcessSnapshotEntry,
    ProcessTreeNode, ProcessTreeSnapshot,
};
pub use reg_bounds::{
    bounded_enum_subkeys, bounded_enum_values, bounded_query_value, merge_reg_skips, push_reg_skip,
    record_reg_open_error, RegEnumResult, RegQueryStep, RegStep, INITIAL_REG_VALUE_BYTES,
    MAX_REG_SKIPPED_SCOPES, MAX_REG_VALUE_BYTES, WIN_ERROR_ACCESS_DENIED, WIN_ERROR_FILE_NOT_FOUND,
};
pub use xml_allowlist::{
    parse_iis_application_host_xml, parse_iis_site_web_config_xml, parse_scheduled_task_xml,
    ParsedIisConfig, ParsedIisModule, ParsedTaskXml,
};

#[cfg(windows)]
pub use win_collect_posture::{
    collect_posture_inventory, query_file_cache_key, trim_process_working_set,
};

#[cfg(not(windows))]
pub fn collect_posture_inventory(
    _include_services: bool,
    _include_listening_ports: bool,
    _include_autoruns: bool,
    _deadline: std::time::Instant,
) -> Result<CollectPostureSnapshot, &'static str> {
    Err("windows_only_action")
}

#[cfg(not(windows))]
pub fn query_file_cache_key(_file: &std::fs::File) -> Option<FileCacheKey> {
    None
}

#[cfg(not(windows))]
pub fn trim_process_working_set() {}

#[cfg(windows)]
pub use win_posture::{collect_iis_and_httpsys, collect_persistence_inventory};

#[cfg(not(windows))]
pub fn collect_persistence_inventory(
    _scope: PersistenceScopeKind,
    _deadline: std::time::Instant,
) -> Result<PersistenceInventorySnapshot, &'static str> {
    Err("windows_only_action")
}

#[cfg(not(windows))]
pub fn collect_iis_and_httpsys(
    _max_sites: u8,
    _deadline: std::time::Instant,
) -> Result<IisHttpSysSnapshot, &'static str> {
    Err("windows_only_action")
}
