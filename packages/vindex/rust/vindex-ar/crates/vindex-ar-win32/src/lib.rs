//! Isolated Win32 syscall boundary for `vindex-ar`.
//!
//! Every `unsafe` block in the entire workspace is confined to this crate and
//! gated strictly to `#[cfg(windows)]`. Non-Windows builds forbid `unsafe_code`.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

mod authenticode;
mod file_walk;
mod harden;
mod hunt_os;
mod network;
mod process;
#[cfg(windows)]
mod util;
#[cfg(windows)]
mod win_hunt;

pub use authenticode::{verify_authenticode, AuthenticodeInfo};
pub use file_walk::{
    atomic_replace_file, lock_file_exclusive, normalize_final_dos_path, open_verified_disk_file,
    read_zone_identifier_from_handle, split_local_drive_path, walk_verified_path, ComponentFs,
    HandleMetadata,
};
pub use harden::harden_process;
pub use hunt_os::{
    collect_linux_persistence_in, decode_xml_bytes, discover_linux_hunt_roots_in,
    extract_iis_module_entries, extract_task_xml_action, is_excluded_linux_top_dir,
    is_excluded_windows_top_dir, order_hunt_roots, summarize_authorized_keys_no_body,
    HuntDiscoveryResult, HuntPersistenceEntry, HuntPersistenceResult, HuntProcessEntry,
    HuntRootSpec, LINUX_OS_TOP_LEVEL_EXCLUDES, WINDOWS_OS_TOP_LEVEL_EXCLUDES,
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
pub use process::{
    enumerate_process_modules, is_protected_process_name, map_integrity_rid, resolve_process_tree,
    snapshot_process_tree, LoadedModule, ProcessModulesSnapshot, ProcessSnapshotEntry,
    ProcessTreeNode, ProcessTreeSnapshot,
};
