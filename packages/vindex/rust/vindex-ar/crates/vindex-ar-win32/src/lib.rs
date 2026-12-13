//! Isolated Win32 syscall boundary for `vindex-ar`.
//!
//! Every `unsafe` block in the entire workspace is confined to this crate and
//! gated strictly to `#[cfg(windows)]`. Non-Windows builds forbid `unsafe_code`.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

mod authenticode;
mod file_walk;
mod harden;
mod network;
mod process;
#[cfg(windows)]
mod util;

pub use authenticode::{verify_authenticode, AuthenticodeInfo};
pub use file_walk::{
    atomic_replace_file, lock_file_exclusive, normalize_final_dos_path, open_verified_disk_file,
    read_zone_identifier_from_handle, split_local_drive_path, walk_verified_path, ComponentFs,
    HandleMetadata,
};
pub use harden::harden_process;
pub use network::{lookup_tcp_owner, TcpOwner};
