//! Timed host isolation (`isolate_host`) with a local auto-revert watchdog.
//!
//! One executor, one state file, one rule group. The signed intent carries the TTL; this
//! module writes the state, arms a detached self-revert watchdog, applies the OS rules and
//! reports what it did. A failed apply always runs the revert path. The manager timeout
//! (`<timeout_allowed>yes</timeout_allowed>` + `delete`) is the second, independent revert.

use crate::receipt::sanitize_field;
use crate::EndpointHost;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MIN_ISOLATION_TTL_SECONDS: u32 = 60;
pub const MAX_ISOLATION_TTL_SECONDS: u32 = 3600;
pub const MAX_ISOLATION_STATE_BYTES: u64 = 65_536;
const STATE_VERSION: u8 = 1;
const RULE_GROUP_PREFIX: &str = "vindex-isolate-";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreviousProfile {
    pub profile: String,
    pub inbound: String,
    pub outbound: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsolationState {
    pub v: u8,
    pub execution_id: String,
    pub intent_sha256: String,
    pub enrollment_ref: String,
    pub platform: String,
    pub rule_group: String,
    pub applied_at_unix: i64,
    pub revert_at_unix: i64,
    pub manager_addrs: Vec<String>,
    #[serde(default)]
    pub previous_profiles: Vec<PreviousProfile>,
}

#[derive(Debug, Clone)]
pub struct IsolationSpec {
    pub execution_id: String,
    pub intent_sha256: String,
    pub enrollment_ref: String,
    pub ttl_seconds: u32,
}

#[derive(Debug, Clone)]
pub struct IsolationReceipt {
    pub mode: String,
    pub rule_group: String,
    pub revert_at_unix: i64,
    pub rules_applied: usize,
    pub manager_addr_count: usize,
    pub dns_allowed: bool,
    pub dhcp_allowed: bool,
    pub reverted: bool,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hex4(execution_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(execution_id.as_bytes());
    digest[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn state_path(host: &dyn EndpointHost) -> PathBuf {
    host.isolation_state_path()
}

fn write_state(path: &Path, state: &IsolationState) -> Result<(), &'static str> {
    let encoded = serde_json::to_vec(state).map_err(|_| "state_encode_failed")?;
    if encoded.len() as u64 > MAX_ISOLATION_STATE_BYTES {
        return Err("state_oversized");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "state_dir_unwritable")?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|_| "state_unwritable")?;
    file.write_all(&encoded).map_err(|_| "state_write_failed")?;
    file.flush().map_err(|_| "state_write_failed")?;
    drop(file);
    fs::rename(&tmp, path).map_err(|_| "state_replace_failed")?;
    Ok(())
}

fn read_state(path: &Path) -> Result<IsolationState, &'static str> {
    let file = File::open(path).map_err(|_| "state_missing")?;
    let meta = file.metadata().map_err(|_| "state_unreadable")?;
    if !meta.is_file() || meta.len() > MAX_ISOLATION_STATE_BYTES {
        return Err("state_invalid");
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_ISOLATION_STATE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "state_unreadable")?;
    if buf.len() as u64 > MAX_ISOLATION_STATE_BYTES {
        return Err("state_oversized");
    }
    let state: IsolationState = serde_json::from_slice(&buf).map_err(|_| "state_invalid")?;
    if state.v != STATE_VERSION
        || state.execution_id.is_empty()
        || state.execution_id.len() > 64
        || !state.rule_group.starts_with(RULE_GROUP_PREFIX)
        || state.rule_group.len() > 40
        || state.revert_at_unix <= 0
        || state.manager_addrs.len() > 32
    {
        return Err("state_invalid");
    }
    Ok(state)
}

fn remove_state(path: &Path) {
    let _ = fs::remove_file(path);
}

fn revert_common(
    host: &dyn EndpointHost,
    state: &IsolationState,
) -> Result<IsolationReceipt, &'static str> {
    let previous: Vec<vindex_ar_win32::ProfilePolicy> = state
        .previous_profiles
        .iter()
        .map(|p| vindex_ar_win32::ProfilePolicy {
            profile: p.profile.clone(),
            inbound: p.inbound.clone(),
            outbound: p.outbound.clone(),
        })
        .collect();
    host.isolation_revert(&state.rule_group, &previous)?;
    Ok(IsolationReceipt {
        mode: state.platform.clone(),
        rule_group: state.rule_group.clone(),
        revert_at_unix: state.revert_at_unix,
        rules_applied: 0,
        manager_addr_count: state.manager_addrs.len(),
        dns_allowed: true,
        dhcp_allowed: true,
        reverted: true,
    })
}

/// Apply isolation for `ttl_seconds`, arming a local watchdog before any rule changes.
pub fn apply(
    host: &dyn EndpointHost,
    spec: &IsolationSpec,
    now: i64,
) -> Result<IsolationReceipt, &'static str> {
    if !(MIN_ISOLATION_TTL_SECONDS..=MAX_ISOLATION_TTL_SECONDS).contains(&spec.ttl_seconds) {
        return Err("invalid_ttl");
    }
    if spec.execution_id.is_empty() || spec.execution_id.len() > 64 {
        return Err("invalid_execution_id");
    }
    let manager_addrs = host.manager_addresses()?;
    if manager_addrs.is_empty() || manager_addrs.len() > 32 {
        return Err("manager_addresses_unavailable");
    }
    let rule_group = format!("{RULE_GROUP_PREFIX}{}", hex4(&spec.execution_id));
    let path = state_path(host);
    if path.exists() {
        // Refuse a second isolation while one is in force; the caller must revert first.
        return Err("isolation_already_active");
    }
    let previous = host.isolation_capture()?;
    let previous_profiles: Vec<PreviousProfile> = previous
        .iter()
        .map(|p| PreviousProfile {
            profile: p.profile.clone(),
            inbound: p.inbound.clone(),
            outbound: p.outbound.clone(),
        })
        .collect();
    let revert_at = now.saturating_add(spec.ttl_seconds as i64);
    let state = IsolationState {
        v: STATE_VERSION,
        execution_id: spec.execution_id.clone(),
        intent_sha256: spec.intent_sha256.clone(),
        enrollment_ref: spec.enrollment_ref.clone(),
        platform: host.isolation_mode().to_string(),
        rule_group: rule_group.clone(),
        applied_at_unix: now,
        revert_at_unix: revert_at,
        manager_addrs: manager_addrs.clone(),
        previous_profiles,
    };
    // State first, then the watchdog, then the rules: a crash at any later point still has
    // both a state file and an armed revert.
    write_state(&path, &state)?;
    if let Err(err) = host.spawn_isolation_watchdog(revert_at, &path) {
        remove_state(&path);
        return Err(err);
    }
    let rules_applied = match host.isolation_apply(&rule_group, &manager_addrs) {
        Ok(count) => count,
        Err(err) => {
            let _ = revert_common(host, &state);
            remove_state(&path);
            return Err(err);
        }
    };
    Ok(IsolationReceipt {
        mode: state.platform.clone(),
        rule_group,
        revert_at_unix: revert_at,
        rules_applied,
        manager_addr_count: manager_addrs.len(),
        dns_allowed: true,
        dhcp_allowed: true,
        reverted: false,
    })
}

/// Revert the active isolation from its state file. Idempotent: a missing file is `noop`.
pub fn revert(host: &dyn EndpointHost, path: &Path) -> Result<IsolationReceipt, &'static str> {
    let state = match read_state(path) {
        Ok(state) => state,
        Err("state_missing") => {
            return Ok(IsolationReceipt {
                mode: host.isolation_mode().to_string(),
                rule_group: String::new(),
                revert_at_unix: 0,
                rules_applied: 0,
                manager_addr_count: 0,
                dns_allowed: true,
                dhcp_allowed: true,
                reverted: true,
            })
        }
        Err(err) => return Err(err),
    };
    let receipt = revert_common(host, &state)?;
    remove_state(path);
    Ok(receipt)
}

/// Revert an isolation whose deadline has passed. Called at the start of every AR invocation
/// so a host that rebooted mid-isolation heals on the next manager command.
pub fn revert_if_expired(
    host: &dyn EndpointHost,
) -> Option<Result<IsolationReceipt, &'static str>> {
    let path = state_path(host);
    let Ok(state) = read_state(&path) else {
        return None;
    };
    if now_unix() < state.revert_at_unix {
        return None;
    }
    Some(revert(host, &path))
}

/// Signed manual revert (`isolate_host` target `revert`).
pub fn revert_signed(host: &dyn EndpointHost) -> Result<IsolationReceipt, &'static str> {
    let path = state_path(host);
    revert(host, &path)
}

pub fn state_file(host: &dyn EndpointHost) -> PathBuf {
    state_path(host)
}

pub fn sanitize_receipt_field(raw: &str, max: usize) -> String {
    sanitize_field(raw, max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EndpointHost;
    use std::cell::RefCell;
    use vindex_ar_win32::{
        AuthenticodeInfo, ProcessModulesSnapshot, ProcessSocket, ProcessTreeSnapshot,
        ProfilePolicy, TcpOwner,
    };

    struct FakeHost {
        state: PathBuf,
        fail_apply: bool,
        fail_watchdog: bool,
        applied: RefCell<Vec<String>>,
        reverted: RefCell<Vec<String>>,
    }

    impl FakeHost {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("vindex-iso-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("temp dir");
            Self {
                state: dir.join("isolation.v1.json"),
                fail_apply: false,
                fail_watchdog: false,
                applied: RefCell::new(Vec::new()),
                reverted: RefCell::new(Vec::new()),
            }
        }
    }

    impl EndpointHost for FakeHost {
        fn open_verified_file(
            &self,
            _canonical_target: &str,
        ) -> Result<(std::fs::File, String), &'static str> {
            Err("unsupported")
        }
        fn read_zone_identifier(&self, _open_file: &std::fs::File) -> Option<String> {
            None
        }
        fn verify_authenticode(
            &self,
            _path: &str,
            _handle: Option<&std::fs::File>,
        ) -> AuthenticodeInfo {
            AuthenticodeInfo::default()
        }
        fn lookup_tcp_owner(
            &self,
            _ip: std::net::IpAddr,
        ) -> Result<Option<TcpOwner>, &'static str> {
            Ok(None)
        }
        fn enumerate_process_modules(
            &self,
            _pid: u32,
            _ct: u64,
        ) -> Result<ProcessModulesSnapshot, &'static str> {
            Err("unsupported")
        }
        fn snapshot_process_tree(
            &self,
            _pid: u32,
            _depth: u8,
            _max: usize,
        ) -> Result<ProcessTreeSnapshot, &'static str> {
            Err("unsupported")
        }
        fn list_sockets_for_pids(
            &self,
            _pids: &[u32],
            _max: usize,
        ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
            Ok((Vec::new(), false))
        }
        fn isolation_state_path(&self) -> PathBuf {
            self.state.clone()
        }
        fn isolation_mode(&self) -> &'static str {
            "test_firewall"
        }
        fn manager_addresses(&self) -> Result<Vec<String>, &'static str> {
            Ok(vec!["192.0.2.10".to_string()])
        }
        fn isolation_capture(&self) -> Result<Vec<ProfilePolicy>, &'static str> {
            Ok(vec![ProfilePolicy {
                profile: "domain".to_string(),
                inbound: "blockinbound".to_string(),
                outbound: "allowoutbound".to_string(),
            }])
        }
        fn isolation_apply(
            &self,
            rule_group: &str,
            _manager_ips: &[String],
        ) -> Result<usize, &'static str> {
            if self.fail_apply {
                return Err("apply_failed");
            }
            self.applied.borrow_mut().push(rule_group.to_string());
            Ok(4)
        }
        fn isolation_revert(
            &self,
            rule_group: &str,
            _previous: &[ProfilePolicy],
        ) -> Result<(), &'static str> {
            self.reverted.borrow_mut().push(rule_group.to_string());
            Ok(())
        }
        fn spawn_isolation_watchdog(
            &self,
            _revert_at: i64,
            _state_path: &Path,
        ) -> Result<(), &'static str> {
            if self.fail_watchdog {
                return Err("watchdog_failed");
            }
            Ok(())
        }
    }

    fn spec(ttl: u32) -> IsolationSpec {
        IsolationSpec {
            execution_id: "11111111-1111-1111-1111-111111111111".to_string(),
            intent_sha256: "a".repeat(64),
            enrollment_ref: format!("sha256:{}", "b".repeat(64)),
            ttl_seconds: ttl,
        }
    }

    #[test]
    fn apply_and_revert_round_trip() {
        let host = FakeHost::new("roundtrip");
        let receipt = apply(&host, &spec(60), 1_700_000_000).expect("apply");
        assert!(!receipt.reverted);
        assert_eq!(receipt.rules_applied, 4);
        assert_eq!(receipt.revert_at_unix, 1_700_000_060);
        assert!(host.state.is_file());
        let state = read_state(&host.state).expect("state");
        assert_eq!(state.previous_profiles[0].outbound, "allowoutbound");

        let reverted = revert(&host, &host.state).expect("revert");
        assert!(reverted.reverted);
        assert!(!host.state.exists());
        assert_eq!(host.reverted.borrow().len(), 1);
        let again = revert(&host, &host.state).expect("idempotent");
        assert!(again.reverted);
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }

    #[test]
    fn apply_refuses_bad_ttl_and_second_isolation() {
        let host = FakeHost::new("bounds");
        assert_eq!(
            apply(&host, &spec(59), 1_700_000_000).unwrap_err(),
            "invalid_ttl"
        );
        assert_eq!(
            apply(&host, &spec(3601), 1_700_000_000).unwrap_err(),
            "invalid_ttl"
        );
        fs::write(&host.state, b"{}").expect("state");
        assert_eq!(
            apply(&host, &spec(60), 1_700_000_000).unwrap_err(),
            "isolation_already_active"
        );
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }

    #[test]
    fn apply_failure_reverts_and_removes_state() {
        let mut host = FakeHost::new("applyfail");
        host.fail_apply = true;
        assert_eq!(
            apply(&host, &spec(60), 1_700_000_000).unwrap_err(),
            "apply_failed"
        );
        assert!(!host.state.exists());
        assert_eq!(host.reverted.borrow().len(), 1);
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }

    #[test]
    fn watchdog_failure_does_not_apply() {
        let mut host = FakeHost::new("watchdogfail");
        host.fail_watchdog = true;
        assert_eq!(
            apply(&host, &spec(60), 1_700_000_000).unwrap_err(),
            "watchdog_failed"
        );
        assert!(host.applied.borrow().is_empty());
        assert!(!host.state.exists());
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }

    #[test]
    fn expired_state_reverts_on_next_command() {
        let host = FakeHost::new("expired");
        apply(&host, &spec(60), 1_700_000_000).expect("apply");
        let mut state = read_state(&host.state).expect("state");
        state.revert_at_unix = 1;
        write_state(&host.state, &state).expect("rewrite");
        let outcome = revert_if_expired(&host).expect("expired");
        assert!(outcome.expect("revert").reverted);
        assert!(!host.state.exists());
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }

    #[test]
    fn state_parser_rejects_bad_rule_group() {
        let host = FakeHost::new("badstate");
        let mut state = IsolationState {
            v: 1,
            execution_id: "x".to_string(),
            intent_sha256: String::new(),
            enrollment_ref: String::new(),
            platform: "test".to_string(),
            rule_group: "vindex-isolate-deadbeef".to_string(),
            applied_at_unix: 1,
            revert_at_unix: 2,
            manager_addrs: vec!["192.0.2.10".to_string()],
            previous_profiles: Vec::new(),
        };
        state.rule_group = "evil".to_string();
        write_state(&host.state, &state).expect("write");
        assert_eq!(revert(&host, &host.state).unwrap_err(), "state_invalid");
        let _ = fs::remove_dir_all(host.state.parent().unwrap());
    }
}
